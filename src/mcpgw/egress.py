"""Outbound connections to MCP servers, restricted to registered and public hosts.

The address check runs on the address that is actually connected to, so a DNS answer that changes
between a check and the connection cannot get around it.
"""

import asyncio
import ipaddress
import socket
import ssl
from collections.abc import AsyncIterator, Iterable
from typing import Any
from urllib.parse import urlsplit

import httpcore2
import httpx2


class BlockedAddress(httpcore2.ConnectError):
    """The host resolves to an address the gateway may not reach."""


def check_url(url: str, internal_hosts: frozenset[str]) -> None:
    """Raise ValueError unless the URL is one an MCP server may be registered under."""
    parts = urlsplit(url)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise ValueError("the URL must start with https:// and name a host")
    if parts.username or parts.password or parts.fragment:
        raise ValueError("the URL must not contain credentials or a fragment")
    if parts.scheme == "http" and parts.hostname.lower() not in internal_hosts:
        raise ValueError("plain http is only allowed for hosts listed in MCPGW_INTERNAL_HOSTS")


def is_public(address: str) -> bool:
    ip = ipaddress.ip_address(address.partition("%")[0])
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        elif ip.sixtofour or ip.teredo or ip in ipaddress.ip_network("64:ff9b::/96"):
            return False  # These embed an IPv4 address that may be private.
    return ip.is_global and not ip.is_multicast


class GuardedBackend(httpcore2.AsyncNetworkBackend):
    def __init__(self, internal_hosts: frozenset[str]) -> None:
        self._inner = httpcore2.AnyIOBackend()
        self._internal_hosts = internal_hosts

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,  # noqa: ASYNC109 (signature set by httpcore2)
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore2.AsyncNetworkStream:
        target = host
        if host.lower() not in self._internal_hosts:
            try:
                async with asyncio.timeout(timeout):
                    found = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
            except TimeoutError as error:
                raise httpcore2.ConnectTimeout("DNS lookup timed out") from error
            except OSError as error:
                raise httpcore2.ConnectError("DNS lookup failed") from error
            addresses = [str(entry[4][0]) for entry in found]
            if not addresses or not all(is_public(address) for address in addresses):
                raise BlockedAddress(f"{host} does not resolve to a public address")
            target = addresses[0]
        return await self._inner.connect_tcp(target, port, timeout, local_address, socket_options)

    async def connect_unix_socket(self, *args: Any, **kwargs: Any) -> httpcore2.AsyncNetworkStream:
        raise httpcore2.ConnectError("Unix sockets are not allowed")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class _LimitedStream(httpx2.AsyncByteStream):
    def __init__(self, stream: httpx2.AsyncByteStream, limit: int) -> None:
        self._stream = stream
        self._limit = limit

    async def __aiter__(self) -> AsyncIterator[bytes]:
        received = 0
        async for chunk in self._stream:
            received += len(chunk)
            if received > self._limit:
                raise httpx2.ReadError("the response is larger than the gateway allows")
            yield chunk

    async def aclose(self) -> None:
        await self._stream.aclose()


class GuardedTransport(httpx2.AsyncHTTPTransport):
    def __init__(self, internal_hosts: frozenset[str], max_response_bytes: int) -> None:
        super().__init__(trust_env=False)
        # httpx2 has no public argument for the network backend, so the pool is replaced.
        self._pool = httpcore2.AsyncConnectionPool(
            ssl_context=ssl.create_default_context(),
            max_connections=100,
            max_keepalive_connections=20,
            keepalive_expiry=30,
            network_backend=GuardedBackend(internal_hosts),
        )
        self._max_response_bytes = max_response_bytes

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        # Ask for an uncompressed body, so a small response cannot expand past the limit.
        request.headers["accept-encoding"] = "identity"
        response = await super().handle_async_request(request)
        if response.headers.get("content-encoding", "identity") != "identity":
            await response.aclose()
            raise httpx2.ReadError("the server sent a compressed response it was not asked for")
        assert isinstance(response.stream, httpx2.AsyncByteStream)
        response.stream = _LimitedStream(response.stream, self._max_response_bytes)
        return response
