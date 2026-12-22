"""Checks access tokens from the identity provider and turns them into identities."""

import asyncio
import logging
import time
from dataclasses import dataclass
from typing import Any

import httpx2
import jwt
from mcp.server.auth.provider import AccessToken

from mcpgw.config import Settings

logger = logging.getLogger(__name__)

ALGORITHMS = ["RS256", "RS384", "RS512", "PS256", "ES256", "ES384", "EdDSA"]
KEY_LIFETIME_SECONDS = 300
MIN_REFETCH_SECONDS = 10


@dataclass(frozen=True, slots=True)
class Identity:
    caller: str
    caller_name: str | None
    agent: str | None
    roles: frozenset[str]


class TokenVerifier:
    """Implements the MCP SDK's TokenVerifier protocol for signed JWT access tokens."""

    def __init__(self, settings: Settings, http: httpx2.AsyncClient) -> None:
        self._settings = settings
        self._http = http
        self._keys: dict[str | None, jwt.PyJWK] = {}
        self._fetched_at = float("-inf")
        self._tried_at = float("-inf")
        self._lock = asyncio.Lock()

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            key = await self._signing_key(jwt.get_unverified_header(token).get("kid"))
            if key is None:
                return None
            claims: dict[str, Any] = jwt.decode(
                token,
                key,
                algorithms=ALGORITHMS,
                issuer=self._settings.issuer,
                audience=self._settings.expected_audience,
                options={"require": ["exp", "iss", "aud", "sub"]},
            )
        except jwt.PyJWTError as error:
            logger.info("Token refused: %s", type(error).__name__)
            return None
        agent = claims.get(self._settings.agent_claim)
        return AccessToken(
            token=token,
            client_id=agent if isinstance(agent, str) else claims["sub"],
            scopes=str(claims.get("scope", "")).split(),
            expires_at=int(claims["exp"]),
            resource=self._settings.resource,
            subject=claims["sub"],
            claims=claims,
        )

    def identity(self, token: AccessToken) -> Identity:
        claims = token.claims or {}
        roles: Any = claims
        for part in self._settings.roles_claim.split("."):
            roles = roles.get(part) if isinstance(roles, dict) else None
        name = claims.get("preferred_username")
        agent = claims.get(self._settings.agent_claim)
        return Identity(
            caller=str(claims["sub"]),
            caller_name=name if isinstance(name, str) else None,
            agent=agent if isinstance(agent, str) else None,
            roles=frozenset(r for r in roles if isinstance(r, str))
            if isinstance(roles, list)
            else frozenset(),
        )

    async def _signing_key(self, kid: str | None) -> jwt.PyJWK | None:
        if self._stale(kid):
            async with self._lock:
                if self._stale(kid):
                    await self._fetch_keys()
        if time.monotonic() - self._fetched_at > KEY_LIFETIME_SECONDS * 2:
            return None  # The provider has been unreachable too long to keep trusting these keys.
        return self._keys.get(kid)

    def _stale(self, kid: str | None) -> bool:
        now = time.monotonic()
        # The cooldown stops made-up key ids from flooding the identity provider.
        wanted = kid not in self._keys or now - self._fetched_at > KEY_LIFETIME_SECONDS
        return wanted and now - self._tried_at > MIN_REFETCH_SECONDS

    async def _fetch_keys(self) -> None:
        self._tried_at = time.monotonic()
        try:
            url = self._settings.jwks_url
            if not url:
                discovery = f"{self._settings.issuer.rstrip('/')}/.well-known/openid-configuration"
                url = (await self._http.get(discovery)).raise_for_status().json()["jwks_uri"]
            document = (await self._http.get(url)).raise_for_status().json()
            keys: dict[str | None, jwt.PyJWK] = {}
            for entry in document["keys"]:
                if entry.get("use", "sig") != "sig" or entry.get("kty") == "oct":
                    continue
                try:
                    keys[entry.get("kid")] = jwt.PyJWK(entry)
                except jwt.PyJWTError:
                    logger.warning("Ignoring an unsupported signing key from the identity provider")
            self._keys = keys
            self._fetched_at = time.monotonic()
        except (httpx2.HTTPError, ValueError, KeyError, TypeError):
            logger.exception("Could not fetch signing keys")
