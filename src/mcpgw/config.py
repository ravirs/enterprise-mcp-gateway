"""Settings, read from MCPGW_* environment variables."""

from functools import cached_property
from urllib.parse import urlsplit

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


def _split(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="MCPGW_")

    public_url: str = "http://localhost:8080"
    """The address agents use. `<public_url>/mcp` is the OAuth resource identifier."""

    database_url: str
    redis_url: str

    issuer: str
    """The identity provider's issuer, compared exactly with the token's `iss`."""
    jwks_url: str = ""
    """Where to fetch signing keys. Empty means discover it from the issuer."""
    audience: str = ""
    """The `aud` a token must carry. Empty means `<public_url>/mcp`."""
    roles_claim: str = "realm_access.roles"
    """Dotted path to the list of roles in the token. The default suits Keycloak."""
    agent_claim: str = "azp"
    """The claim that names the calling application."""
    admin_role: str = "mcpgw-admin"

    encryption_keys: str
    """Comma-separated Fernet keys. The first encrypts; all of them decrypt, which allows rotation."""

    internal_hosts: str = ""
    """Comma-separated upstream host names allowed to use plain HTTP and private addresses."""
    extra_allowed_hosts: str = ""
    """Comma-separated extra values accepted in the Host header, such as `gateway:8080`."""

    refresh_seconds: float = Field(default=30, gt=0)
    """How often each server's live tool definitions are compared with the approved ones."""
    caller_calls_per_minute: int = Field(default=600, gt=0)
    max_response_bytes: int = Field(default=10 * 1024 * 1024, gt=0)

    @cached_property
    def resource(self) -> str:
        return self.public_url.rstrip("/") + "/mcp"

    @cached_property
    def expected_audience(self) -> str:
        return self.audience or self.resource

    @cached_property
    def internal_host_set(self) -> frozenset[str]:
        return frozenset(host.lower() for host in _split(self.internal_hosts))

    @cached_property
    def allowed_hosts(self) -> list[str]:
        return [urlsplit(self.public_url).netloc, *_split(self.extra_allowed_hosts)]

    @cached_property
    def encryption_key_list(self) -> list[str]:
        return _split(self.encryption_keys)
