import re
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import AnyHttpUrl, Field, SecretStr, TypeAdapter, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", frozen=True)

    entra_tenant_id: str = Field(min_length=1)
    entra_authority_url: str
    entra_issuer: str
    entra_audience: str = Field(min_length=1)
    entra_required_scopes: list[str] = Field(min_length=1)
    entra_jwks_file: Path | None = None
    entra_jwks_url: str | None = None
    entra_ca_bundle: Path | None = None
    entra_jwks_cache_seconds: int = Field(default=300, ge=1)

    mcp_resource_url: str = "http://127.0.0.1:8000/mcp"
    mcp_host: str = "127.0.0.1"
    mcp_port: int = Field(default=8000, ge=1, le=65535)

    downstream_api_base_url: AnyHttpUrl | None = None
    downstream_api_timeout_seconds: float = Field(default=30, gt=0)
    downstream_api_ca_bundle: Path | None = None

    ad_server: str | None = Field(default=None, min_length=1)
    ad_port: int = Field(default=636, ge=1, le=65535)
    ad_base_dn: str | None = Field(default=None, min_length=1)
    ad_bind_user: str | None = Field(default=None, min_length=1)
    ad_bind_password: SecretStr | None = None
    ad_ca_bundle: Path | None = None
    ad_timeout_seconds: int = Field(default=30, ge=1)

    @field_validator("entra_authority_url", "entra_issuer", "entra_jwks_url")
    @classmethod
    def require_https(cls, value: str | None) -> str | None:
        if value is not None:
            parsed = TypeAdapter(AnyHttpUrl).validate_python(value)
            if parsed.scheme != "https" or parsed.username or parsed.password or parsed.fragment:
                raise ValueError("Identity URLs must be HTTPS without credentials or fragments")
        # Preserve the exact issuer, including its trailing slash, for JWT validation.
        return value

    @field_validator("mcp_resource_url")
    @classmethod
    def validate_resource_url(cls, value: str) -> str:
        parsed = TypeAdapter(AnyHttpUrl).validate_python(value)
        if parsed.scheme != "https" and parsed.host not in {"localhost", "127.0.0.1", "[::1]"}:
            raise ValueError("MCP_RESOURCE_URL must use HTTPS except on loopback")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("MCP_RESOURCE_URL must not contain credentials, query, or fragment")
        if urlsplit(value).path != "/mcp":
            raise ValueError("MCP_RESOURCE_URL must end in /mcp (the server's endpoint)")
        return value

    @field_validator("entra_required_scopes")
    @classmethod
    def validate_scopes(cls, values: list[str]) -> list[str]:
        if any(not value or any(char.isspace() for char in value) for value in values):
            raise ValueError("Required scopes must be nonempty and contain no whitespace")
        return values

    @field_validator("ad_server")
    @classmethod
    def validate_ad_server(cls, value: str | None) -> str | None:
        if value is not None and not re.fullmatch(r"[A-Za-z0-9.:-]+", value):
            raise ValueError("AD_SERVER must be a hostname or IP address, not a URL")
        return value

    @model_validator(mode="after")
    def validate_key_source(self) -> "Settings":
        if (self.entra_jwks_file is None) == (self.entra_jwks_url is None):
            raise ValueError("Set exactly one of ENTRA_JWKS_FILE or ENTRA_JWKS_URL")
        return self

    @model_validator(mode="after")
    def validate_ad_configuration(self) -> "Settings":
        required = (self.ad_server, self.ad_base_dn, self.ad_bind_user, self.ad_bind_password)
        if any(value is not None for value in required):
            if not all(required) or not self.ad_bind_password.get_secret_value():
                raise ValueError("Set AD_SERVER, AD_BASE_DN, AD_BIND_USER and AD_BIND_PASSWORD")
        return self
