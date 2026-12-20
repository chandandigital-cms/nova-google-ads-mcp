"""Central configuration (environment variables only) and the error type every layer raises."""
from __future__ import annotations

import re
from functools import lru_cache
from typing import Any

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Google Ads API versions this code has been written against. Startup refuses anything else so an
# operator cannot silently point the platform at a version whose resources it has never been checked with.
SUPPORTED_ADS_API_VERSIONS = ("v26",)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_prefix="", extra="ignore", populate_by_name=True)

    environment: str = Field("production", alias="NOVA_ENV")
    public_origin: str = Field("http://localhost:8000", alias="PUBLIC_ORIGIN")
    database_url: str = Field("sqlite:///./nova.db", alias="DATABASE_URL")
    redis_url: str = Field("redis://localhost:6379/0", alias="REDIS_URL")

    # Secrets: never logged, never returned by any API.
    token_encryption_key: str = Field("", alias="TOKEN_ENCRYPTION_KEY")
    token_encryption_key_previous: str = Field("", alias="TOKEN_ENCRYPTION_KEY_PREVIOUS")
    plan_signing_key: str = Field("", alias="PLAN_SIGNING_KEY")
    session_secret: str = Field("", alias="SESSION_SECRET")
    admin_setup_secret: str = Field("", alias="ADMIN_SETUP_SECRET")
    google_client_id: str = Field("", alias="GOOGLE_CLIENT_ID")
    google_client_secret: str = Field("", alias="GOOGLE_CLIENT_SECRET")
    google_ads_developer_token: str = Field("", alias="GOOGLE_ADS_DEVELOPER_TOKEN")  # sunset 2026-09-09; optional

    google_ads_api_version: str = Field("v26", alias="GOOGLE_ADS_API_VERSION")
    max_rows_per_query: int = Field(10_000, alias="MAX_ROWS_PER_QUERY")
    hard_max_rows: int = Field(200_000, alias="HARD_MAX_ROWS")
    google_ads_calls_per_day: int = Field(14_000, alias="GOOGLE_ADS_CALLS_PER_DAY")
    mcp_calls_per_day: int = Field(50_000, alias="MCP_CALLS_PER_DAY")

    smtp_host: str = Field("", alias="SMTP_HOST")
    smtp_port: int = Field(587, alias="SMTP_PORT")
    smtp_user: str = Field("", alias="SMTP_USER")
    smtp_password: str = Field("", alias="SMTP_PASSWORD")
    smtp_from: str = Field("", alias="SMTP_FROM")

    mcp_stdio_token: str = Field("", alias="NOVA_MCP_TOKEN")
    mcp_legacy_aliases: bool = Field(False, alias="MCP_LEGACY_ALIASES")
    retention_days_audit_log: int = Field(400, alias="RETENTION_DAYS_AUDIT_LOG")
    retention_days_evidence: int = Field(30, alias="RETENTION_DAYS_EVIDENCE")

    @field_validator("google_ads_api_version")
    @classmethod
    def _version(cls, v: str) -> str:
        if v not in SUPPORTED_ADS_API_VERSIONS:
            raise ValueError(f"GOOGLE_ADS_API_VERSION {v!r} is not supported; use one of {SUPPORTED_ADS_API_VERSIONS}")
        return v

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    def problems(self) -> list[str]:
        """Configuration problems shown on the diagnostics page (never the values themselves)."""
        out = []
        for name in ("token_encryption_key", "plan_signing_key", "session_secret", "google_client_id", "google_client_secret"):
            if not getattr(self, name):
                out.append(f"{name.upper()} is not set")
        if self.is_production and not self.public_origin.startswith("https://"):
            out.append("PUBLIC_ORIGIN must be https:// in production")
        if self.is_production and self.database_url.startswith("sqlite"):
            out.append("DATABASE_URL points to SQLite; use MySQL in production")
        return out


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]


class NovaError(Exception):
    """An error with a stable machine code, a safe human message and an HTTP-like status."""

    def __init__(self, code: str, message: str, status: int = 400, details: Any = None, request_id: str | None = None):
        super().__init__(message)
        self.code, self.message, self.status, self.details, self.request_id = code, message, status, details, request_id

    def as_dict(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message, "details": self.details, "request_id": self.request_id}


_SECRETISH = re.compile(r"(?i)(ya29\.[\w.-]+|1//[\w-]{20,}|nova_(?:at|api|rt)_[\w-]+|Bearer\s+[\w.-]+|GOCSPX-[\w-]+)")
_SECRET_KEYS = re.compile(r"(?i)(token|secret|password|authorization|refresh|api_key|credential)")


def redact(value: Any) -> Any:
    """Removes secret-shaped strings and secret-named fields before anything is logged or stored in audit rows."""
    if isinstance(value, dict):
        return {k: ("[REDACTED]" if _SECRET_KEYS.search(str(k)) else redact(v)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    if isinstance(value, str):
        return _SECRETISH.sub("[REDACTED]", value)
    return value
