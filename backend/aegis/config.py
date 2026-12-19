"""Runtime configuration for AEGIS Guardrails."""

from __future__ import annotations

import os
import secrets
from functools import lru_cache
from pathlib import Path

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _load_or_create_secret_key() -> str:
    """Persist a development secret key so API key hashes survive restarts.

    Production deployments must set AEGIS_SECRET_KEY explicitly.
    """
    data_dir = Path(os.getenv("AEGIS_DATA_DIR", "./data"))
    path = data_dir / ".secret_key"
    try:
        if path.exists():
            existing = path.read_text(encoding="utf-8").strip()
            if existing:
                return existing
        value = secrets.token_urlsafe(48)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value, encoding="utf-8")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return value
    except OSError:
        return secrets.token_urlsafe(48)


class Settings(BaseSettings):
    """Application settings loaded from environment variables (prefix AEGIS_)."""

    model_config = SettingsConfigDict(
        env_prefix="AEGIS_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    env: str = "development"
    log_level: str = "INFO"
    version: str = "2.0.0"

    # Core secret used for key derivation and policy signatures.
    secret_key: str = Field(default_factory=_load_or_create_secret_key)
    bootstrap_api_key: str | None = None
    auto_generate_key: bool = True

    database_url: str = "sqlite+aiosqlite:///./data/aegis.db"
    redis_url: str | None = None
    data_dir: str = "./data"

    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000"
    enable_docs: bool = True

    # Guardrail defaults
    hold_back_chars: int = 256
    max_input_bytes: int = 262_144
    max_segments: int = 64
    rate_limit_per_minute: int = 600
    content_capture: bool = False
    cache_enabled: bool = True
    cache_ttl_seconds: int = 120
    cache_max_entries: int = 2000
    breaker_enabled: bool = True
    breaker_window_seconds: int = 60
    breaker_min_requests: int = 25
    breaker_block_ratio: float = 0.5
    breaker_cooldown_seconds: int = 120
    payload_store_enabled: bool = False
    payload_retention_days: int = 7
    archive_dir: str = "./data/audit-archive"
    archive_s3_bucket: str | None = None
    region: str = "local"
    oidc_enabled: bool = False
    oidc_issuer: str | None = None
    oidc_client_id: str | None = None
    oidc_client_secret: str | None = None
    oidc_redirect_uri: str | None = None
    oidc_admin_emails: str = ""
    oidc_frontend_redirect: str = "/"
    scim_token: str | None = None
    policy_reload_seconds: int = 5
    request_timeout_seconds: float = 60.0
    provider_timeout_seconds: float = 60.0

    # Feature flags
    require_policy_approval: bool = False

    @model_validator(mode="after")
    def _validate_production_secret(self) -> Settings:
        if not self.is_development and not os.getenv("AEGIS_SECRET_KEY"):
            raise ValueError("AEGIS_SECRET_KEY must be set explicitly in non-development environments")
        return self

    @property
    def is_development(self) -> bool:
        return self.env.lower() in {"development", "dev", "local", "test"}

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    def ensure_data_dir(self) -> Path:
        path = Path(self.data_dir)
        path.mkdir(parents=True, exist_ok=True)
        return path


@lru_cache
def get_settings() -> Settings:
    return Settings()


def reset_settings_cache() -> None:
    """Used by tests when environment overrides change."""
    get_settings.cache_clear()
