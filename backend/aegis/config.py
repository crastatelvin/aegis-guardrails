"""Runtime configuration for AEGIS Guardrails."""

from __future__ import annotations

import secrets
from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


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
    secret_key: str = Field(default_factory=lambda: secrets.token_urlsafe(48))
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
    policy_reload_seconds: int = 5
    request_timeout_seconds: float = 60.0
    provider_timeout_seconds: float = 60.0

    # Feature flags
    require_policy_approval: bool = False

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
