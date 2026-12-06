from enum import StrEnum
from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]


class ScanMode(StrEnum):
    """Supported target authorization policy modes."""

    LOCAL_ONLY = "local_only"
    ALLOWLIST = "allowlist"


class Settings(BaseSettings):
    """Application settings loaded from environment variables or .env file."""

    app_name: str = "FORGEVULNER"
    app_version: str = "0.1.0"
    environment: str = "development"
    debug: bool = False

    database_url: str = f"sqlite:///{(PROJECT_ROOT / 'forgevulner.db').as_posix()}"

    scan_mode: ScanMode = ScanMode.LOCAL_ONLY
    authorized_targets: list[str] = Field(
        default_factory=lambda: ["localhost", "127.0.0.1", "::1"]
    )

    request_timeout_seconds: float = Field(default=10.0, gt=0.0, le=120.0)
    rate_limit_requests_per_second: float = Field(default=5.0, gt=0.0, le=50.0)
    max_redirects: int = Field(default=5, ge=0, le=10)
    user_agent: str = "Forgevulner/0.1 (Authorized Educational Security Scanner)"

    log_level: str = "INFO"
    audit_log_path: Path = PROJECT_ROOT / "logs" / "audit.log"

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    return Settings()
