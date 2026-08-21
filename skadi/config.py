"""External configuration. Secrets come only from the environment."""

from __future__ import annotations

from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


def project_root() -> Path:
    """Return the repository root (parent of the ``skadi`` package)."""
    return Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        extra="ignore",
        populate_by_name=True,
        case_sensitive=False,
    )

    nvd_api_key: str | None = Field(default=None, validation_alias="NVD_API_KEY")
    webhook_url: str | None = Field(default=None, validation_alias="SKADI_WEBHOOK_URL")
    webhook_on_high: bool = Field(default=False, validation_alias="SKADI_WEBHOOK_ON_HIGH")
    data_dir: Path = Field(default_factory=lambda: project_root() / "data")
    reports_dir: Path = Field(default_factory=lambda: project_root() / "reports")
    command_timeout: int = 30
    http_timeout: int = 20

    @property
    def local_database_path(self) -> Path:
        return self.data_dir / "vulnerabilities.json"

    @property
    def nvd_cache_dir(self) -> Path:
        return self.data_dir / "cache" / "nvd"


def load_settings() -> Settings:
    return Settings()
