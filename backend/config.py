from functools import lru_cache
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application configuration loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "VaultGuard Backend"
    ENVIRONMENT: str = "production"

    # Database
    DATABASE_URL: str = Field(
        ...,
        description="PostgreSQL connection string (Supabase compatible).",
    )

    # Auth / JWT
    JWT_SECRET: str = Field(
        ...,
        min_length=16,
        description="Secret key used to sign JWT access tokens.",
    )
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24  # 24 hours

    # CORS
    ALLOWED_ORIGINS: str = Field(
        default="http://localhost:5173",
        description="Comma-separated list of allowed CORS origins.",
    )

    # Email Alerts (Resend)
    RESEND_API_KEY: str | None = None
    FROM_EMAIL: str = "alerts@vaultguard.local"
    ALERT_COOLDOWN_SECONDS: int = 600  # 10 minutes

    # Ingest Limits
    MAX_INGEST_BYTES: int = 2 * 1024 * 1024  # 2 MB
    MAX_INGEST_EVENTS: int = 500

    @property
    def cors_origins(self) -> List[str]:
        """Parse ALLOWED_ORIGINS into a clean list, rejecting wildcard '*'."""
        origins = [
            origin.strip().rstrip("/")
            for origin in self.ALLOWED_ORIGINS.split(",")
            if origin.strip() and origin.strip() != "*"
        ]
        return origins


@lru_cache
def get_settings() -> Settings:
    return Settings()
