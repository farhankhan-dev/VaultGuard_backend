from functools import lru_cache
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
\

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "VaultGuard Backend"
    ENVIRONMENT: str = "production"


    DATABASE_URL: str = Field(
        ...,
        description="PostgreSQL connection string (Supabase compatible).",
    )


    JWT_SECRET: str = Field(
        ...,
        min_length=16,
        description="Secret key used to sign JWT access tokens.",
    )
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24


    ALLOWED_ORIGINS: str = Field(
        default="http://localhost:5173",
        description="Comma-separated list of allowed CORS origins.",
    )


    RESEND_API_KEY: str | None = None
    FROM_EMAIL: str = "alerts@vaultguard.local"
    ALERT_COOLDOWN_SECONDS: int = 600


    MAX_INGEST_BYTES: int = 2 * 1024 * 1024
    MAX_INGEST_EVENTS: int = 500

    @property
    def cors_origins(self) -> List[str]:
        \
        origins = [
            origin.strip().rstrip("/")
            for origin in self.ALLOWED_ORIGINS.split(",")
            if origin.strip() and origin.strip() != "*"
        ]
        return origins


@lru_cache
def get_settings() -> Settings:
    return Settings()
