from functools import lru_cache
from typing import Annotated, Literal
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables and `.env`."""

    APP_NAME: str = "grumat"
    APP_ENV: Literal["development", "staging", "production", "test"] = "development"
    DEBUG: bool = True
    LOG_LEVEL: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    API_V1_PREFIX: str = "/api/v1"

    CORS_ORIGINS: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["http://localhost:3000"]
    )

    DATABASE_URL: str = ""

    SECRET_KEY: str = ""
    JWT_ALGORITHM: Literal["HS256", "HS384", "HS512"] = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    REFRESH_COOKIE_NAME: str = "grumat_refresh_token"
    REFRESH_COOKIE_SAMESITE: Literal["lax", "strict", "none"] = "lax"
    PASSWORD_RESET_TOKEN_EXPIRE_MINUTES: int = 30
    FRONTEND_URL: str = "http://localhost:3000"
    EMAIL_BACKEND: Literal["dev", "noop"] = "dev"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    @field_validator("DATABASE_URL", mode="before")
    @classmethod
    def normalize_database_url(cls, value: str) -> str:
        """Convert standard Postgres/Neon URLs into asyncpg-compatible URLs."""
        if not isinstance(value, str):
            return value
        raw = value.strip()
        if not raw:
            return raw

        parts = urlsplit(raw)
        scheme = (
            "postgresql+asyncpg"
            if parts.scheme in {"postgres", "postgresql"}
            else parts.scheme
        )

        query_params = dict(parse_qsl(parts.query, keep_blank_values=True))
        sslmode = query_params.pop("sslmode", None)
        query_params.pop("channel_binding", None)
        if sslmode and "ssl" not in query_params:
            query_params["ssl"] = sslmode

        return urlunsplit(
            (scheme, parts.netloc, parts.path, urlencode(query_params), parts.fragment)
        )

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def parse_cors_origins(cls, value: str | list[str]) -> list[str]:
        """Support comma-separated CORS origins or a JSON list in env vars."""
        if isinstance(value, str):
            return [origin.strip() for origin in value.split(",") if origin.strip()]
        return value

    @model_validator(mode="after")
    def validate_production_settings(self) -> "Settings":
        """Enforce stricter defaults and disallow wildcard CORS in production."""
        if self.APP_ENV == "production":
            if "*" in self.CORS_ORIGINS:
                raise ValueError("Wildcard CORS origins ('*') are not allowed in production.")
            if self.DEBUG:
                raise ValueError("DEBUG must be false in production.")
            if len(self.SECRET_KEY.strip()) < 32:
                raise ValueError("SECRET_KEY must be at least 32 characters in production.")
        return self

    @property
    def is_production(self) -> bool:
        """Return True when running in the production environment."""
        return self.APP_ENV == "production"

    @property
    def is_development(self) -> bool:
        """Return True when running in the development environment."""
        return self.APP_ENV == "development"


@lru_cache
def get_settings() -> Settings:
    """Return a cached application settings instance."""
    return Settings()


settings = get_settings()
