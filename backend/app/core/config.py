"""Application configuration using Pydantic Settings v2."""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Centralized configuration for IMS Copilot API and Streaming Workers."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_prefix="IMS_COPILOT_",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "vijayshark"
    app_version: str = "1.0.0"
    environment: Literal["development", "staging", "production"] = "production"
    debug: bool = False
    api_v1_prefix: str = "/api/v1"

    # Database (PostgreSQL)
    database_url: str = Field(
        default="postgresql+asyncpg://imscopilot:imscopilot@postgres:5432/imscopilot"
    )
    sync_database_url: str = Field(
        default="postgresql+psycopg://imscopilot:imscopilot@postgres:5432/imscopilot"
    )
    db_pool_size: int = 30
    db_max_overflow: int = 20

    # Redis & Celery
    redis_url: str = Field(default="redis://redis:6379/0")
    celery_broker_url: str = Field(default="redis://redis:6379/1")
    celery_result_backend: str = Field(default="redis://redis:6379/2")

    # Elasticsearch
    elasticsearch_url: str = Field(default="http://elasticsearch:9200")
    elasticsearch_index: str = "ims_copilot_sessions"
    elasticsearch_enabled: bool = True

    # Storage & Streaming Ingestion (100 MB - 100 GB+)
    captures_dir: Path = Path("/data/captures")
    max_upload_size_bytes: int = 120 * 1024 * 1024 * 1024  # 120 GB ceiling
    default_chunk_size_bytes: int = 32 * 1024 * 1024       # 32 MB chunks
    tshark_bin: str = "tshark"
    stream_batch_size: int = 2000
    tshark_read_buffer_bytes: int = 4 * 1024 * 1024        # 4 MB pipe read buffer

    # Correlation Windows
    diameter_correlation_window_sec: float = 5.0

    # AI Copilot LLM Provider (optional; deterministic telecom engine always active)
    llm_provider: Literal["deterministic", "openai", "ollama"] = "deterministic"
    llm_api_base: str = "https://api.openai.com/v1"
    llm_api_key: str = ""
    llm_model: str = "gpt-4o-mini"
    llm_timeout_sec: float = 20.0

    # CORS
    cors_origins: list[str] = ["http://localhost:3000", "http://127.0.0.1:3000", "*"]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings instance."""
    settings = Settings()
    settings.captures_dir.mkdir(parents=True, exist_ok=True)
    return settings
