"""Application configuration loaded from environment variables and `.env`."""

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for VeritasPulse."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    groq_api_key: str = ""
    tavily_api_key: str = ""
    brave_search_api_key: str = ""
    google_fact_check_api_key: str = ""
    fallback_webhook_url: str = ""

    groq_model: str = "openai/gpt-oss-120b"
    groq_temperature: float = Field(default=0.1, ge=0.0, le=2.0)
    groq_max_tokens: int = Field(default=600, ge=1, le=8192)
    max_input_chars: int = Field(default=1500, ge=1)
    memory_window_length: int = Field(default=4, ge=0)

    retry_max_attempts: int = Field(default=3, ge=1, le=5)
    retry_wait_ms: int = Field(default=3000, ge=0, le=30000)
    max_agent_iterations: int = Field(default=5, ge=1, le=10)
    http_timeout_seconds: float = Field(default=10.0, gt=0.0)


def get_settings() -> Settings:
    """Return a fresh Settings instance."""
    return Settings()
