from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Application settings, read from environment variables."""

    database_url: str
    # Signs access tokens. Anyone who knows it can log in as any user.
    auth_secret: SecretStr = Field(min_length=32)
    token_minutes: int = Field(default=30, ge=1, le=1440)
    log_level: str = "INFO"
    datasets_dir: Path = Path("/datasets")
    reports_dir: Path = Path("/reports")

    # Only needed to run agents with a real model.
    gemini_api_key: SecretStr | None = None
    # Limits for one agent in one run.
    agent_max_tool_calls: int = Field(default=15, ge=1)
    agent_max_tokens: int = Field(default=300_000, ge=1_000)
    agent_max_seconds: int = Field(default=300, ge=1)

    @property
    def rejects_dir(self) -> Path:
        return self.datasets_dir / "processed/rejects"


settings = Settings()
