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

    @property
    def rejects_dir(self) -> Path:
        return self.datasets_dir / "processed/rejects"


settings = Settings()
