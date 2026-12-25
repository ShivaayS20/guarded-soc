from pathlib import Path

from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Application settings, read from environment variables."""

    database_url: str
    log_level: str = "INFO"
    datasets_dir: Path = Path("/datasets")
    reports_dir: Path = Path("/reports")

    @property
    def rejects_dir(self) -> Path:
        return self.datasets_dir / "processed/rejects"


settings = Settings()
