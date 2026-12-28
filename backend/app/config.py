from pydantic_settings import BaseSettings, SettingsConfigDict
from pathlib import Path


class Settings(BaseSettings):
    app_name: str = "BugHunter Pro"
    app_version: str = "0.1.0"
    api_prefix: str = "/api/v1"
    debug: bool = True
    database_url: str = "sqlite:///./bughunter.db"
    storage_dir: str = "./storage"
    reports_dir: str = "./reports"
    allow_private_targets: bool = False
    default_rate_limit_rps: float = 2.0
    request_timeout_seconds: int = 15
    max_scan_pages: int = 25

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")


settings = Settings()
Path(settings.storage_dir).mkdir(parents=True, exist_ok=True)
Path(settings.reports_dir).mkdir(parents=True, exist_ok=True)
