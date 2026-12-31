from pydantic_settings import BaseSettings, SettingsConfigDict
from pathlib import Path

# Canonical backend paths: independent of the current working directory so that
# launching uvicorn from the repo root never creates a second root-level DB.
_BACKEND_DIR = Path(__file__).resolve().parents[1]


class Settings(BaseSettings):
    app_name: str = "BugHunter Pro"
    app_version: str = "0.1.0"
    api_prefix: str = "/api/v1"
    debug: bool = True
    database_url: str = f"sqlite:///{(_BACKEND_DIR / 'bughunter.db').as_posix()}"
    storage_dir: str = str(_BACKEND_DIR / "storage")
    reports_dir: str = str(_BACKEND_DIR / "reports")
    allow_private_targets: bool = False
    default_rate_limit_rps: float = 2.0
    request_timeout_seconds: int = 15
    max_scan_pages: int = 25
    jwt_secret_key: str = ""
    jwt_access_token_minutes: int = 30
    jwt_refresh_token_days: int = 30
    login_max_failed_attempts: int = 5
    login_lockout_minutes: int = 15
    login_ip_max_attempts: int = 10
    login_ip_window_seconds: int = 60

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")


settings = Settings()
Path(settings.storage_dir).mkdir(parents=True, exist_ok=True)
Path(settings.reports_dir).mkdir(parents=True, exist_ok=True)



