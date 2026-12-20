from dataclasses import dataclass
from functools import lru_cache
import os
from pathlib import Path


def _load_dotenv_if_present() -> None:
    env_path = Path(".env")
    if not env_path.exists():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


@dataclass(frozen=True)
class Settings:
    app_name: str
    app_env: str
    request_timeout_seconds: float
    max_redirects: int
    max_qr_file_bytes: int
    safe_browsing_api_key: str
    urlhaus_enabled: bool


@lru_cache
def get_settings() -> Settings:
    _load_dotenv_if_present()
    return Settings(
        app_name=os.getenv("APP_NAME", "SafeHop"),
        app_env=os.getenv("APP_ENV", "development"),
        request_timeout_seconds=float(os.getenv("REQUEST_TIMEOUT_SECONDS", "8.0")),
        max_redirects=int(os.getenv("MAX_REDIRECTS", "10")),
        max_qr_file_bytes=int(os.getenv("MAX_QR_FILE_BYTES", str(5 * 1024 * 1024))),
        safe_browsing_api_key=os.getenv("SAFE_BROWSING_API_KEY", ""),
        urlhaus_enabled=os.getenv("URLHAUS_ENABLED", "true").lower() == "true",
    )
