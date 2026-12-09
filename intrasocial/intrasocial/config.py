"""Runtime configuration for IntraSocial."""

from __future__ import annotations

import logging
import os
import secrets
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger(__name__)

_EPHEMERAL_SECRET = secrets.token_urlsafe(32)

_ENV_PATH = Path(__file__).resolve().parent.parent / ".env"


def _load_env_file() -> None:
    """Load KEY=VALUE pairs from .env into os.environ without overwriting existing vars.

    Standard-library only. Secret values are never printed or returned.
    """
    if not _ENV_PATH.is_file():
        return
    try:
        for raw_line in _ENV_PATH.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value
    except OSError:
        logger.warning("Could not read .env file at %s", _ENV_PATH)


@dataclass(frozen=True, slots=True)
class Settings:
    db_path: str
    auth_secret: str
    webhook_secret: str
    api_url: str
    weather_lat: float
    weather_lon: float
    rss_url: str
    token_ttl_seconds: int = 86_400


def get_settings() -> Settings:
    _load_env_file()
    auth_secret_value = os.getenv("INTRASOCIAL_AUTH_SECRET") or _EPHEMERAL_SECRET
    if not os.getenv("INTRASOCIAL_AUTH_SECRET"):
        logger.warning(
            "INTRASOCIAL_AUTH_SECRET is not set; using an ephemeral secret. "
            "All bearer sessions will be invalidated when the server restarts. "
            "Set INTRASOCIAL_AUTH_SECRET to a stable value for persistent sessions."
        )

    return Settings(
        db_path=os.getenv("INTRASOCIAL_DB_PATH", "intrasocial.db"),
        auth_secret=auth_secret_value,
        webhook_secret=os.getenv("INTRASOCIAL_WEBHOOK_SECRET", ""),
        api_url=os.getenv("INTRASOCIAL_API_URL", "http://127.0.0.1:8000"),
        weather_lat=float(os.getenv("INTRASOCIAL_WEATHER_LAT", "37.7749")),
        weather_lon=float(os.getenv("INTRASOCIAL_WEATHER_LON", "-122.4194")),
        rss_url=os.getenv("INTRASOCIAL_RSS_URL", "https://hnrss.org/newest?count=5"),
    )
