"""Centralised configuration loaded from environment variables."""
from __future__ import annotations

import os

try:
    from dotenv import load_dotenv

    load_dotenv()
except Exception:  # dotenv is optional in production
    pass


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        return default


def _float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        return default


def _bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() not in {"0", "false", "no", "off", ""}


BOT_TOKEN: str = os.getenv("BOT_TOKEN", "").strip()
GROUP_ID: int = _int("GROUP_ID", -1004358364327)
ADMIN_ID: int = _int("ADMIN_ID", 5010778910)

# Lifetime working-proxy database + daily recheck schedule
LIFETIME_DB_PATH: str = os.getenv(
    "LIFETIME_DB_PATH",
    os.path.join(os.path.dirname(__file__), "lifetime_proxies.sqlite3"),
).strip()
DAILY_LOG_HOUR: int = min(23, max(0, _int("DAILY_LOG_HOUR", 21)))
DAILY_LOG_MINUTE: int = min(59, max(0, _int("DAILY_LOG_MINUTE", 0)))
DAILY_LOG_TIMEZONE: str = os.getenv(
    "DAILY_LOG_TIMEZONE", "Asia/Kolkata"
).strip() or "Asia/Kolkata"

# Keep-alive / web server
RENDER_EXTERNAL_URL: str = os.getenv("RENDER_EXTERNAL_URL", "").strip().rstrip("/")
PORT: int = _int("PORT", 10000)
KEEPALIVE_INTERVAL: int = _int("KEEPALIVE_INTERVAL", 480)

# Checker tuning
CHECK_TIMEOUT: int = max(1, _int("CHECK_TIMEOUT", 12))
CONNECT_TIMEOUT: int = max(1, _int("CONNECT_TIMEOUT", 5))
READ_TIMEOUT: int = max(1, _int("READ_TIMEOUT", 7))
ROTATION_TIMEOUT: int = max(1, _int("ROTATION_TIMEOUT", 3))
MAX_CONCURRENCY: int = max(1, _int("MAX_CONCURRENCY", 500))
BATCH_CONCURRENCY: int = max(1, _int("BATCH_CONCURRENCY", 250))
TOP_N: int = _int("TOP_N", 10)

# Fast fail tuning
# A cheap protocol-independent TCP connect first: unreachable hosts are pruned
# in ~PROBE_TIMEOUT instead of burning every protocol timeout.
TCP_PROBE_ENABLED: bool = _bool("TCP_PROBE_ENABLED", True)
PROBE_TIMEOUT: float = max(0.2, _float("PROBE_TIMEOUT", 3.0))
# Protocols are attempted in a staggered race: the next one starts when the
# current one fails or after PROTOCOL_STAGGER seconds, whichever happens first.
PROTOCOL_STAGGER: float = max(0.0, _float("PROTOCOL_STAGGER", 2.0))
# How often the live dashboard may edit its Telegram message.
PROGRESS_INTERVAL: float = max(0.5, _float("PROGRESS_INTERVAL", 2.0))

# Dead-proxy recheck. A proxy that failed the first pass is checked again with
# a more generous budget before results are reported, so transient network or
# judge hiccups do not turn live proxies into false "dead" entries.
RECHECK_ATTEMPTS: int = max(0, _int("RECHECK_ATTEMPTS", 1))
RECHECK_TIMEOUT: int = max(1, _int("RECHECK_TIMEOUT", 15))
RECHECK_CONNECT_TIMEOUT: int = max(1, _int("RECHECK_CONNECT_TIMEOUT", 8))
RECHECK_READ_TIMEOUT: int = max(1, _int("RECHECK_READ_TIMEOUT", 10))
RECHECK_PROBE_TIMEOUT: float = max(0.2, _float("RECHECK_PROBE_TIMEOUT", 5.0))

# Judge endpoints used to validate proxies and read the exit IP.
JUDGE_URLS = [
    "http://ip-api.com/json/?fields=status,country,countryCode,region,city,isp,org,as,proxy,hosting,query",
    "http://httpbin.org/ip",
]
# Lightweight IP-echo endpoint used for rotating detection (fast, tiny body).
ROTATE_ECHO_URL = "http://api.ipify.org/?format=json"


def validate() -> None:
    if not BOT_TOKEN:
        raise SystemExit(
            "BOT_TOKEN is not set. Add it to your .env file or Render environment."
        )
