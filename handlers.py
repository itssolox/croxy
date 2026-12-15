"""Core Telegram command & message handlers for the proxy checker."""
from __future__ import annotations

import asyncio
from collections import Counter, deque
from html import escape
from dataclasses import dataclass
import io
import json
import logging
import math
import os
import secrets
import time
from typing import Any

from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.constants import ChatAction, ParseMode
from telegram.error import BadRequest, RetryAfter
from telegram.ext import ContextTypes

import admin
import config
from checker import CheckResult, Protocol, check_all, group_and_rank
from delivery import send_logs_album
from formatting import (
    build_category_message,
    build_fastest_message,
    build_forward_summary,
    build_summary,
    build_txt_export,
    flag_emoji,
)
from parser import ParsedProxy, parse_proxies
from lifetime_store import lifetime_store
from storage import store

_RESULT_TTL_SECONDS = 30 * 60
_RESULT_CACHE_MAX = 100
_RESULT_SESSION_PATH = os.getenv(
    "RESULT_SESSION_PATH",
    os.path.join(os.path.dirname(__file__), "result_sessions.json"),
)
_RESULT_DATABASE_URL = os.getenv("RESULT_DATABASE_URL", "").strip()
_RESULT_TABLE = "proxy_result_sessions"
_RESULT_CATEGORIES = (
    "residential",
    "http",
    "socks5",
    "rotating",
    "socks4",
    "datacenter",
)

logger = logging.getLogger(__name__)


@dataclass
class _ResultSession:
    owner_id: int | None
    allowed_chat_ids: frozenset[int]
    summary: str
    groups: dict[str, list[CheckResult]]
    working: list[CheckResult]
    expires_at: float


@dataclass
class _CheckJob:
    """A live check a user can stop from the progress message."""

    event: asyncio.Event
    owner_id: int
    chat_id: int


_active_check_jobs: dict[str, _CheckJob] = {}


def _serialize_check_result(result: CheckResult) -> dict[str, Any]:
    """Convert a checked proxy to the safe JSON shape used for result menus."""
    return {
        "proxy": {
            "host": result.proxy.host,
            "port": result.proxy.port,
            "username": result.proxy.username,
            "password": result.proxy.password,
            "scheme_hint": result.proxy.scheme_hint,
        },
        "working": result.working,
        "protocol": result.protocol.value if result.protocol else None,
        "latency_ms": result.latency_ms,
        "exit_ip": result.exit_ip,
        "country": result.country,
        "country_code": result.country_code,
        "city": result.city,
        "isp": result.isp,
        "org": result.org,
        "is_datacenter": result.is_datacenter,
        "is_residential": result.is_residential,
        "is_rotating": result.is_rotating,
        "error": result.error,
    }


def _deserialize_check_result(data: object) -> CheckResult:
    """Restore a checked proxy from a persisted result-menu record."""
    if not isinstance(data, dict):
        raise ValueError("Result is not an object")
    proxy_data = data.get("proxy")
    if not isinstance(proxy_data, dict):
        raise ValueError("Result is missing proxy data")

    host = proxy_data.get("host")
    port = proxy_data.get("port")
    if not isinstance(host, str) or not isinstance(port, int) or not 0 < port <= 65535:
        raise ValueError("Result has an invalid proxy address")

    protocol_value = data.get("protocol")
    if protocol_value is not None and protocol_value not in {p.value for p in Protocol}:
        raise ValueError("Result has an invalid protocol")

    def optional_string(value: object) -> str | None:
        return value if isinstance(value, str) else None

    return CheckResult(
        proxy=ParsedProxy(
            host=host,
            port=port,
            username=optional_string(proxy_data.get("username")),
            password=optional_string(proxy_data.get("password")),
            scheme_hint=optional_string(proxy_data.get("scheme_hint")),
            raw=optional_string(proxy_data.get("raw")),
        ),
        working=bool(data.get("working")),
        protocol=Protocol(protocol_value) if protocol_value else None,
        latency_ms=data.get("latency_ms")
        if isinstance(data.get("latency_ms"), int)
        else None,
        exit_ip=optional_string(data.get("exit_ip")),
        country=optional_string(data.get("country")),
        country_code=optional_string(data.get("country_code")),
        city=optional_string(data.get("city")),
        isp=optional_string(data.get("isp")),
        org=optional_string(data.get("org")),
        is_datacenter=bool(data.get("is_datacenter")),
        is_residential=bool(data.get("is_residential")),
        is_rotating=bool(data.get("is_rotating")),
        error=optional_string(data.get("error")),
    )


def _serialize_result_session(session: _ResultSession) -> dict[str, Any]:
    return {
        "owner_id": session.owner_id,
        "allowed_chat_ids": sorted(session.allowed_chat_ids),
        "summary": session.summary,
        "working": [_serialize_check_result(result) for result in session.working],
        "expires_at": session.expires_at,
    }


def _deserialize_result_session(data: object) -> _ResultSession:
    if not isinstance(data, dict):
        raise ValueError("Session is not an object")

    owner_id = data.get("owner_id")
    if owner_id is not None and (not isinstance(owner_id, int) or isinstance(owner_id, bool)):
        raise ValueError("Session has an invalid owner")
    allowed_chat_ids = data.get("allowed_chat_ids")
    if not isinstance(allowed_chat_ids, list) or not all(
        isinstance(chat_id, int) and not isinstance(chat_id, bool)
        for chat_id in allowed_chat_ids
    ):
        raise ValueError("Session has invalid allowed chats")
    summary = data.get("summary")
    working_data = data.get("working")
    expires_at = data.get("expires_at")
    if (
        not isinstance(summary, str)
        or not isinstance(working_data, list)
        or not isinstance(expires_at, (int, float))
    ):
        raise ValueError("Session has invalid content")
    expires_at = float(expires_at)
    if (
        not math.isfinite(expires_at)
        or expires_at > time.time() + _RESULT_TTL_SECONDS
    ):
        raise ValueError("Session has an invalid expiry")

    working = [_deserialize_check_result(result) for result in working_data]
    groups, working = group_and_rank(working)
    return _ResultSession(
        owner_id=owner_id,
        allowed_chat_ids=frozenset(allowed_chat_ids),
        summary=summary,
        groups=groups,
        working=working,
        expires_at=expires_at,
    )


def _load_file_result_sessions() -> dict[str, _ResultSession]:
    """Load unexpired sessions from the local fallback file."""
    try:
        with open(_RESULT_SESSION_PATH, "r", encoding="utf-8") as session_file:
            raw_sessions = json.load(session_file)
    except FileNotFoundError:
        return {}
    except (OSError, json.JSONDecodeError) as error:
        logger.warning("Could not load persisted result sessions: %s", error)
        return {}

    if not isinstance(raw_sessions, dict):
        logger.warning("Ignoring result session file with an invalid top-level shape")
        return {}

    now = time.time()
    sessions: dict[str, _ResultSession] = {}
    for session_id, raw_session in raw_sessions.items():
        if not isinstance(session_id, str):
            continue
        try:
            session = _deserialize_result_session(raw_session)
        except (TypeError, ValueError):
            logger.warning("Ignoring invalid persisted result session %r", session_id)
            continue
        if session.expires_at > now:
            sessions[session_id] = session
    return sessions


def _write_result_sessions(sessions: dict[str, _ResultSession]) -> None:
    """Atomically write a given set of short-lived result-menu sessions to disk."""
    directory = os.path.dirname(_RESULT_SESSION_PATH)
    temporary_path = f"{_RESULT_SESSION_PATH}.tmp"
    try:
        if directory:
            os.makedirs(directory, exist_ok=True)
        with open(temporary_path, "w", encoding="utf-8") as session_file:
            os.chmod(temporary_path, 0o600)
            json.dump(
                {
                    session_id: _serialize_result_session(session)
                    for session_id, session in sessions.items()
                },
                session_file,
                separators=(",", ":"),
            )
        os.replace(temporary_path, _RESULT_SESSION_PATH)
    except OSError as error:
        logger.warning("Could not persist result sessions: %s", error)
        try:
            os.unlink(temporary_path)
        except OSError:
            pass


def _open_result_database():
    import psycopg

    return psycopg.connect(_RESULT_DATABASE_URL, connect_timeout=5)


def _ensure_result_table(connection) -> None:
    connection.execute(
        f"""
        CREATE TABLE IF NOT EXISTS {_RESULT_TABLE} (
            session_id TEXT PRIMARY KEY,
            expires_at DOUBLE PRECISION NOT NULL,
            payload JSONB NOT NULL
        )
        """
    )


def _load_database_result_sessions() -> tuple[bool, dict[str, _ResultSession]]:
    """Load the durable Render/Postgres cache; report whether it was reachable."""
    if not _RESULT_DATABASE_URL:
        return False, {}

    now = time.time()
    invalid_ids: list[str] = []
    sessions: dict[str, _ResultSession] = {}
    try:
        with _open_result_database() as connection:
            _ensure_result_table(connection)
            connection.execute(
                f"""
                DELETE FROM {_RESULT_TABLE}
                WHERE expires_at <= %s OR expires_at > %s
                """,
                (now, now + _RESULT_TTL_SECONDS),
            )
            rows = connection.execute(
                f"SELECT session_id, payload FROM {_RESULT_TABLE}"
            ).fetchall()
            for session_id, payload in rows:
                try:
                    session = _deserialize_result_session(payload)
                except (TypeError, ValueError):
                    logger.warning(
                        "Ignoring invalid database result session %r", session_id
                    )
                    invalid_ids.append(session_id)
                    continue
                if session.expires_at > now:
                    sessions[session_id] = session
            if invalid_ids:
                connection.execute(
                    f"DELETE FROM {_RESULT_TABLE} WHERE session_id = ANY(%s)",
                    (invalid_ids,),
                )
    except Exception as error:
        logger.warning("Could not load database result sessions: %s", error)
        return False, {}

    if len(sessions) > _RESULT_CACHE_MAX:
        keep_ids = {
            session_id
            for session_id, _ in sorted(
                sessions.items(),
                key=lambda item: item[1].expires_at,
                reverse=True,
            )[:_RESULT_CACHE_MAX]
        }
        discarded_ids = set(sessions) - keep_ids
        sessions = {
            session_id: session
            for session_id, session in sessions.items()
            if session_id in keep_ids
        }
        _delete_database_result_sessions(discarded_ids)
    return True, sessions


def _save_database_result_sessions(session_ids: set[str]) -> None:
    if not _RESULT_DATABASE_URL or not session_ids:
        return
    rows = [
        (
            session_id,
            _result_sessions[session_id].expires_at,
            json.dumps(
                _serialize_result_session(_result_sessions[session_id]),
                separators=(",", ":"),
            ),
        )
        for session_id in session_ids
        if session_id in _result_sessions
    ]
    if not rows:
        return
    try:
        with _open_result_database() as connection:
            _ensure_result_table(connection)
            with connection.cursor() as cursor:
                cursor.executemany(
                    f"""
                    INSERT INTO {_RESULT_TABLE} (session_id, expires_at, payload)
                    VALUES (%s, %s, %s::jsonb)
                    ON CONFLICT (session_id) DO UPDATE SET
                        expires_at = EXCLUDED.expires_at,
                        payload = EXCLUDED.payload
                    """,
                    rows,
                )
    except Exception as error:
        logger.warning("Could not persist database result sessions: %s", error)


def _delete_database_result_sessions(session_ids: set[str]) -> None:
    if not _RESULT_DATABASE_URL or not session_ids:
        return
    try:
        with _open_result_database() as connection:
            _ensure_result_table(connection)
            connection.execute(
                f"DELETE FROM {_RESULT_TABLE} WHERE session_id = ANY(%s)",
                (list(session_ids),),
            )
    except Exception as error:
        logger.warning("Could not delete database result sessions: %s", error)


def _load_result_sessions() -> dict[str, _ResultSession]:
    """Load durable sessions, falling back to the local file outside Render."""
    database_available, database_sessions = _load_database_result_sessions()
    if database_available:
        _write_result_sessions(database_sessions)
        return database_sessions

    file_sessions = _load_file_result_sessions()
    _write_result_sessions(file_sessions)
    return file_sessions


_result_sessions: dict[str, _ResultSession] = _load_result_sessions()


def _persist_result_sessions(
    saved_ids: set[str] | None = None,
    deleted_ids: set[str] | None = None,
) -> None:
    """Save the local fallback and apply the same changes to durable storage."""
    _write_result_sessions(_result_sessions)
    if saved_ids is None:
        saved_ids = set(_result_sessions)
    _save_database_result_sessions(saved_ids)
    _delete_database_result_sessions(deleted_ids or set())


def _delete_result_sessions(session_ids: set[str]) -> None:
    for session_id in session_ids:
        _result_sessions.pop(session_id, None)
    if session_ids:
        _persist_result_sessions(saved_ids=set(), deleted_ids=session_ids)


def _prune_result_sessions(now: float | None = None) -> None:
    now = time.time() if now is None else now
    expired = [
        session_id
        for session_id, session in _result_sessions.items()
        if session.expires_at <= now
    ]
    _delete_result_sessions(set(expired))


def _store_result_session(
    owner_id: int | None,
    summary: str,
    groups: dict[str, list[CheckResult]],
    working: list[CheckResult],
    allowed_chat_ids: set[int] | frozenset[int] | None = None,
) -> str:
    _prune_result_sessions()
    evicted_ids: set[str] = set()
    while len(_result_sessions) >= _RESULT_CACHE_MAX:
        oldest_id = min(
            _result_sessions,
            key=lambda key: _result_sessions[key].expires_at,
        )
        _result_sessions.pop(oldest_id, None)
        evicted_ids.add(oldest_id)
    session_id = secrets.token_hex(5)
    _result_sessions[session_id] = _ResultSession(
        owner_id=owner_id,
        allowed_chat_ids=frozenset(allowed_chat_ids or ()),
        summary=summary,
        groups=groups,
        working=working,
        expires_at=time.time() + _RESULT_TTL_SECONDS,
    )
    _persist_result_sessions(saved_ids={session_id}, deleted_ids=evicted_ids)
    return session_id


def _get_result_session(session_id: str) -> _ResultSession | None:
    _prune_result_sessions()
    return _result_sessions.get(session_id)


def _result_menu_text(session: _ResultSession) -> str:
    return (
        f"{session.summary}\n\n"
        "🎛 <b>RESULT EXPLORER</b>\n"
        "Pick a category to browse the fastest live proxies (paginated), "
        "open ⚡ Fastest overall, or download the full list."
    )


def _result_menu_markup(
    session_id: str, groups: dict[str, list[CheckResult]]
) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton(
                    f"🏠 Residential ({len(groups.get('residential', []))})",
                    callback_data=f"res:{session_id}:residential",
                ),
                InlineKeyboardButton(
                    f"🌐 HTTP ({len(groups.get('http', []))})",
                    callback_data=f"res:{session_id}:http",
                ),
            ],
            [
                InlineKeyboardButton(
                    f"🧦 SOCKS5 ({len(groups.get('socks5', []))})",
                    callback_data=f"res:{session_id}:socks5",
                ),
                InlineKeyboardButton(
                    f"🔄 Rotating ({len(groups.get('rotating', []))})",
                    callback_data=f"res:{session_id}:rotating",
                ),
            ],
            [
                InlineKeyboardButton(
                    "⚡ Fastest overall",
                    callback_data=f"res:{session_id}:fastest",
                )
            ],
            [
                InlineKeyboardButton(
                    "🗂 More: SOCKS4 / Datacenter",
                    callback_data=f"res:{session_id}:more",
                )
            ],
            [
                InlineKeyboardButton(
                    "📄 Get all live proxies (.txt)",
                    callback_data=f"res:{session_id}:all",
                )
            ],
        ]
    )


def _more_categories_markup(
    session_id: str, groups: dict[str, list[CheckResult]]
) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton(
                    f"🧦 SOCKS4 ({len(groups.get('socks4', []))})",
                    callback_data=f"res:{session_id}:socks4",
                ),
                InlineKeyboardButton(
                    f"🏢 Datacenter ({len(groups.get('datacenter', []))})",
                    callback_data=f"res:{session_id}:datacenter",
                ),
            ],
            [
                InlineKeyboardButton(
                    "⬅️ Back to results",
                    callback_data=f"res:{session_id}:menu",
                )
            ],
            [
                InlineKeyboardButton(
                    "📄 Get all live proxies (.txt)",
                    callback_data=f"res:{session_id}:all",
                )
            ],
        ]
    )


def _category_markup(
    session_id: str,
    category: str,
    offset: int = 0,
    total: int = 0,
    page_size: int = 10,
) -> InlineKeyboardMarkup:
    rows: list[list[InlineKeyboardButton]] = []
    navigation: list[InlineKeyboardButton] = []
    if offset > 0:
        previous = max(0, offset - page_size)
        navigation.append(
            InlineKeyboardButton(
                "⬅️ Prev",
                callback_data=f"res:{session_id}:{category}:{previous}",
            )
        )
    if offset + page_size < total:
        following = offset + page_size
        navigation.append(
            InlineKeyboardButton(
                "Next ➡️",
                callback_data=f"res:{session_id}:{category}:{following}",
            )
        )
    if navigation:
        rows.append(navigation)
    rows.append(
        [
            InlineKeyboardButton(
                "⬅️ Back to results",
                callback_data=f"res:{session_id}:menu",
            )
        ]
    )
    rows.append(
        [
            InlineKeyboardButton(
                "📄 Get all live proxies (.txt)",
                callback_data=f"res:{session_id}:all",
            )
        ]
    )
    return InlineKeyboardMarkup(rows)


def _stop_markup(cancel_token: str) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton(
                    "⏹ Stop checking",
                    callback_data=f"chk:{cancel_token}",
                )
            ]
        ]
    )


WELCOME = (
    "🛰 <b>ADVANCED PROXY CHECKER</b>\n"
    "━━━━━━━━━━━━━━━━━━\n"
    "Just paste proxies in <i>any</i> format — messy text, JSON, .txt files, "
    "with or without auth or scheme. I'll extract, validate and rank them.\n\n"
    "<b>What I detect</b>\n"
    "• Protocol: HTTP / SOCKS4 / SOCKS5\n"
    "• Type: residential / datacenter / rotating\n"
    "• Ping (latency), country & ISP\n\n"
    "<b>How to use</b>\n"
    "• Paste proxies or send a .txt / .json file\n"
    "• Browse category buttons, fastest first\n"
    "• Live proxies get forwarded automatically\n\n"
    "Admin: use /lifetime to download the saved lifetime list.\n\n"
    "No limits. No cooldown. ⚡"
)


async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    store.touch_user(user.id, user.full_name)
    await update.effective_message.reply_text(WELCOME, parse_mode=ParseMode.HTML)


async def cmd_help(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.effective_message.reply_text(WELCOME, parse_mode=ParseMode.HTML)


async def cmd_addproxy(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Accept /addproxy followed by any supported proxy text format."""
    await handle_message(update, context)


async def cmd_lifetime(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Send the current lifetime-hit list to the administrator."""
    user = update.effective_user
    if not user or not admin.is_admin(user.id):
        return
    try:
        lines = await asyncio.to_thread(lifetime_store.export_lines)
    except Exception as error:
        logger.warning("Could not read lifetime proxies: %s", error)
        await update.effective_message.reply_text(
            "Could not read the lifetime proxy database right now."
        )
        return
    if not lines:
        await update.effective_message.reply_text(
            "No lifetime working proxies have been recorded yet."
        )
        return

    filename = f"lifetime_working_proxies_{len(lines)}.txt"
    document = io.BytesIO(("\n".join(lines) + "\n").encode("utf-8"))
    document.name = filename
    await update.effective_message.reply_document(
        document=document,
        filename=filename,
        caption=(
            "🗃 <b>Lifetime working proxies</b>\n"
            f"✅ Unique proxies: <b>{len(lines)}</b>"
        ),
        parse_mode=ParseMode.HTML,
    )


async def cmd_cancel(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    context.user_data.pop("awaiting_broadcast", None)
    await update.effective_message.reply_text("Cancelled.")


async def cmd_ban(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not admin.is_admin(update.effective_user.id):
        return
    if not context.args:
        await update.effective_message.reply_text("Usage: /ban <user_id>")
        return
    try:
        uid = int(context.args[0])
    except ValueError:
        await update.effective_message.reply_text("Invalid user id.")
        return
    store.ban(uid)
    await update.effective_message.reply_text(f"🚫 Banned <code>{uid}</code>.", parse_mode=ParseMode.HTML)


async def cmd_unban(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not admin.is_admin(update.effective_user.id):
        return
    if not context.args:
        await update.effective_message.reply_text("Usage: /unban <user_id>")
        return
    try:
        uid = int(context.args[0])
    except ValueError:
        await update.effective_message.reply_text("Invalid user id.")
        return
    store.unban(uid)
    await update.effective_message.reply_text(f"✅ Unbanned <code>{uid}</code>.", parse_mode=ParseMode.HTML)


async def _extract_text(update: Update, context: ContextTypes.DEFAULT_TYPE) -> str:
    """Pull raw text from a message and/or an attached document."""
    msg = update.effective_message
    text = msg.text or msg.caption or ""
    if msg.document:
        doc = msg.document
        # only try to read reasonably sized text-ish files
        if doc.file_size is None or doc.file_size <= 20 * 1024 * 1024:
            try:
                f = await doc.get_file()
                data = await f.download_as_bytearray()
                text += "\n" + data.decode("utf-8", errors="ignore")
            except Exception as exc:
                raise ValueError("Could not download this file. Please try uploading it again.") from exc
        else:
            raise ValueError("Please split files larger than 20 MB before uploading.")
    return text


class LiveProgress:
    """Advanced live dashboard streamed into one Telegram message.

    Shows a progress bar, ETA, throughput, protocol/type/country breakdowns,
    the fastest proxy so far and a live feed of fresh winners. Edits are
    throttled and RetryAfter-aware so Telegram flooding never slows checking.
    """

    _BAR_WIDTH = 12

    def __init__(self, message, cancel_token: str | None = None):
        self.message = message
        self.cancel_token = cancel_token
        self.started = time.perf_counter()
        self.live = 0
        self.protocols = Counter()
        self.types = Counter()
        self.countries = Counter()
        self.recent = deque(maxlen=5)
        self.fastest = deque(maxlen=3)
        self.retry_at = 0.0
        self._last_tick = self.started
        self._last_done = 0
        self._speed = 0.0
        self.recheck_active = False
        self.recheck_done = 0
        self.recheck_total = 0
        self.recheck_found = 0
        self.recheck_attempt = 1
        self.recheck_attempts = 1

    def begin_recheck(self, total: int, attempt: int, attempts: int) -> None:
        """Switch the dashboard to the dead-proxy recheck phase."""
        self.recheck_active = True
        self.recheck_total = total
        self.recheck_done = 0
        self.recheck_found = 0
        self.recheck_attempt = attempt
        self.recheck_attempts = attempts

    def recheck_step(self, done: int, found: int) -> None:
        self.recheck_done = done
        self.recheck_found = found

    def finish_recheck(self) -> None:
        self.recheck_active = False

    def markup(self):
        return _stop_markup(self.cancel_token) if self.cancel_token else None

    def record(self, result):
        if not result.working:
            return
        self.live += 1
        protocol = result.protocol.value if result.protocol else "unknown"
        self.protocols[protocol] += 1
        if result.is_residential:
            self.types["residential"] += 1
        if result.is_datacenter:
            self.types["datacenter"] += 1
        if result.is_rotating:
            self.types["rotating"] += 1
        if result.country_code:
            self.countries[result.country_code.upper()] += 1

        # Live previews never expose credentials.
        location = flag_emoji(result.country_code) or "🌐"
        host = result.proxy.host
        if len(host) > 26:
            host = host[:23] + "…"
        address = f"{host}:{result.proxy.port}"
        latency = result.latency_ms if result.latency_ms is not None else "?"
        self.recent.appendleft(
            f"{escape(address)} | {protocol.upper()} | {location} | {latency}ms"
        )
        if result.latency_ms is not None:
            entries = list(self.fastest)
            entries.append((result.latency_ms, address, location))
            entries.sort(key=lambda item: item[0])
            self.fastest = deque(entries[:3], maxlen=3)

    def _render(self, done: int, total: int) -> str:
        now = time.perf_counter()
        elapsed = max(now - self.started, 0.001)
        tick = now - self._last_tick
        if tick >= 0.5:
            instant = (done - self._last_done) / tick
            self._speed = (
                instant
                if self._speed <= 0
                else self._speed * 0.65 + instant * 0.35
            )
            self._last_tick = now
            self._last_done = done
        rate = self._speed
        remaining = max(0, total - done)
        eta = f"{remaining / rate:.0f}s" if rate > 0.5 else "…"
        fraction = done / total if total else 1.0
        filled = int(fraction * self._BAR_WIDTH)
        bar = "█" * filled + "░" * (self._BAR_WIDTH - filled)
        dead = done - self.live
        success = (self.live / done * 100) if done else 0.0
        top_countries = (
            ", ".join(
                f"{code} {count}"
                for code, count in self.countries.most_common(3)
            )
            or "—"
        )
        fastest = "—"
        if self.fastest:
            milliseconds, address, location = self.fastest[0]
            fastest = f"{milliseconds}ms  {location} {escape(address)}"
        preview = "\n".join(self.recent) or "Waiting for the first live result…"
        if self.recheck_active:
            title = "🔁 <b>RECHECKING DEAD PROXIES</b>"
            phase = (
                f"🔁 Rechecked <b>{self.recheck_done:,} / "
                f"{self.recheck_total:,}</b>"
                f"   🟢 Recovered <b>{self.recheck_found:,}</b>"
                f"   (attempt {self.recheck_attempt}/{self.recheck_attempts})\n"
            )
        else:
            title = "⚡ <b>LIVE PROXY SCANNER</b>"
            phase = (
                f"🚀 <b>{rate:,.0f}/s</b>   ⏱ {elapsed:.0f}s   "
                f"ETA <b>{eta}</b>\n"
            )
        return (
            f"{title}\n"
            "━━━━━━━━━━━━━━━━━━\n"
            f"<code>{bar}</code> <b>{fraction * 100:.1f}%</b>\n"
            f"🔎 Checked <b>{done:,} / {total:,}</b>   ⏳ {remaining:,} left\n"
            f"🟢 Live <b>{self.live:,}</b>   🔴 Dead <b>{dead:,}</b>"
            f"   📈 {success:.1f}%\n"
            f"{phase}"
            "━━━━━━━━━━━━━━━━━━\n"
            f"🌐 HTTP {self.protocols['http']:,}   🧦 S5 "
            f"{self.protocols['socks5']:,}   🧦 S4 {self.protocols['socks4']:,}\n"
            f"🏠 Res {self.types['residential']:,}   🏢 DC "
            f"{self.types['datacenter']:,}   🔄 Rot {self.types['rotating']:,}\n"
            f"🌍 Top: {escape(top_countries)}\n"
            "━━━━━━━━━━━━━━━━━━\n"
            f"🏆 Fastest: <b>{fastest}</b>\n"
            "🟢 <b>Latest live</b>\n"
            f"<code>{preview}</code>"
        )

    async def __call__(self, done, total):
        now = time.perf_counter()
        if now < self.retry_at:
            return
        text = self._render(done, total)
        try:
            await self.message.edit_text(
                text,
                parse_mode="HTML",
                reply_markup=self.markup(),
            )
        except RetryAfter as exc:
            delay = exc.retry_after
            seconds = delay.total_seconds() if hasattr(delay, "total_seconds") else delay
            self.retry_at = time.perf_counter() + seconds
        except BadRequest:
            pass
        except Exception:
            pass


async def handle_message(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if store.is_banned(user.id):
        return

    # Admin broadcast composing takes priority.
    if await admin.handle_broadcast_message(update, context):
        return

    store.touch_user(user.id, user.full_name)
    try:
        text = await _extract_text(update, context)
    except ValueError as exc:
        await update.effective_message.reply_text(str(exc))
        return
    proxies = await asyncio.to_thread(parse_proxies, text)

    if not proxies:
        # Don't spam group chats with "no proxies" — only reply in private.
        if update.effective_chat.type == "private":
            await update.effective_message.reply_text(
                "🤔 I couldn't find any proxies in that. Paste them in any format "
                "(ip:port, user:pass@ip:port, scheme://…, JSON, or a .txt file)."
            )
        return

    chat_id = update.effective_chat.id
    await context.bot.send_chat_action(chat_id, ChatAction.TYPING)

    cancel_token = secrets.token_hex(6)
    cancel_event = asyncio.Event()
    _active_check_jobs[cancel_token] = _CheckJob(
        event=cancel_event, owner_id=user.id, chat_id=chat_id
    )
    status_msg = await update.effective_message.reply_text(
        f"🔍 Extracted <b>{len(proxies):,}</b> proxies.\n"
        "🚀 Launching the parallel scan — live stats stream below."
        + (
            "\n♻️ Failed proxies are rechecked automatically before the "
            "final results are posted."
            if config.RECHECK_ATTEMPTS
            else ""
        ),
        parse_mode=ParseMode.HTML,
        reply_markup=_stop_markup(cancel_token),
    )

    progress = LiveProgress(status_msg, cancel_token=cancel_token)

    started = time.perf_counter()
    try:
        results = await check_all(
            proxies, progress, cancel_event=cancel_event
        )
    finally:
        _active_check_jobs.pop(cancel_token, None)
    elapsed = time.perf_counter() - started

    groups, working = group_and_rank(results)
    store.record_check(user.id, len(results), len(working))

    stopped = cancel_event.is_set() and len(results) < len(proxies)
    summary = build_summary(
        len(results),
        working,
        elapsed,
        stopped=stopped,
        extracted=len(proxies),
    )

    # Summary
    if working:
        result_session_id = _store_result_session(
            owner_id=user.id,
            summary=summary,
            groups=groups,
            working=working,
        )
        result_session = _result_sessions[result_session_id]
        result_text = _result_menu_text(result_session)
        result_markup = _result_menu_markup(result_session_id, groups)
    else:
        where = "the portion checked" if stopped else "that batch"
        result_text = f"{summary}\n\n😔 No live proxies found in {where}."
        result_markup = None

    try:
        await status_msg.edit_text(
            result_text,
            parse_mode=ParseMode.HTML,
            reply_markup=result_markup,
        )
    except Exception:
        await update.effective_message.reply_text(
            result_text,
            parse_mode=ParseMode.HTML,
            reply_markup=result_markup,
        )

    # Persist every parsed proxy, including failed checks and credentials. This
    # is independent of Telegram delivery so a temporary logs failure cannot
    # lose the check history.
    try:
        await asyncio.to_thread(lifetime_store.add_working, results)
    except Exception as error:
        logger.warning("Could not save proxy check batch: %s", error)

    # The logs album contains the complete checked batch; admin forwarding keeps
    # its existing live-only filters.
    logs_delivered = await _forward_live(
        context,
        working,
        user.full_name,
        origin_chat_id=chat_id,
        total_checked=len(results),
        checked=results,
    )


async def handle_result_callback(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    query = update.callback_query
    if query is None or not query.data:
        return

    parts = query.data.split(":")
    if len(parts) not in (3, 4):
        await query.answer("Invalid result action.", show_alert=True)
        return

    _, session_id, action = parts[0], parts[1], parts[2]
    offset = 0
    if len(parts) == 4:
        try:
            offset = max(0, int(parts[3]))
        except ValueError:
            offset = 0
    session = _get_result_session(session_id)
    if session is None:
        # Silently stop Telegram's callback spinner. Never show an expiration
        # alert (or its platform-supplied OK button) to the user.
        await query.answer()
        return
    callback_chat_id = getattr(query.message, "chat_id", None)
    owner_allowed = (
        session.owner_id is not None and query.from_user.id == session.owner_id
    )
    chat_allowed = callback_chat_id in session.allowed_chat_ids
    if not owner_allowed and not chat_allowed:
        await query.answer(
            "This result menu is only available to its owner or inside the chat "
            "where it was forwarded.",
            show_alert=True,
        )
        return

    if action == "all":
        await query.answer("Preparing your text file…")
        export = build_txt_export(session.working)
        bio = io.BytesIO(export.encode("utf-8"))
        bio.name = "live_proxies.txt"
        await context.bot.send_document(
            chat_id=query.message.chat_id,
            document=bio,
            filename="live_proxies.txt",
            caption=(
                f"✅ {len(session.working)} live proxies "
                "(all categories, sorted by ping)."
            ),
        )
        return

    if action == "menu":
        await query.answer()
        await query.edit_message_text(
            _result_menu_text(session),
            parse_mode=ParseMode.HTML,
            reply_markup=_result_menu_markup(session_id, session.groups),
        )
        return

    if action == "more":
        await query.answer()
        await query.edit_message_text(
            "🗂 <b>MORE PROXY CATEGORIES</b>\n"
            "━━━━━━━━━━━━━━━━━━\n"
            "Choose SOCKS4 or datacenter proxies below. "
            "Each category shows its fastest live proxies.",
            parse_mode=ParseMode.HTML,
            reply_markup=_more_categories_markup(session_id, session.groups),
        )
        return

    if action == "fastest":
        await query.answer()
        await query.edit_message_text(
            build_fastest_message(session.working, top_n=10),
            parse_mode=ParseMode.HTML,
            reply_markup=_category_markup(session_id, "fastest"),
        )
        return

    if action not in _RESULT_CATEGORIES:
        await query.answer("Unknown proxy category.", show_alert=True)
        return

    items = session.groups.get(action, [])
    await query.answer()
    await query.edit_message_text(
        build_category_message(action, items, top_n=10, offset=offset),
        parse_mode=ParseMode.HTML,
        reply_markup=_category_markup(session_id, action, offset, len(items)),
    )


async def handle_check_callback(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    """Stop button on the live progress message."""
    query = update.callback_query
    if query is None or not query.data:
        return

    _, _, cancel_token = query.data.partition(":")
    job = _active_check_jobs.get(cancel_token)
    if job is None:
        await query.answer("✅ This check already finished.")
        return
    if query.from_user.id != job.owner_id and not admin.is_admin(query.from_user.id):
        await query.answer(
            "Only the person who started this check can stop it.",
            show_alert=True,
        )
        return

    job.event.set()
    await query.answer("⏹ Stopping — finishing in-flight checks…")


# Order + human labels for the per-category .txt files sent to the admin.
_EXPORT_CATEGORIES = (
    ("residential", "residential"),
    ("http", "http"),
    ("socks5", "socks5"),
    ("socks4", "socks4"),
    ("datacenter", "datacenter"),
    ("rotating", "rotating"),
)


async def _send_category_files(
    context, chat_id: int, groups: dict[str, list[CheckResult]], source_name: str
) -> None:
    """Send one .txt per non-empty category, named residential/http/socks5/…"""
    for category, label in _EXPORT_CATEGORIES:
        items = groups.get(category) or []
        if not items:
            continue
        export = build_txt_export(items)
        filename = f"{label}_{len(items)}.txt"
        bio = io.BytesIO(export.encode("utf-8"))
        bio.name = filename
        try:
            await context.bot.send_document(
                chat_id=chat_id,
                document=bio,
                filename=filename,
                caption=f"{label.upper()} — {len(items)} live · via {source_name}",
            )
        except Exception:
            pass


async def _forward_live(
    context,
    working,
    source_name: str,
    origin_chat_id: int,
    total_checked: int,
    checked=None,
) -> bool:
    settings = store.settings
    full_groups, full_ranked = group_and_rank(working)

    # The logs album always represents the complete check. Admin forwarding
    # filters must never turn known-live proxies into apparent dead results.
    logs_delivered = True
    if settings.get("forward_to_group") and config.GROUP_ID:
        try:
            await send_logs_album(
                context.bot,
                config.GROUP_ID,
                source_name,
                total_checked,
                full_ranked,
                full_groups,
                checked=checked,
            )
        except Exception as error:
            logs_delivered = False
            logger.warning("Could not send proxy album to logs group: %s", error)

    # Keep the existing residential/latency filters for admin forwarding only.
    to_send = working
    if settings.get("only_forward_residential"):
        to_send = [r for r in working if r.is_residential] or working
    min_lat = settings.get("min_latency_forward", 0)
    if min_lat:
        to_send = [r for r in to_send if (r.latency_ms or 0) <= min_lat] or to_send

    groups, ranked = group_and_rank(to_send)
    summary = build_forward_summary(ranked, source_name)
    if not summary:
        return logs_delivered

    # to admin (skip if admin is the origin)
    if settings.get("forward_to_admin") and config.ADMIN_ID and origin_chat_id != config.ADMIN_ID:
        admin_session_id = _store_result_session(
            owner_id=config.ADMIN_ID,
            allowed_chat_ids={config.ADMIN_ID},
            summary=summary,
            groups=groups,
            working=ranked,
        )
        admin_session = _result_sessions[admin_session_id]
        try:
            await context.bot.send_message(
                config.ADMIN_ID,
                _result_menu_text(admin_session),
                parse_mode=ParseMode.HTML,
                reply_markup=_result_menu_markup(admin_session_id, groups),
            )
        except Exception:
            _delete_result_sessions({admin_session_id})
        # Also deliver the live proxies as per-category .txt files.
        await _send_category_files(context, config.ADMIN_ID, groups, source_name)
    return logs_delivered
