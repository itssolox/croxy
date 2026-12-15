from __future__ import annotations

import asyncio
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock

from checker import CheckResult, Protocol
import handlers
from handlers import LiveProgress
from parser import ParsedProxy


class StopQuery:
    def __init__(self, data: str, user_id: int):
        self.data = data
        self.from_user = SimpleNamespace(id=user_id)
        self.answers: list[tuple[str | None, bool]] = []

    async def answer(self, text=None, show_alert=False):
        self.answers.append((text, show_alert))


class LiveProgressTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        handlers._active_check_jobs.clear()

    def tearDown(self):
        handlers._active_check_jobs.clear()

    async def test_dashboard_reports_stats_without_leaking_credentials(self):
        message = AsyncMock()
        progress = LiveProgress(message, cancel_token="token123")
        result = CheckResult(
            proxy=ParsedProxy(
                "192.0.2.55",
                8080,
                username="alice",
                password="supersecret",
            ),
            working=True,
            protocol=Protocol.SOCKS5,
            latency_ms=42,
            country="Testland",
            country_code="TS",
            is_residential=True,
        )
        progress.record(result)
        progress.record(CheckResult(proxy=ParsedProxy("192.0.2.56", 9090)))

        await progress(1, 10)

        text = message.edit_text.await_args.args[0]
        self.assertIn("LIVE PROXY SCANNER", text)
        self.assertIn("Checked <b>1 / 10</b>", text)
        self.assertIn("192.0.2.55:8080", text)
        self.assertIn("SOCKS5", text)
        self.assertNotIn("supersecret", text)
        self.assertNotIn("alice", text)
        markup = message.edit_text.await_args.kwargs["reply_markup"]
        self.assertEqual(
            markup.inline_keyboard[0][0].callback_data, "chk:token123"
        )

    async def test_dashboard_shows_recheck_phase_and_recovered_count(self):
        message = AsyncMock()
        progress = LiveProgress(message)
        recovered = CheckResult(
            proxy=ParsedProxy("192.0.2.77", 8080),
            working=True,
            protocol=Protocol.HTTP,
            latency_ms=55,
            country_code="TS",
        )
        progress.begin_recheck(total=5, attempt=1, attempts=1)
        progress.recheck_step(done=3, found=0)
        progress.record(recovered)
        progress.recheck_step(done=3, found=1)

        await progress(10, 10)

        text = message.edit_text.await_args.args[0]
        self.assertIn("RECHECKING DEAD PROXIES", text)
        self.assertIn("Rechecked <b>3 / 5</b>", text)
        self.assertIn("Recovered <b>1</b>", text)
        self.assertIn("192.0.2.77:8080", text)

    async def test_stop_callback_only_allows_the_job_owner(self):
        event = asyncio.Event()
        handlers._active_check_jobs["abc123"] = handlers._CheckJob(
            event=event, owner_id=42, chat_id=500
        )

        stranger = StopQuery("chk:abc123", user_id=7)
        await handlers.handle_check_callback(
            SimpleNamespace(callback_query=stranger), None
        )
        self.assertFalse(event.is_set())
        self.assertTrue(stranger.answers[-1][1])

        owner = StopQuery("chk:abc123", user_id=42)
        await handlers.handle_check_callback(
            SimpleNamespace(callback_query=owner), None
        )
        self.assertTrue(event.is_set())
        self.assertFalse(owner.answers[-1][1])

    async def test_unknown_stop_token_is_acknowledged_silently(self):
        query = StopQuery("chk:missing", user_id=1)
        await handlers.handle_check_callback(
            SimpleNamespace(callback_query=query), None
        )
        self.assertEqual(len(query.answers), 1)
        self.assertIn("already finished", query.answers[0][0])


if __name__ == "__main__":
    unittest.main()
