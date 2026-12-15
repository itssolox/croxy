from __future__ import annotations

import asyncio
import unittest
from unittest.mock import AsyncMock, patch

import aiohttp

import checker
from handlers import LiveProgress
from checker import CheckResult, Protocol
from parser import ParsedProxy


class CheckerTimeoutTests(unittest.IsolatedAsyncioTestCase):
    def test_request_timeout_uses_targeted_budgets(self):
        with (
            patch.object(checker.config, "CHECK_TIMEOUT", 7),
            patch.object(checker.config, "CONNECT_TIMEOUT", 3),
            patch.object(checker.config, "READ_TIMEOUT", 4),
        ):
            timeout = checker._request_timeout()
        self.assertEqual(timeout.total, 7)
        self.assertEqual(timeout.connect, 3)
        self.assertEqual(timeout.sock_connect, 3)
        self.assertEqual(timeout.sock_read, 4)

    def test_short_request_caps_connect_and_read_budgets(self):
        with (
            patch.object(checker.config, "CONNECT_TIMEOUT", 5),
            patch.object(checker.config, "READ_TIMEOUT", 6),
        ):
            timeout = checker._request_timeout(2)
        self.assertEqual(timeout.total, 2)
        self.assertEqual(timeout.connect, 2)
        self.assertEqual(timeout.sock_connect, 2)
        self.assertEqual(timeout.sock_read, 2)

    async def test_rotation_probe_uses_its_short_timeout(self):
        proxy = ParsedProxy("192.0.2.1", 8080)
        # Two samples from the SAME endpoint; differing IPs => rotating.
        fetch = AsyncMock(
            side_effect=[
                (200, '{"ip":"198.51.100.1"}'),
                (200, '{"ip":"198.51.100.2"}'),
            ]
        )
        with (
            patch.object(checker, "_fetch_judge", fetch),
            patch.object(checker.config, "ROTATION_TIMEOUT", 3),
        ):
            rotating = await checker._detect_rotating(
                AsyncMock(spec=aiohttp.ClientSession),
                Protocol.HTTP,
                proxy,
            )
        self.assertTrue(rotating)
        self.assertEqual(fetch.await_args.kwargs["timeout_total"], 3)

    async def test_stable_exit_ip_is_not_flagged_rotating(self):
        proxy = ParsedProxy("192.0.2.1", 8080)
        # Same IP on both samples => a static proxy, must NOT be rotating.
        fetch = AsyncMock(return_value=(200, '{"ip":"198.51.100.7"}'))
        with (
            patch.object(checker, "_fetch_judge", fetch),
            patch.object(checker.config, "ROTATION_TIMEOUT", 3),
        ):
            rotating = await checker._detect_rotating(
                AsyncMock(spec=aiohttp.ClientSession),
                Protocol.HTTP,
                proxy,
            )
        self.assertFalse(rotating)

    async def test_protocol_fallback_and_classification_are_preserved(self):
        proxy = ParsedProxy("192.0.2.1", 8080)
        responses = [
            asyncio.TimeoutError(),
            (
                200,
                '{"status":"success","query":"198.51.100.1",'
                '"country":"Testland","countryCode":"TS","city":"Fast City",'
                '"isp":"Home ISP","org":"Home ISP","hosting":false}',
            ),
            (200, '{"ip":"198.51.100.2"}'),
            (200, '{"ip":"198.51.100.3"}'),
        ]
        fetch = AsyncMock(side_effect=responses)
        with (
            patch.object(checker, "_fetch_judge", fetch),
            patch.object(checker, "_tcp_probe", AsyncMock(return_value=True)),
        ):
            result = await checker.check_one(
                AsyncMock(spec=aiohttp.ClientSession), proxy
            )
        self.assertTrue(result.working)
        self.assertIs(result.protocol, Protocol.SOCKS5)
        self.assertTrue(result.is_residential)
        self.assertTrue(result.is_rotating)

    async def test_unreachable_proxy_is_pruned_by_tcp_probe(self):
        proxy = ParsedProxy("192.0.2.1", 8080)
        fetch = AsyncMock()
        with (
            patch.object(checker, "_fetch_judge", fetch),
            patch.object(checker, "_tcp_probe", AsyncMock(return_value=False)),
        ):
            result = await checker.check_one(
                AsyncMock(spec=aiohttp.ClientSession), proxy
            )
        self.assertFalse(result.working)
        self.assertEqual(result.error, "connect failed")
        fetch.assert_not_awaited()

    async def test_protocol_attempt_tries_next_judge_on_non_200(self):
        proxy = ParsedProxy("192.0.2.1", 8080)
        fetch = AsyncMock(
            side_effect=[
                (403, "blocked"),
                (200, '{"origin": "198.51.100.9"}'),
            ]
        )
        with patch.object(checker, "_fetch_judge", fetch):
            proto, _latency, body = await checker._attempt_protocol(
                AsyncMock(spec=aiohttp.ClientSession),
                proxy,
                Protocol.HTTP,
            )
        self.assertIs(proto, Protocol.HTTP)
        self.assertEqual(body, '{"origin": "198.51.100.9"}')
        self.assertEqual(fetch.await_count, 2)

    async def test_tcp_probe_accepts_open_port_and_rejects_closed_one(self):
        server = await asyncio.start_server(
            lambda reader, writer: writer.close(), "127.0.0.1", 0
        )
        port = server.sockets[0].getsockname()[1]
        try:
            with patch.object(checker.config, "PROBE_TIMEOUT", 1.0):
                self.assertTrue(
                    await checker._tcp_probe(ParsedProxy("127.0.0.1", port))
                )
        finally:
            server.close()
            await server.wait_closed()

        with patch.object(checker.config, "PROBE_TIMEOUT", 0.5):
            self.assertFalse(
                await checker._tcp_probe(ParsedProxy("127.0.0.1", 1))
            )

    async def test_batch_concurrency_remains_bounded(self):
        active = 0
        peak = 0

        async def fake_check_one(session, proxy, **kwargs):
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.005)
            active -= 1
            return CheckResult(proxy=proxy)

        proxies = [ParsedProxy(f"192.0.2.{index + 1}", 8000) for index in range(20)]
        with (
            patch.object(checker, "check_one", fake_check_one),
            patch.object(checker.config, "MAX_CONCURRENCY", 4),
            patch.object(checker.config, "RECHECK_ATTEMPTS", 0),
        ):
            results = await checker.check_all(proxies)
        self.assertEqual(len(results), len(proxies))
        self.assertEqual(peak, 4)

    async def test_dead_proxies_are_rechecked_before_results_are_returned(self):
        calls: dict[str, int] = {}

        async def fake_check_one(session, proxy, **kwargs):
            calls[proxy.host] = calls.get(proxy.host, 0) + 1
            first_attempt = calls[proxy.host] == 1
            if first_attempt:
                return CheckResult(proxy=proxy, error="timeout")
            return CheckResult(
                proxy=proxy,
                working=True,
                protocol=Protocol.HTTP,
                latency_ms=80,
            )

        proxies = [ParsedProxy("192.0.2.10", 8000)]
        with (
            patch.object(checker, "check_one", fake_check_one),
            patch.object(checker.config, "RECHECK_ATTEMPTS", 1),
            patch.object(checker.config, "RECHECK_TIMEOUT", 20),
        ):
            results = await checker.check_all(proxies)

        self.assertEqual(len(results), 1)
        self.assertTrue(results[0].working)
        self.assertEqual(results[0].latency_ms, 80)
        self.assertEqual(calls["192.0.2.10"], 2)

    async def test_recheck_notifies_progress_about_recovered_proxy(self):
        message = AsyncMock()
        progress = LiveProgress(message)

        async def fake_check_one(session, proxy, **kwargs):
            if not hasattr(fake_check_one, "called"):
                fake_check_one.called = True
                return CheckResult(proxy=proxy, error="timeout")
            return CheckResult(
                proxy=proxy,
                working=True,
                protocol=Protocol.HTTP,
                latency_ms=42,
                country_code="TS",
            )

        with (
            patch.object(checker, "check_one", fake_check_one),
            patch.object(checker.config, "RECHECK_ATTEMPTS", 1),
            patch.object(checker.config, "PROGRESS_INTERVAL", 0.05),
        ):
            results = await checker.check_all(
                [ParsedProxy("192.0.2.20", 8080)], progress
            )

        self.assertTrue(results[0].working)
        self.assertEqual(progress.live, 1)
        self.assertEqual(progress.recheck_found, 1)
        self.assertFalse(progress.recheck_active)


class LargeBatchTests(unittest.IsolatedAsyncioTestCase):
    async def test_20000_proxies_use_bounded_tasks_and_report_results(self):
        peak = 0
        baseline = len(asyncio.all_tasks())
        message = AsyncMock()
        progress = LiveProgress(message)

        async def check(session, proxy, **kwargs):
            nonlocal peak
            peak = max(peak, len(asyncio.all_tasks()) - baseline)
            await asyncio.sleep(0)
            return CheckResult(proxy, working=True, protocol=Protocol.HTTP, latency_ms=12)

        proxies = [ParsedProxy('192.0.2.1', 1000 + i) for i in range(20000)]
        with patch.object(checker, 'check_one', check), patch.object(checker.config, 'BATCH_CONCURRENCY', 12):
            results = await checker.check_all(proxies, progress)
        self.assertEqual(len(results), 20000)
        self.assertEqual(progress.live, 20000)
        self.assertLessEqual(peak, 13)
        self.assertIn('20,000 / 20,000', message.edit_text.await_args.args[0])

    async def test_cancellation_joins_workers(self):
        started = asyncio.Event()
        active = 0

        async def check(session, proxy, **kwargs):
            nonlocal active
            active += 1
            started.set()
            try:
                await asyncio.Event().wait()
            finally:
                active -= 1

        with patch.object(checker, 'check_one', check):
            task = asyncio.create_task(checker.check_all([ParsedProxy('192.0.2.1', 80)] * 100))
            await started.wait()
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        self.assertEqual(active, 0)

    async def test_cancel_event_stops_early_and_returns_partial_results(self):
        started = asyncio.Event()
        completed = 0

        async def check(session, proxy, **kwargs):
            nonlocal completed
            completed += 1
            if completed > 5:
                started.set()
                await asyncio.Event().wait()
            return CheckResult(proxy, working=True, protocol=Protocol.HTTP, latency_ms=5)

        cancel_event = asyncio.Event()
        proxies = [ParsedProxy(f"192.0.2.{index + 1}", 8000) for index in range(1000)]
        with (
            patch.object(checker, "check_one", check),
            patch.object(checker.config, "BATCH_CONCURRENCY", 2),
            patch.object(checker.config, "PROGRESS_INTERVAL", 0.1),
        ):
            task = asyncio.create_task(
                checker.check_all(proxies, cancel_event=cancel_event)
            )
            await asyncio.wait_for(started.wait(), timeout=2)
            cancel_event.set()
            results = await asyncio.wait_for(task, timeout=2)

        self.assertLess(len(results), len(proxies))
        self.assertGreaterEqual(len(results), 5)


if __name__ == "__main__":
    unittest.main()