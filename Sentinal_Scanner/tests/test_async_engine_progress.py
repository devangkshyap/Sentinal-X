from __future__ import annotations

import sys
import asyncio
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch


BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from scanner.core.async_engine import AsyncScanEngine


class FakeAsyncHTTPSession:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return None


class FakeScanner:
    pass


class FakeResponse:
    status_code = 200
    text = "success"


class LimitedFakeAsyncHTTPSession:
    def __init__(self, max_concurrent=1, **_kwargs):
        self.max_concurrent = max_concurrent
        self.semaphore = asyncio.Semaphore(max_concurrent)
        self.active = 0
        self.metrics = {
            "http_request_count": 0,
            "max_concurrent_requests": 0,
        }

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return None

    async def request(self, method, url, **kwargs):
        async with self.semaphore:
            self.active += 1
            self.metrics["http_request_count"] += 1
            self.metrics["max_concurrent_requests"] = max(
                self.metrics["max_concurrent_requests"], self.active
            )
            await asyncio.sleep(0.01)
            self.active -= 1
            return FakeResponse()


class AsyncEngineProgressTests(unittest.IsolatedAsyncioTestCase):
    async def test_url_scan_reports_completed_task_batches(self):
        engine = AsyncScanEngine(timeout=1)
        progress = []
        scanner = FakeScanner()

        with (
            patch(
                "scanner.core.async_engine.AsyncHTTPSession",
                return_value=FakeAsyncHTTPSession(),
            ),
            patch.object(engine, "_detect_waf", new=AsyncMock(return_value="None")),
            patch.object(engine, "_run_url_scanner", new=AsyncMock(return_value=[])),
        ):
            await engine._scan_all_urls(
                [("https://example.test/search", {"q": "test"})],
                [scanner],
                progress.append,
            )

        self.assertTrue(
            any("Completed URL scan tasks 1/1" in message for message in progress)
        )

    async def test_form_scan_reports_completed_task_batches(self):
        engine = AsyncScanEngine(timeout=1)
        progress = []
        scanner = FakeScanner()

        with (
            patch(
                "scanner.core.async_engine.AsyncHTTPSession",
                return_value=FakeAsyncHTTPSession(),
            ),
            patch.object(engine, "_detect_waf", new=AsyncMock(return_value="None")),
            patch.object(engine, "_run_form_scanner", new=AsyncMock(return_value=[])),
        ):
            await engine._scan_all_forms(
                [{"action": "https://example.test/search"}],
                [scanner],
                progress.append,
            )

        self.assertTrue(
            any("Completed form scan tasks 1/1" in message for message in progress)
        )

    async def test_race_scanner_requests_use_the_configured_shared_bound(self):
        from scanner.modules.race_scanner import RaceConditionScanner

        engine = AsyncScanEngine(max_concurrent=3, timeout=1)
        fake_session = LimitedFakeAsyncHTTPSession(max_concurrent=3)
        forms = [
            {
                "action": f"https://example.test/api/items/{index}",
                "method": "POST",
                "inputs": [{"name": "quantity", "value": "1"}],
            }
            for index in range(4)
        ]

        with (
            patch(
                "scanner.core.async_engine.AsyncHTTPSession",
                return_value=fake_session,
            ),
            patch.object(engine, "_detect_waf", new=AsyncMock(return_value="None")),
        ):
            findings = await engine._scan_all_forms(
                forms,
                [RaceConditionScanner(timeout=1, attempts=5)],
                None,
            )

        self.assertEqual(len(findings), len(forms))
        self.assertEqual(fake_session.metrics["max_concurrent_requests"], 3)
        self.assertEqual(engine.http_metrics["max_concurrent_requests"], 3)
        self.assertEqual(
            engine.module_metrics["RaceConditionScanner"]["execution_count"],
            len(forms),
        )


if __name__ == "__main__":
    unittest.main()
