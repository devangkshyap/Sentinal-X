from __future__ import annotations

import asyncio
import sys
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from _async_support import run_coroutine_sync


BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from scanner.modules.hpp_scanner import HPPScanner
from scanner.modules.timing_sqli_scanner import TimingSQLiScanner
from scanner.modules.cloud_secret_scanner import CloudSecretScanner


class FakeHTTPResponse:
    def __init__(self, text: str):
        self.text = text


class FakeHTTP:
    def __init__(self):
        self.calls = []

    async def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return FakeHTTPResponse("x" * (20 if len(self.calls) == 1 else 100))


class secprobeModuleIntegrationTests(unittest.TestCase):
    def test_hpp_scanner_runs_against_shared_async_http_interface(self):
        run_coroutine_sync(self._test_hpp_scanner_runs_against_shared_async_http_interface())

    async def _test_hpp_scanner_runs_against_shared_async_http_interface(self):
        http = FakeHTTP()
        scanner = HPPScanner(timeout=1)

        findings = await scanner.scan_url_async(
            "https://api.example.test/items",
            {"id": "7"},
            http,
        )

        self.assertEqual(len(http.calls), 2)
        self.assertEqual(findings[0]["type"], "HTTP_Parameter_Pollution")
        self.assertEqual(findings[0]["param"], "id")

    def test_timing_sqli_uses_shared_async_session_and_existing_threshold(self):
        run_coroutine_sync(self._test_timing_sqli_uses_shared_async_session_and_existing_threshold())

    async def _test_timing_sqli_uses_shared_async_session_and_existing_threshold(self):
        scanner = TimingSQLiScanner(session=None)
        with patch.object(
            scanner,
            "_measure_shared_response_time",
            new=AsyncMock(side_effect=[0.1, 4.8]),
        ):
            findings = await scanner.scan_url_async(
                "https://api.example.test/items",
                {"id": "7"},
                object(),
            )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["type"], "Blind_SQLi")
        self.assertEqual(findings[0]["param"], "id")
        self.assertIn("SLEEP(5)", findings[0]["payload"])

    def test_timing_sqli_does_not_report_without_threshold_evidence(self):
        run_coroutine_sync(self._test_timing_sqli_does_not_report_without_threshold_evidence())

    async def _test_timing_sqli_does_not_report_without_threshold_evidence(self):
        scanner = TimingSQLiScanner(session=None)
        with patch.object(
            scanner,
            "_measure_shared_response_time",
            new=AsyncMock(side_effect=[0.1, 4.5]),
        ):
            findings = await scanner.scan_url_async(
                "https://api.example.test/items",
                {"id": "7"},
                object(),
            )

        self.assertEqual(findings, [])

    def test_secret_scanner_masks_evidence(self):
        run_coroutine_sync(self._test_secret_scanner_masks_evidence())

    async def _test_secret_scanner_masks_evidence(self):
        findings = CloudSecretScanner().scan_file(
            "settings.tf",
            'access_key = "AKIA1234567890ABCDEF"',
        )

        self.assertEqual(len(findings), 1)
        self.assertNotIn("AKIA1234567890ABCDEF", findings[0]["evidence"])
        self.assertEqual(findings[0]["source"], "cloud-secret-scanner")


if __name__ == "__main__":
    unittest.main()
