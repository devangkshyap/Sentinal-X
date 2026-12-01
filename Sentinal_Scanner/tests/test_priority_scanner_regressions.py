from __future__ import annotations

import asyncio
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch


BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from scanner.core.async_engine import AsyncScanEngine
from scanner.modules.sqli_scanner import SQLiScanner
from scanner.modules.ssrf_scanner import SSRFScanner
from scanner.utils.cvss_calculator import calculate_cvss
from api_server import _scan_completion_status


class PriorityScannerRegressions(unittest.IsolatedAsyncioTestCase):
    async def test_timed_out_dast_module_is_reported_as_timed_out(self):
        engine = AsyncScanEngine(timeout=1)
        engine.module_timeout = 0.01

        async def slow_scan(*_args):
            await asyncio.sleep(1)
            return []

        scanner = SimpleNamespace(
            scan_url_async=slow_scan
        )

        class FakeHTTP:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *_args):
                return None

            async def get(self, *_args, **_kwargs):
                return SimpleNamespace(status_code=200, text="ok", headers={})

        with patch(
            "scanner.core.async_engine.AsyncHTTPSession",
            return_value=FakeHTTP(),
        ):
            await engine._scan_all_urls(
                [("https://example.test/items", {"id": "1"})],
                [scanner],
                None,
            )

        metric = engine.module_metrics["SimpleNamespace"]
        self.assertEqual(metric["status"], "timed_out")
        self.assertEqual(metric["timeouts"], 1)

    async def test_sqli_boolean_validation_requires_false_response_difference(self):
        scanner = SQLiScanner(timeout=1)

        async def response(_url, params=None, **_kwargs):
            value = (params or {}).get("id", "")
            if "1=2" in value or "'1'='2" in value:
                return SimpleNamespace(text="no results " * 20)
            return SimpleNamespace(text="item-1")

        http = SimpleNamespace(get=AsyncMock(side_effect=response))
        finding = await scanner._boolean_blind_async(
            "https://example.test/items",
            {"id": "1"},
            "id",
            http,
        )

        self.assertIsNotNone(finding)
        self.assertEqual(finding["type"], "sqli-boolean-blind")

    def test_ssrf_validation_rejects_reflected_payload_without_target_evidence(self):
        scanner = SSRFScanner.__new__(SSRFScanner)
        self.assertFalse(
            scanner._is_meaningful_inband_hit(
                "",
                "proxy received http://169.254.169.254/latest/meta-data/",
                r"instance-id",
                "http://169.254.169.254/latest/meta-data/",
            )
        )

    def test_cvss_unknown_types_are_not_assigned_unsupported_scores(self):
        self.assertEqual(
            calculate_cvss("unsupported-finding", confidence=100),
            {
                "score": None,
                "severity": "NOT_ASSESSED",
                "vector": "",
                "cvss_version": None,
                "status": "not_assessed",
                "rationale": "No validated CVSS vector available.",
            },
        )

    def test_partial_module_failures_do_not_report_a_successful_scan(self):
        self.assertEqual(
            _scan_completion_status({
                "clean": {"execution_count": 1, "errors": 0},
                "finding": {"execution_count": 1, "findings_generated": 1},
            }),
            "completed",
        )
        self.assertEqual(
            _scan_completion_status({
                "timed": {"execution_count": 1, "timeouts": 1, "timed_out": True},
            }),
            "timed_out",
        )
        self.assertEqual(
            _scan_completion_status({
                "timed": {"execution_count": 1, "timeouts": 1, "timed_out": True},
                "clean": {"execution_count": 1, "errors": 0, "timeouts": 0},
            }),
            "partially_completed",
        )
        self.assertEqual(
            _scan_completion_status({
                "failed": {"execution_count": 1, "errors": 1},
            }),
            "failed",
        )


if __name__ == "__main__":
    unittest.main()
