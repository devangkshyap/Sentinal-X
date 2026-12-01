from __future__ import annotations

import sys
import unittest
from pathlib import Path


BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

import api_server
from scanner.reporting.coverage import (
    initialize_module_metrics,
    module_coverage_status,
    redact_module_metrics,
)


class ScanTelemetryTests(unittest.TestCase):
    def test_registered_module_metrics_include_execution_outcome_fields(self):
        metrics = initialize_module_metrics({})

        self.assertEqual(metrics["WordPressScanner"]["timeouts"], 0)
        self.assertFalse(metrics["WordPressScanner"]["timed_out"])
        self.assertEqual(metrics["WordPressScanner"]["status"], "not_applicable")

    def test_redaction_preserves_security_module_names_and_sanitizes_values(self):
        metrics = redact_module_metrics({
            "CSRFScanner": {
                "execution_count": 1,
                "findings_generated": 0,
                "errors": 0,
                "skipped_reason": "",
            },
            "JWTScanner": {
                "execution_count": 0,
                "findings_generated": 0,
                "errors": 0,
                "skipped_reason": "JWT token=private-value",
            },
        })

        self.assertIn("CSRFScanner", metrics)
        self.assertIn("JWTScanner", metrics)
        self.assertEqual(module_coverage_status(metrics["CSRFScanner"]), "tested_clean")
        self.assertEqual(metrics["JWTScanner"]["skipped_reason"], "JWT token=[REDACTED]")

    def test_invalid_module_metric_is_not_reported_as_clean(self):
        self.assertEqual(module_coverage_status("malformed telemetry"), "failed")

    def test_browser_traffic_does_not_inflate_http_engine_request_count(self):
        metrics = api_server._scan_request_metrics(
            {
                "http_request_count": 0,
                "max_concurrent_requests": 0,
            },
            {
                "browser_request_count": 138,
                "navigation_count": 12,
                "api_request_count": 9,
            },
        )

        self.assertEqual(metrics["http_request_count"], 0)
        self.assertEqual(metrics["max_concurrent_http_requests"], 0)
        self.assertEqual(metrics["browser_request_count"], 138)
        self.assertEqual(metrics["navigation_count"], 12)
        self.assertEqual(metrics["api_request_count"], 9)

    def test_http_engine_counters_are_reported_independently(self):
        metrics = api_server._scan_request_metrics(
            {
                "http_request_count": 27,
                "max_concurrent_requests": 4,
            },
            {
                "browser_request_count": 3,
                "navigation_count": 2,
                "api_request_count": 1,
            },
        )

        self.assertEqual(metrics["http_request_count"], 27)
        self.assertEqual(metrics["max_concurrent_requests"], 4)
        self.assertEqual(metrics["max_concurrent_http_requests"], 4)
        self.assertEqual(metrics["browser_request_count"], 3)
        self.assertEqual(metrics["navigation_count"], 2)
        self.assertEqual(metrics["api_request_count"], 1)


if __name__ == "__main__":
    unittest.main()
