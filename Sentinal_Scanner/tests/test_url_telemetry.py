from __future__ import annotations

import asyncio
import json
import requests
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from _async_support import run_coroutine_sync


BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

import api_server
from scanner.core.async_engine import AsyncScanEngine, _is_safe_redirect
from scanner.core.crawler import WebCrawler
from scanner.core.models import ScanConfig
from scanner.core.url_telemetry import URLTelemetry
from scanner.reporting.json_export import build_scan_json


class _RedirectResponse:
    def __init__(self, status_code=200, location=None):
        self.status_code = status_code
        self.headers = {"Location": location} if location else {}
        self.closed = False

    def close(self):
        self.closed = True


class _RequestsSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        response = self.responses.pop(0)
        if isinstance(response, BaseException):
            raise response
        return response


class URLTelemetryTests(unittest.TestCase):
    def test_check_outcomes_are_recorded_per_normalized_endpoint_and_scanner(self):
        telemetry = URLTelemetry()
        url = "https://example.test/items?token=private-value"

        telemetry.check_started(url, "HeaderScanner")
        telemetry.check_completed(url, "HeaderScanner")
        telemetry.check_started(
            "https://EXAMPLE.test:443/items?token=another-private-value",
            "HeaderScanner",
        )
        telemetry.check_failed(url, "HeaderScanner", "module_error")

        snapshot = telemetry.snapshot()
        self.assertEqual(
            snapshot["check_outcomes"],
            {
                "https://example.test/items": {
                    "HeaderScanner": {
                        "attempted": 2,
                        "completed": 1,
                        "failed": 1,
                        "failure_reasons": {"module_error": 1},
                    },
                },
            },
        )
        self.assertNotIn("private-value", json.dumps(snapshot))

    def test_async_engine_records_successful_and_failed_checks(self):
        class SuccessfulScanner:
            def scan_url(self, _url, _params):
                return []

        class FailingScanner:
            def scan_url(self, _url, _params):
                raise RuntimeError("module error")

        telemetry = URLTelemetry()
        engine = AsyncScanEngine(url_telemetry=telemetry)

        async def run_checks():
            await engine._run_url_scanner(
                None,
                "https://example.test/items?id=one",
                {},
                SuccessfulScanner(),
            )
            await engine._run_url_scanner(
                None,
                "https://example.test/items?id=two",
                {},
                FailingScanner(),
            )

        run_coroutine_sync(run_checks())
        check_outcomes = telemetry.snapshot()["check_outcomes"][
            "https://example.test/items"
        ]
        self.assertEqual(
            check_outcomes["SuccessfulScanner"],
            {
                "attempted": 1,
                "completed": 1,
                "failed": 0,
                "failure_reasons": {},
            },
        )
        self.assertEqual(
            check_outcomes["FailingScanner"]["failure_reasons"],
            {"module_error": 1},
        )

    def test_unique_endpoint_counts_and_partial_failure_reasons_are_safe(self):
        telemetry = URLTelemetry()
        first = "https://EXAMPLE.test:443/items?id=secret-one"
        duplicate = "https://example.test/items?id=secret-two"

        telemetry.discovered(first)
        telemetry.discovered(duplicate)
        telemetry.attempted(first)
        telemetry.attempted(duplicate)
        telemetry.navigated(first)
        telemetry.tested(first)
        telemetry.failed(first, "module_error")
        telemetry.failed(first, "Authorization: Bearer never-expose-this")
        telemetry.skipped("https://example.test/assets/report.pdf", "unsupported_resource")

        snapshot = telemetry.snapshot()
        self.assertEqual(snapshot["discovered_url_count"], 1)
        self.assertEqual(snapshot["attempted_url_count"], 1)
        self.assertEqual(snapshot["navigated_url_count"], 1)
        self.assertEqual(snapshot["successfully_tested_url_count"], 1)
        self.assertEqual(snapshot["failed_url_count"], 1)
        self.assertEqual(snapshot["partial_failure_url_count"], 1)
        self.assertEqual(snapshot["skipped_url_count"], 1)
        self.assertEqual(snapshot["failure_reasons"], {"module_error": 1, "other": 1})
        self.assertEqual(snapshot["skip_reasons"], {"unsupported_resource": 1})
        self.assertNotIn("secret-one", json.dumps(snapshot))
        self.assertNotIn("never-expose-this", json.dumps(snapshot))

    def test_crawler_follows_in_scope_http_to_https_upgrade(self):
        telemetry = URLTelemetry()
        crawler = WebCrawler("http://example.test", url_telemetry=telemetry)
        final_response = _RedirectResponse()
        crawler.session = _RequestsSession([
            _RedirectResponse(301, "https://EXAMPLE.test:443/final"),
            final_response,
        ])

        with patch(
            "scanner.security.ssrf_protection.SSRFProtector.is_safe_url",
            return_value=True,
        ):
            response = crawler._safe_get("http://example.test/start")

        self.assertIs(response, final_response)
        self.assertEqual(
            [call[0] for call in crawler.session.calls],
            ["http://example.test/start", "https://EXAMPLE.test:443/final"],
        )
        snapshot = telemetry.snapshot()
        self.assertEqual(snapshot["attempted_url_count"], 2)
        self.assertEqual(snapshot["navigated_url_count"], 1)
        self.assertEqual(snapshot["failed_url_count"], 0)

    def test_crawler_blocks_https_downgrade_and_records_policy_reason(self):
        telemetry = URLTelemetry()
        crawler = WebCrawler("https://example.test", url_telemetry=telemetry)
        redirect_response = _RedirectResponse(302, "http://example.test/private?token=sensitive")
        session = _RequestsSession([redirect_response])
        crawler.session = session

        with patch(
            "scanner.security.ssrf_protection.SSRFProtector.is_safe_url",
            return_value=True,
        ):
            self.assertIsNone(crawler._safe_get("https://example.test/start"))

        self.assertEqual(len(session.calls), 1)
        self.assertTrue(redirect_response.closed)
        snapshot = telemetry.snapshot()
        self.assertEqual(snapshot["attempted_url_count"], 1)
        self.assertEqual(snapshot["skipped_url_count"], 1)
        self.assertEqual(snapshot["failure_reasons"], {"policy_error": 1})
        self.assertNotIn("sensitive", json.dumps(snapshot))

    def test_crawler_records_failed_http_navigation(self):
        telemetry = URLTelemetry()
        crawler = WebCrawler("https://example.test", url_telemetry=telemetry)
        crawler.session = _RequestsSession([requests.Timeout("secret query token")])

        with patch(
            "scanner.security.ssrf_protection.SSRFProtector.is_safe_url",
            return_value=True,
        ):
            with self.assertRaises(requests.Timeout):
                crawler._safe_get("https://example.test/slow?access_token=secret")

        snapshot = telemetry.snapshot()
        self.assertEqual(snapshot["attempted_url_count"], 1)
        self.assertEqual(snapshot["navigated_url_count"], 0)
        self.assertEqual(snapshot["failure_reasons"], {"navigation_error": 1})
        self.assertNotIn("secret", json.dumps(snapshot))

    def test_spa_routes_are_discovered_and_navigated_without_counting_as_tested(self):
        telemetry = URLTelemetry()
        crawler = WebCrawler(
            "https://spa.example.test",
            max_hash_routes=1,
            url_telemetry=telemetry,
        )
        crawler.hash_route_wait_ms = 0

        class Page:
            async def evaluate(self, script, *args):
                if "const links = new Set" in script:
                    return ["#/dashboard", "#/admin"]
                if "document.querySelectorAll('form')" in script:
                    return []
                return None

            async def wait_for_timeout(self, _delay):
                return None

        routes, forms = run_coroutine_sync(crawler._explore_hash_routes_async(
            Page(),
            "https://spa.example.test/",
            [],
            set(),
            set(),
        ))

        self.assertEqual(len(routes), 1)
        self.assertEqual(forms, [])
        snapshot = telemetry.snapshot()
        self.assertEqual(snapshot["discovered_url_count"], 2)
        self.assertEqual(snapshot["attempted_url_count"], 1)
        self.assertEqual(snapshot["navigated_url_count"], 1)
        self.assertEqual(snapshot["successfully_tested_url_count"], 0)
        self.assertEqual(snapshot["skip_reasons"], {"page_limit": 1})

    def test_duplicate_browser_api_requests_are_distinct_endpoint_attempts(self):
        telemetry = URLTelemetry()
        crawler = WebCrawler("https://api.example.test", url_telemetry=telemetry)
        api_requests = []
        api_seen = set()
        network_urls = set()

        def api_request(query_value):
            return SimpleNamespace(
                url=f"https://api.example.test/v1/items?token={query_value}",
                method="GET",
                post_data=None,
                headers={"Authorization": "Bearer private-token"},
            )

        crawler._record_browser_api_request(
            api_request("first"), api_requests, api_seen, network_urls
        )
        crawler._record_browser_api_request(
            api_request("second"), api_requests, api_seen, network_urls
        )
        crawler._record_browser_api_response(SimpleNamespace(
            request=SimpleNamespace(
                resource_type="xhr",
                url=api_requests[0]["url"],
            ),
            status=503,
        ))

        snapshot = telemetry.snapshot()
        self.assertEqual(crawler.metrics["api_request_count"], 1)
        self.assertEqual(snapshot["discovered_url_count"], 1)
        self.assertEqual(snapshot["attempted_url_count"], 1)
        self.assertEqual(snapshot["failed_url_count"], 1)
        self.assertEqual(snapshot["failure_reasons"], {"http_error": 1})
        self.assertEqual(network_urls, {"https://api.example.test/v1/items"})
        self.assertNotIn("private-token", json.dumps(snapshot))

    def test_safe_mode_forms_are_reported_as_skipped_not_tested(self):
        telemetry = URLTelemetry()
        findings, policy = api_server._scan_discovered_forms(
            engine=None,
            forms=[{"action": "https://example.test/login"}],
            scanners=[],
            safety_mode="safe",
            url_telemetry=telemetry,
        )

        self.assertEqual(findings, [])
        self.assertEqual(policy["status"], "skipped_safe_mode")
        snapshot = telemetry.snapshot()
        self.assertEqual(snapshot["attempted_url_count"], 0)
        self.assertEqual(snapshot["successfully_tested_url_count"], 0)
        self.assertEqual(snapshot["skipped_url_count"], 1)
        self.assertEqual(
            snapshot["skip_reasons"],
            {"safe_mode_forms_disabled": 1},
        )

    def test_partial_module_failure_counts_only_successful_execution_as_tested(self):
        telemetry = URLTelemetry()
        engine = AsyncScanEngine(url_telemetry=telemetry)
        url = "https://example.test/items?id=1"

        class PassingModule:
            async def scan_url_async(self, *_args):
                return []

        class FailingModule:
            async def scan_url_async(self, *_args):
                raise RuntimeError("Authorization: Bearer hidden-token")

        async def execute():
            await engine._run_url_scanner(None, url, {"id": "1"}, FailingModule())
            await engine._run_url_scanner(None, url, {"id": "1"}, PassingModule())

        run_coroutine_sync(execute())
        snapshot = telemetry.snapshot()
        self.assertEqual(snapshot["attempted_url_count"], 1)
        self.assertEqual(snapshot["successfully_tested_url_count"], 1)
        self.assertEqual(snapshot["failed_url_count"], 1)
        self.assertEqual(snapshot["partial_failure_url_count"], 1)
        self.assertEqual(snapshot["failure_reasons"], {"module_error": 1})
        self.assertNotIn("hidden-token", json.dumps(snapshot))

    def test_cancelled_module_is_failed_not_successfully_tested(self):
        telemetry = URLTelemetry()
        engine = AsyncScanEngine(url_telemetry=telemetry)
        started = asyncio.Event()

        class WaitingModule:
            async def scan_url_async(self, *_args):
                started.set()
                await asyncio.Event().wait()

        async def execute():
            task = asyncio.create_task(engine._run_url_scanner(
                None,
                "https://example.test/wait",
                {"q": "x"},
                WaitingModule(),
            ))
            await started.wait()
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task

        run_coroutine_sync(execute())
        snapshot = telemetry.snapshot()
        self.assertEqual(snapshot["attempted_url_count"], 1)
        self.assertEqual(snapshot["successfully_tested_url_count"], 0)
        self.assertEqual(snapshot["failed_url_count"], 1)
        self.assertEqual(snapshot["failure_reasons"], {"scan_cancelled": 1})

    def test_http_redirect_policy_allows_only_same_host_secure_upgrade(self):
        with patch(
            "scanner.security.ssrf_protection.SSRFProtector.is_safe_url",
            return_value=True,
        ):
            self.assertTrue(_is_safe_redirect(
                "http://example.test:80/start",
                "https://EXAMPLE.test:443/final",
            ))
            self.assertFalse(_is_safe_redirect(
                "https://example.test/start",
                "http://example.test/final",
            ))
            self.assertFalse(_is_safe_redirect(
                "http://example.test/start",
                "https://sub.example.test/final",
            ))
            self.assertFalse(_is_safe_redirect(
                "http://example.test:8080/start",
                "https://example.test:8443/final",
            ))

    def test_api_and_json_export_publish_the_same_url_telemetry_shape(self):
        telemetry = URLTelemetry()
        telemetry.discovered("https://example.test/")
        telemetry.attempted("https://example.test/")
        telemetry.navigated("https://example.test/")
        telemetry.tested("https://example.test/")
        snapshot = telemetry.snapshot()
        scan = {
            "status": "completed",
            "url_telemetry": snapshot,
            "scan_performance": {"url_telemetry": snapshot},
            "findings": [],
            "canonical_findings": [],
            "urls": ["https://example.test/"],
        }

        status = api_server._scan_status_payload("scan-1", scan)
        report = build_scan_json(
            scan_config=ScanConfig(
                scan_id="scan-1",
                target_base_url="https://example.test",
            ),
            urls=scan["urls"],
            url_telemetry=snapshot,
        )

        self.assertEqual(status["url_telemetry"], snapshot)
        self.assertEqual(status["coverage"]["url_telemetry"], snapshot)
        self.assertEqual(report["coverage"]["url_telemetry"], snapshot)


if __name__ == "__main__":
    unittest.main()
