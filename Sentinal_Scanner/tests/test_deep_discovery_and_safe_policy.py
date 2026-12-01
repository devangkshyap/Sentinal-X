from __future__ import annotations

import os
import subprocess
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from flask import Flask, jsonify


BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

import api_server
from scanner.core.crawler import WebCrawler
from scanner.modules.xss_scanner import XSSScanner
from scanner.security import rate_limiter
from scanner.security.ssrf_protection import SSRFProtector
from scanner.security.target_policy import TargetPolicyError, validate_http_target
from scanner.security.api_validation import ScanRequestSchema


class DeepDiscoveryTests(unittest.IsolatedAsyncioTestCase):
    async def test_spa_route_discovery_includes_framework_and_client_routes(self):
        crawler = WebCrawler("https://spa.example.test")

        class Page:
            async def evaluate(self, script):
                if "__NEXT_DATA__" in script:
                    return {"pages": ["/dashboard", "/account"]}
                return ["/settings", "//outside.example.test/route"]

        routes = await crawler._extract_spa_routes_async(Page())
        self.assertEqual(routes, {
            "https://spa.example.test/dashboard",
            "https://spa.example.test/account",
            "https://spa.example.test/settings",
        })

    async def test_dynamic_form_discovery_filters_out_of_origin_actions(self):
        crawler = WebCrawler("https://spa.example.test")
        page = AsyncMock()
        page.evaluate.return_value = [
            {
                "action": "https://spa.example.test/api/search",
                "method": "post",
                "inputs": [{"name": "query", "type": "text", "value": ""}],
            },
            {
                "action": "https://outside.example.test/collect",
                "method": "post",
                "inputs": [{"name": "token", "type": "text", "value": ""}],
            },
        ]

        forms = await crawler._extract_forms_async(page, "https://spa.example.test")
        self.assertEqual(len(forms), 1)
        self.assertEqual(forms[0]["action"], "https://spa.example.test/api/search")


class BrowserXssEvidenceTests(unittest.TestCase):
    def test_existing_dom_xss_check_returns_only_evidence_backed_finding(self):
        scanner = XSSScanner(timeout=1)
        with (
            patch.object(scanner, "_get_pool", return_value=SimpleNamespace(_unavailable=False)),
            patch.object(scanner, "_expanded_xss_payloads", return_value=["<img src=x onerror=alert('{MARKER}')>"]),
            patch.object(scanner, "_playwright_check", return_value="Marker reached DOM sink (event-handler:onerror)"),
        ):
            findings = scanner._scan_param_dom(
                "https://spa.example.test/search",
                {"q": "ordinary"},
                "q",
            )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["type"], "xss-dom")
        self.assertIn("Marker reached DOM sink", findings[0]["evidence"])
        self.assertEqual(findings[0]["confidence"], 93)


class SafeTargetPolicyTests(unittest.TestCase):
    def test_crawler_normalizes_host_case_default_ports_and_enforces_origin_scope(self):
        crawler = WebCrawler("https://example.test")

        self.assertEqual(
            crawler._normalize_url(
                "HTTPS://EXAMPLE.TEST:443/search?q=one#section",
                crawler.base_url,
            ),
            "https://example.test/search?q=one",
        )
        self.assertTrue(crawler._same_domain("https://EXAMPLE.TEST:443/search"))
        self.assertFalse(crawler._same_domain("http://example.test/search"))
        self.assertFalse(crawler._same_domain("https://sub.example.test/search"))
        self.assertFalse(crawler._same_domain("https://example.test:8443/search"))
        self.assertFalse(
            crawler._same_domain("https://user:password@example.test/search")
        )
    def test_target_policy_can_be_imported_before_core_modules(self):
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                "from scanner.security.target_policy import validate_http_target; "
                "validate_http_target('https://example.test', resolve_dns=False)",
            ],
            cwd=BACKEND_ROOT,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

        self.assertEqual(result.returncode, 0, result.stderr)

    def test_scan_schema_rejects_credentials_embedded_in_target_url(self):
        with self.assertRaisesRegex(
            ValueError,
            "configure authentication separately",
        ):
            ScanRequestSchema(url="https://alice:private-password@example.test")

    def test_dast_endpoint_rejects_url_userinfo_without_echoing_it(self):
        target = "https://" + "user:password@" + "example.test/test"
        with patch.dict(os.environ, {"secprobe_ENTERPRISE_AUTH": "false"}):
            response = api_server.app.test_client().post(
                "/api/scan",
                json={"url": target},
                environ_base={"REMOTE_ADDR": "127.0.0.1"},
            )
        self.assertEqual(response.status_code, 400)
        body = response.get_data(as_text=True)
        self.assertNotIn("user:password", body)
        self.assertNotIn("password@example.test", body)

    def test_sast_endpoint_rejects_url_userinfo_before_starting_scan(self):
        target = "https://" + "admin:secret@" + "example.test/repository"
        with patch.dict(os.environ, {"secprobe_ENTERPRISE_AUTH": "false"}):
            with patch.object(api_server, "_set_scan_state") as set_scan_state:
                response = api_server.app.test_client().post(
                    "/api/scan/repo",
                    json={"repo_url": target},
                    environ_base={"REMOTE_ADDR": "127.0.0.1"},
                )
        self.assertEqual(response.status_code, 400)
        self.assertNotIn("admin:secret", response.get_data(as_text=True))
        set_scan_state.assert_not_called()

    def test_private_ip_target_requires_explicit_lab_authorization(self):
        with self.assertRaises(TargetPolicyError):
            validate_http_target("http://127.0.0.1:8765")
        validate_http_target("http://127.0.0.1:8765", safety_mode="lab")
        validate_http_target("http://127.0.0.1:8765", allow_private_targets=True)

    def test_ssrf_protector_blocks_private_ip_without_explicit_override(self):
        with patch.dict(os.environ, {"secprobe_ALLOW_PRIVATE_TARGETS": "false"}, clear=True):
            self.assertFalse(SSRFProtector.is_safe_url("http://127.0.0.1:8765"))
            self.assertTrue(SSRFProtector.is_safe_url(
                "http://127.0.0.1:8765",
                allow_private=True,
            ))

    def test_existing_rate_limit_returns_429_after_configured_limit(self):
        app = Flask("rate-limit-test")
        endpoint_path = "/test-rate-limit-policy"

        @app.route(endpoint_path)
        @rate_limiter.rate_limit(limit=2, window=60)
        def limited_endpoint():
            return jsonify({"ok": True})

        rate_key = f"rate_limit:127.0.0.1:{endpoint_path}"
        rate_limiter._memory_hits.pop(rate_key, None)
        client = app.test_client()
        try:
            self.assertEqual(client.get(endpoint_path).status_code, 200)
            self.assertEqual(client.get(endpoint_path).status_code, 200)
            blocked = client.get(endpoint_path)
            self.assertEqual(blocked.status_code, 429)
            self.assertEqual(blocked.get_json()["error"], "Rate limit exceeded")
        finally:
            rate_limiter._memory_hits.pop(rate_key, None)


if __name__ == "__main__":
    unittest.main()
