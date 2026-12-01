from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch


BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from scanner.modules.graphql_advanced_scanner import GraphQLAdvancedScanner
from scanner.modules.grpc_scanner import GRPCScanner
from scanner.modules.jwt_scanner import JWTScanner
from scanner.modules.sast_scanner import SASTScanner
from scanner.modules.semgrep_scanner import SemgrepScanner
from scanner.modules.taint_analyzer import TaintAnalyzer
from scanner.modules.xss_scanner import XSSScanner
from api_server import (
    _dom_xss_enabled_for_profile,
    _graphql_endpoints_for_profile,
    _run_graphql_advanced_scan,
    _grpc_dast_enabled,
    _jwt_checks_enabled,
)


def _b64_json(value: dict) -> str:
    raw = json.dumps(value, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


class ModuleExecutionPathTests(unittest.TestCase):
    def test_jwt_none_algorithm_is_reported_without_disclosing_token(self):
        token = f"{_b64_json({'alg': 'none', 'typ': 'JWT'})}.{_b64_json({'sub': 'user-1'})}."

        findings = JWTScanner().scan_auth_config(
            {"type": "bearer", "token": token},
            url="https://api.example.test/",
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["type"], "jwt-none-algorithm")
        self.assertEqual(findings[0]["source"], "jwt-scanner")
        self.assertNotIn(token, json.dumps(findings))

    def test_jwt_weak_hmac_secret_requires_a_valid_signature(self):
        header = _b64_json({"alg": "HS256", "typ": "JWT"})
        payload = _b64_json({"sub": "user-1"})
        signing_input = f"{header}.{payload}".encode()
        signature = hmac.new(b"secret", signing_input, hashlib.sha256).digest()
        encoded_signature = base64.urlsafe_b64encode(signature).decode().rstrip("=")
        token = f"{header}.{payload}.{encoded_signature}"

        findings = JWTScanner().scan_token(token, url="https://api.example.test/")

        self.assertEqual([item["type"] for item in findings], ["jwt-weak-hmac-secret"])
        self.assertNotIn(token, json.dumps(findings))

    def test_jwt_scanner_ignores_malformed_and_strongly_signed_tokens(self):
        scanner = JWTScanner()
        self.assertEqual(scanner.scan_token("not-a-jwt"), [])
        header = _b64_json({"alg": "HS256"})
        payload = _b64_json({"sub": "user-1"})
        signed = f"{header}.{payload}".encode()
        signature = hmac.new(b"a-long-random-secret-not-in-the-test-list", signed, hashlib.sha256).digest()
        token = f"{header}.{payload}.{base64.urlsafe_b64encode(signature).decode().rstrip('=')}"
        self.assertEqual(scanner.scan_token(token), [])

    def test_deep_xss_profile_can_enable_dom_checks_without_changing_default(self):
        self.assertFalse(_dom_xss_enabled_for_profile("quick"))
        self.assertFalse(_dom_xss_enabled_for_profile("standard"))
        self.assertTrue(_dom_xss_enabled_for_profile("deep"))
        self.assertFalse(_dom_xss_enabled_for_profile("api"))
        self.assertTrue(_dom_xss_enabled_for_profile("full"))
        scanner = XSSScanner(dom_enabled=False)
        with (
            patch.object(scanner, "_scan_param_reflected", return_value=[]),
            patch.object(scanner, "_scan_param_dom") as dom_scan,
        ):
            self.assertEqual(scanner.scan_url("https://app.example.test/", {"q": "x"}), [])
        dom_scan.assert_not_called()

        scanner = XSSScanner(dom_enabled=True)
        with (
            patch.object(scanner, "_scan_param_reflected", return_value=[]),
            patch.object(scanner, "_scan_param_dom", return_value=[{"type": "xss-dom"}]) as dom_scan,
        ):
            self.assertEqual(
                scanner.scan_url("https://app.example.test/", {"q": "x"}),
                [{"type": "xss-dom"}],
            )
        dom_scan.assert_called_once()

    def test_graphql_and_jwt_execution_are_limited_to_their_intended_contexts(self):
        target = "https://api.example.test/graphql"
        discovered = [
            target,
            "https://api.example.test/v1/graphql",
            "https://other.example.test/graphql",
            "https://api.example.test/items",
        ]
        self.assertEqual(
            _graphql_endpoints_for_profile("quick", target, discovered),
            [],
        )
        self.assertEqual(
            _graphql_endpoints_for_profile("api", target, discovered),
            [target, "https://api.example.test/v1/graphql"],
        )
        self.assertTrue(_jwt_checks_enabled("api", {"type": "bearer", "token": "x"}))
        self.assertTrue(_jwt_checks_enabled("full", {"type": "bearer", "token": "x"}))
        self.assertFalse(_jwt_checks_enabled("quick", {"type": "bearer", "token": "x"}))

    def test_graphql_api_execution_adapts_findings_to_the_secprobe_pipeline(self):
        scanner = SimpleNamespace(
            scan=AsyncMock(return_value=[{
                "type": "GraphQL_DoS_Depth",
                "severity": "HIGH",
                "confidence": 90,
                "description": "Depth limit was not observed.",
            }])
        )
        with patch("api_server.GraphQLAdvancedScanner", return_value=scanner):
            findings, metrics = _run_graphql_advanced_scan(
                ["https://api.example.test/graphql"]
            )

        self.assertEqual(findings[0]["url"], "https://api.example.test/graphql")
        self.assertEqual(findings[0]["method"], "POST")
        self.assertEqual(findings[0]["source"], "graphql-advanced-scanner")
        self.assertEqual(findings[0]["source_engine"], "secprobe-a")
        self.assertEqual(findings[0]["evidence"], "Depth limit was not observed.")
        self.assertEqual(metrics[0]["findings"], 1)
        scanner.scan.assert_awaited_once_with("https://api.example.test/graphql")

    def test_grpc_execution_requires_the_explicit_configuration_flag(self):
        with patch.dict("os.environ", {}, clear=True):
            self.assertFalse(_grpc_dast_enabled())
        with patch.dict("os.environ", {"secprobe_ENABLE_GRPC_DAST": "1"}):
            self.assertTrue(_grpc_dast_enabled())

    def test_graphql_advanced_scanner_executes_both_existing_checks(self):
        scanner = GraphQLAdvancedScanner(session=object())
        scanner._send_query = AsyncMock(
            side_effect=[
                {"data": {"author": {"posts": []}}},
                {"data": [{"user": {"email": "a@example.test"}}, {"user": None}]},
            ]
        )

        import asyncio

        findings = asyncio.run(scanner.scan("https://api.example.test/graphql"))

        self.assertEqual(
            [finding["type"] for finding in findings],
            ["GraphQL_DoS_Depth", "GraphQL_Batching_Bypass"],
        )
        self.assertEqual(scanner._send_query.await_count, 2)

    def test_sast_scanner_runs_against_a_local_source_fixture(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "settings.py"
            source.write_text('password = "example-secret-value-123"\n', encoding="utf-8")
            scanner = SASTScanner()
            with patch.object(scanner, "_scan_dependencies", return_value=[]):
                findings = scanner.scan_repo(
                    str(root),
                    {"all": [str(source)]},
                )

        self.assertTrue(findings)
        self.assertTrue(any(item.get("category") == "secret" for item in findings))

    def test_semgrep_adapter_is_callable_without_installed_semgrep(self):
        scanner = SemgrepScanner()
        with patch.object(scanner, "check_semgrep_installed", return_value=False):
            self.assertEqual(scanner.scan_repo("C:\\nonexistent"), [])

    def test_semgrep_adapter_maps_mocked_engine_results(self):
        scanner = SemgrepScanner()
        semgrep_json = {
            "results": [{
                "check_id": "custom-express-reflected-xss",
                "path": "app.js",
                "start": {"line": 8},
                "extra": {
                    "severity": "ERROR",
                    "message": "Unescaped request data reaches response output.",
                    "lines": "res.send(req.query.name)",
                    "metadata": {"category": "xss", "cwe": "CWE-79"},
                },
            }],
            "errors": [],
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            with (
                patch.object(scanner, "check_semgrep_installed", return_value=True),
                patch.object(scanner, "_write_custom_rules", return_value=None),
                patch.object(scanner, "_build_rulesets", return_value=[]),
                patch.object(scanner, "_run_semgrep", return_value=semgrep_json),
            ):
                findings = scanner.scan_repo(temp_dir)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["source"], "semgrep")
        self.assertEqual(findings[0]["line"], 8)
        self.assertEqual(findings[0]["cwe"], "CWE-79")

    def test_taint_analyzer_executes_on_a_local_source_fixture(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "app.py"
            source.write_text(
                "@app.route('/items')\n"
                "def items(request):\n"
                "    value = request.args.get('q')\n"
                "    database.execute(value)\n",
                encoding="utf-8",
            )
            findings = TaintAnalyzer().scan_repo(
                str(root),
                {"python": [str(source)], "javascript": [], "all": [str(source)]},
            )

        self.assertTrue(findings)
        self.assertEqual(findings[0]["source"], "taint-analyzer")

    def test_grpc_scanner_adapter_maps_reflection_response(self):
        scanner = GRPCScanner("127.0.0.1", 50051)
        with patch(
            "scanner.modules.grpc_scanner.subprocess.run",
            return_value=SimpleNamespace(returncode=0, stdout="example.Health\n"),
        ):
            finding = scanner.scan_grpc_reflection()

        self.assertEqual(finding["type"], "gRPC_Reflection_Enabled")
        self.assertIn("example.Health", finding["description"])


if __name__ == "__main__":
    unittest.main()
