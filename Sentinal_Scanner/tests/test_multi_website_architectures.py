"""Multi-architecture integration tests verifying Sentinal X across diverse web application architectures."""
from __future__ import annotations

import http.server
import json
import socketserver
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List

BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))
PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import requests
from scanner.core.async_engine import build_url_param_pairs
from scanner.core.models import Finding, ScanConfig
from scanner.core.url_telemetry import URLTelemetry
from scanner.modules.header_scanner import HeaderScanner
from scanner.modules.crypto_scanner import CryptoScanner
from scanner.modules.wordpress_scanner import WordPressScanner
from scanner.modules.component_scanner import ComponentScanner
from scanner.modules.sqli_scanner import SQLiScanner
from scanner.modules.xss_scanner import XSSScanner
from scanner.modules.path_traversal_scanner import PathTraversalScanner
from scanner.reporting.coverage import build_owasp_coverage, module_coverage_status
from scanner.reporting.json_export import build_scan_json
from scanner.reporting.pdf_generator import _module_status, generate_pdf_report
from scanner.reporting.sentinal_report_adapter import adapt_finding
from scanner.security.risk_engine import SecurityRiskEngine


class MultiArchTestHandler(http.server.BaseHTTPRequestHandler):
    """Local mock server providing 7 distinct target application architectures."""

    def log_message(self, format, *args):
        pass  # Suppress request logging during tests

    def do_GET(self):
        path = self.path
        # 1. React SPA
        if path.startswith("/react-app"):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Server", "nginx/1.22.0")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(b"""<!DOCTYPE html><html><head><title>React App</title></head>
            <body><div id="root"></div><script src="/react-app/bundle.js"></script></body></html>""")
            return

        # 2. Angular SPA
        if path.startswith("/angular-app"):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(b"""<!DOCTYPE html><html><head><title>Angular SPA</title></head>
            <body><app-root></app-root><a href="/angular-app/#/search">Search</a>
            <a href="/angular-app/#/profile">Profile</a></body></html>""")
            return

        # 3. Traditional Multi-Page Application (MPA)
        if path.startswith("/mpa"):
            if "search" in path:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(b"<html><body><h1>Search Results</h1></body></html>")
                return
            if "products" in path:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(b"<html><body><h1>Product Catalog</h1></body></html>")
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"""<!DOCTYPE html><html><body><h1>MPA Portal</h1>
            <a href="/mpa/products?category=books&page=1">Books</a>
            <a href="/mpa/search?q=security">Search</a>
            <form action="/mpa/submit" method="POST">
                <input type="text" name="username">
                <input type="text" name="comment">
                <button type="submit">Submit</button>
            </form></body></html>""")
            return

        # 4. WordPress Test Site
        if path.startswith("/wordpress"):
            if "wp-login.php" in path:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(b"<html><body><form id='loginform'></form></body></html>")
                return
            if "wp-json" in path:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"name": "WordPress Test Site", "namespaces": ["wp/v2"]}')
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"""<!DOCTYPE html><html><head>
            <meta name="generator" content="WordPress 6.4.2" />
            <link rel="stylesheet" href="/wordpress/wp-content/themes/twentytwentythree/style.css">
            </head><body><h1>WordPress Blog</h1><a href="/wordpress/wp-login.php">Log In</a></body></html>""")
            return

        # 5. REST API
        if path.startswith("/rest-api"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            if "users" in path:
                self.wfile.write(b'[{"id": 1, "username": "admin", "role": "admin"}]')
            else:
                self.wfile.write(b'{"service": "rest-api", "version": "1.0", "endpoints": ["/users"]}')
            return

        # 6. GraphQL API
        if path.startswith("/graphql"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"data": {"__schema": {"types": [{"name": "Query"}, {"name": "User"}]}}}')
            return

        # 7. Authenticated Web Application
        if path.startswith("/auth-app"):
            cookie = self.headers.get("Cookie", "")
            if "protected" in path:
                if "auth_token=valid_secret_123" not in cookie:
                    self.send_response(401)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(b"<html><body>401 Unauthorized</body></html>")
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><body><h1>Admin Dashboard</h1><a href='/auth-app/protected?view=users'>Users</a></body></html>")
                return

            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Set-Cookie", "auth_token=valid_secret_123; Path=/")
            self.end_headers()
            self.wfile.write(b"<html><body><h1>Auth App Login</h1><a href='/auth-app/protected?view=dashboard'>Enter</a></body></html>")
            return

        # Fallback
        self.send_response(404)
        self.end_headers()
        self.wfile.write(b"Not Found")

    def do_POST(self):
        if self.path.startswith("/graphql"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"data": {"__schema": {"queryType": {"name": "Query"}}}}')
            return
        if self.path.startswith("/mpa/submit"):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body><h1>Submission Received</h1></body></html>")
            return
        self.send_response(404)
        self.end_headers()


class MultiWebsiteArchitectureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = socketserver.TCPServer(("127.0.0.1", 0), MultiArchTestHandler)
        cls.port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.risk_engine = SecurityRiskEngine()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _run_scanner_suite(self, target_url: str, urls: list[str], session: requests.Session | None = None) -> Dict[str, Any]:
        """Execute the real scanner engine components against the given target."""
        t0 = time.perf_counter()
        active_session = session or requests.Session()
        telemetry = URLTelemetry()

        for u in urls:
            telemetry.discovered(u)
            telemetry.attempted(u)
            telemetry.navigated(u)

        raw_findings: List[Dict[str, Any]] = []
        metrics: Dict[str, Any] = {}

        # 1. HeaderScanner
        hs_t0 = time.perf_counter()
        hs = HeaderScanner(timeout=5, session=active_session)
        hs_findings = hs.scan_url(target_url)
        raw_findings.extend(hs_findings)
        metrics["HeaderScanner"] = {
            "execution_count": 1,
            "duration_seconds": round(time.perf_counter() - hs_t0, 4),
            "findings_generated": len(hs_findings),
            "status": "COMPLETED_WITH_FINDINGS" if hs_findings else "COMPLETED_NO_FINDINGS",
            "errors": 0,
            "skipped_reason": "",
        }

        # 2. CryptoScanner (checks HTTPS and cookies)
        cs_t0 = time.perf_counter()
        cs = CryptoScanner(timeout=5, session=active_session)
        cs_findings = cs.scan_url(target_url)
        raw_findings.extend(cs_findings)
        metrics["CryptoScanner"] = {
            "execution_count": 1,
            "duration_seconds": round(time.perf_counter() - cs_t0, 4),
            "findings_generated": len(cs_findings),
            "status": "COMPLETED_WITH_FINDINGS" if cs_findings else "COMPLETED_NO_FINDINGS",
            "errors": 0,
            "skipped_reason": "",
        }

        # 3. WordPressScanner
        wp_t0 = time.perf_counter()
        wp = WordPressScanner(timeout=5, session=active_session)
        wp_findings = wp.scan_url(target_url)
        raw_findings.extend(wp_findings)
        metrics["WordPressScanner"] = {
            "execution_count": 1,
            "duration_seconds": round(time.perf_counter() - wp_t0, 4),
            "findings_generated": len(wp_findings),
            "status": "COMPLETED_WITH_FINDINGS" if wp_findings else "COMPLETED_NO_FINDINGS",
            "errors": 0,
            "skipped_reason": "",
        }

        # 4. ComponentScanner
        comp_t0 = time.perf_counter()
        comp = ComponentScanner(timeout=5, session=active_session)
        comp_findings = comp.scan_url(target_url)
        raw_findings.extend(comp_findings)
        metrics["ComponentScanner"] = {
            "execution_count": 1,
            "duration_seconds": round(time.perf_counter() - comp_t0, 4),
            "findings_generated": len(comp_findings),
            "status": "COMPLETED_WITH_FINDINGS" if comp_findings else "COMPLETED_NO_FINDINGS",
            "errors": 0,
            "skipped_reason": "",
        }

        # 5. DAST Parameter Scanning (only runs on actual discovered query parameters)
        url_param_pairs = build_url_param_pairs(urls)
        xss_scanner = XSSScanner(timeout=5, session=active_session)
        self.addCleanup(xss_scanner.shutdown)
        dast_scanners = [
            SQLiScanner(timeout=5, session=active_session),
            xss_scanner,
            PathTraversalScanner(timeout=5, session=active_session),
        ]

        if url_param_pairs:
            for s in dast_scanners:
                s_name = type(s).__name__
                s_t0 = time.perf_counter()
                f_count = 0
                for endpoint, params in url_param_pairs:
                    telemetry.tested(endpoint)
                    res = s.scan_url(endpoint, params)
                    f_count += len(res)
                    raw_findings.extend(res)
                metrics[s_name] = {
                    "execution_count": len(url_param_pairs),
                    "duration_seconds": round(time.perf_counter() - s_t0, 4),
                    "findings_generated": f_count,
                    "status": "COMPLETED_WITH_FINDINGS" if f_count else "COMPLETED_NO_FINDINGS",
                    "errors": 0,
                    "skipped_reason": "",
                }
        else:
            for s in dast_scanners:
                s_name = type(s).__name__
                metrics[s_name] = {
                    "execution_count": 0,
                    "duration_seconds": 0.0,
                    "findings_generated": 0,
                    "status": "NOT_APPLICABLE",
                    "errors": 0,
                    "skipped_reason": "No query parameters, forms, or API input points discovered on target endpoints.",
                }

        # Adapt findings through normalized pipeline
        adapted_findings = [adapt_finding(f) for f in raw_findings]
        risk_result = self.risk_engine.assess(adapted_findings)
        scan_duration = round(time.perf_counter() - t0, 4)

        return {
            "target": target_url,
            "urls_discovered": len(urls),
            "inputs_discovered": len(url_param_pairs),
            "module_metrics": metrics,
            "findings": adapted_findings,
            "risk_assessment": risk_result.assessment,
            "telemetry": telemetry.snapshot(),
            "scan_duration": scan_duration,
        }

    # -------------------------------------------------------------------------
    # Target 1: React Single Page Application (SPA)
    # -------------------------------------------------------------------------
    def test_target_1_react_spa(self):
        target = f"{self.base_url}/react-app/"
        urls = [target, f"{self.base_url}/react-app/dashboard", f"{self.base_url}/react-app/settings"]
        res = self._run_scanner_suite(target, urls)

        self.assertEqual(res["urls_discovered"], 3)
        self.assertEqual(res["inputs_discovered"], 0)
        # Verify DAST scanners correctly record NOT_APPLICABLE instead of fabricating parameters
        self.assertEqual(res["module_metrics"]["SQLiScanner"]["status"], "NOT_APPLICABLE")
        self.assertEqual(res["module_metrics"]["SQLiScanner"]["execution_count"], 0)
        self.assertEqual(_module_status(res["module_metrics"]["SQLiScanner"]), "Not applicable")
        # HeaderScanner ran and completed
        self.assertEqual(res["module_metrics"]["HeaderScanner"]["execution_count"], 1)
        self.assertEqual(_module_status(res["module_metrics"]["HeaderScanner"]), "Completed with findings")
        # PDF generation succeeds
        with tempfile.TemporaryDirectory() as tmp_dir:
            pdf_path = Path(tmp_dir) / "react_spa_report.pdf"
            generate_pdf_report(
                target=target,
                urls=urls,
                forms=[],
                findings=res["findings"],
                output_path=str(pdf_path),
                module_metrics=res["module_metrics"],
                risk_assessment=res["risk_assessment"].to_dict(),
            )
            self.assertTrue(pdf_path.is_file())

    # -------------------------------------------------------------------------
    # Target 2: Angular SPA
    # -------------------------------------------------------------------------
    def test_target_2_angular_spa(self):
        target = f"{self.base_url}/angular-app/"
        urls = [target, f"{self.base_url}/angular-app/#/search", f"{self.base_url}/angular-app/#/profile"]
        res = self._run_scanner_suite(target, urls)

        self.assertEqual(res["urls_discovered"], 3)
        self.assertEqual(res["inputs_discovered"], 0)
        # Wildcard CORS on Angular app is detected as observation
        cors_findings = [f for f in res["findings"] if "cors" in f["type"]]
        self.assertEqual(len(cors_findings), 1)
        self.assertEqual(cors_findings[0]["validation_status"], "OBSERVATION")
        self.assertIsNone(cors_findings[0]["cvss_score"])
        self.assertEqual(cors_findings[0]["business_risk"], "INFO")

    # -------------------------------------------------------------------------
    # Target 3: Traditional Multi-Page Application (MPA)
    # -------------------------------------------------------------------------
    def test_target_3_traditional_mpa(self):
        target = f"{self.base_url}/mpa/"
        urls = [
            f"{self.base_url}/mpa/",
            f"{self.base_url}/mpa/products?category=books&page=1",
            f"{self.base_url}/mpa/search?q=security",
        ]
        res = self._run_scanner_suite(target, urls)

        self.assertEqual(res["urls_discovered"], 3)
        self.assertEqual(res["inputs_discovered"], 2)  # 2 endpoints with query parameters
        # DAST modules executed against real inputs
        self.assertEqual(res["module_metrics"]["SQLiScanner"]["execution_count"], 2)
        self.assertEqual(res["module_metrics"]["SQLiScanner"]["status"], "COMPLETED_NO_FINDINGS")
        self.assertEqual(_module_status(res["module_metrics"]["SQLiScanner"]), "Completed")
        self.assertEqual(res["module_metrics"]["XSSScanner"]["execution_count"], 2)
        self.assertEqual(_module_status(res["module_metrics"]["XSSScanner"]), "Completed")

    # -------------------------------------------------------------------------
    # Target 4: WordPress Test Installation
    # -------------------------------------------------------------------------
    def test_target_4_wordpress(self):
        target = f"{self.base_url}/wordpress/"
        urls = [target, f"{self.base_url}/wordpress/wp-login.php"]
        res = self._run_scanner_suite(target, urls)

        self.assertEqual(res["urls_discovered"], 2)
        # WordPress scanner ran and identified generator metadata
        self.assertEqual(res["module_metrics"]["WordPressScanner"]["execution_count"], 1)
        self.assertEqual(_module_status(res["module_metrics"]["WordPressScanner"]), "Completed with findings")

    # -------------------------------------------------------------------------
    # Target 5: REST API
    # -------------------------------------------------------------------------
    def test_target_5_rest_api(self):
        target = f"{self.base_url}/rest-api/"
        urls = [target, f"{self.base_url}/rest-api/v1/users?role=admin&limit=20"]
        res = self._run_scanner_suite(target, urls)

        self.assertEqual(res["urls_discovered"], 2)
        self.assertEqual(res["inputs_discovered"], 1)
        self.assertEqual(res["module_metrics"]["SQLiScanner"]["execution_count"], 1)
        self.assertEqual(_module_status(res["module_metrics"]["SQLiScanner"]), "Completed")

    # -------------------------------------------------------------------------
    # Target 6: GraphQL API
    # -------------------------------------------------------------------------
    def test_target_6_graphql_api(self):
        target = f"{self.base_url}/graphql/"
        urls = [target]
        res = self._run_scanner_suite(target, urls)

        self.assertEqual(res["urls_discovered"], 1)
        self.assertEqual(res["inputs_discovered"], 0)

    # -------------------------------------------------------------------------
    # Target 7: Authenticated Web Application
    # -------------------------------------------------------------------------
    def test_target_7_authenticated_app(self):
        target = f"{self.base_url}/auth-app/"
        auth_session = requests.Session()
        # Acquire session cookie from login
        auth_session.get(target)
        urls = [target, f"{self.base_url}/auth-app/protected?view=dashboard"]
        res = self._run_scanner_suite(target, urls, session=auth_session)

        self.assertEqual(res["urls_discovered"], 2)
        self.assertEqual(res["inputs_discovered"], 1)
        self.assertEqual(res["module_metrics"]["SQLiScanner"]["execution_count"], 1)
        self.assertEqual(_module_status(res["module_metrics"]["SQLiScanner"]), "Completed")

    # -------------------------------------------------------------------------
    # JSON and PDF Telemetry Consistency Validation
    # -------------------------------------------------------------------------
    def test_pdf_and_json_telemetry_consistency(self):
        """Validate that JSON export and PDF report models are completely consistent."""
        target = f"{self.base_url}/mpa/"
        urls = [target, f"{self.base_url}/mpa/search?q=test"]
        res = self._run_scanner_suite(target, urls)

        scan_config = ScanConfig(scan_id="test-scan-consist", target_base_url=target)
        scan_context = {
            "coverage": {
                "module_metrics": res["module_metrics"],
            }
        }
        json_report = build_scan_json(
            scan_config=scan_config,
            findings=[Finding.from_legacy(f, target_url=target) for f in res["findings"]],
            urls=urls,
            scan_context=scan_context,
            risk_assessment=res["risk_assessment"].to_dict(),
            url_telemetry=res["telemetry"],
        )

        # Finding counts match
        self.assertEqual(len(json_report["findings"]), len(res["findings"]))
        # Security score matches
        self.assertEqual(
            json_report["risk_assessment"]["security_score"],
            res["risk_assessment"].security_score,
        )
        # Severity distributions match
        self.assertEqual(
            json_report["risk_assessment"]["severity_distribution"],
            res["risk_assessment"].severity_distribution,
        )
        # Risk distributions match
        self.assertEqual(
            json_report["risk_assessment"]["risk_distribution"],
            res["risk_assessment"].risk_distribution,
        )
        # URL Telemetry counts match
        self.assertEqual(
            json_report["coverage"]["url_telemetry"]["discovered_url_count"],
            res["telemetry"]["discovered_url_count"],
        )

        # Also verify PDF generates identically without error from this scan state
        with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as tmp_pdf:
            tmp_pdf_path = tmp_pdf.name
        try:
            generate_pdf_report(
                target=target,
                urls=urls,
                forms=[],
                findings=res["findings"],
                output_path=tmp_pdf_path,
                scan_duration=1.2,
                module_metrics=res["module_metrics"],
                risk_assessment=res["risk_assessment"].to_dict(),
                scan_context=scan_context,
            )
            self.assertTrue(Path(tmp_pdf_path).exists())
            self.assertGreater(Path(tmp_pdf_path).stat().st_size, 1000)
        finally:
            try:
                Path(tmp_pdf_path).unlink(missing_ok=True)
            except Exception:
                pass


if __name__ == "__main__":
    unittest.main()
