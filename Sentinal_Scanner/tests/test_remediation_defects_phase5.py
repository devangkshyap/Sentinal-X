"""Phase 5: Critical Defect Remediation & Regression Test Suite for Sentinal X.

Validates the permanent fixes for all confirmed Phase 4 defects:
1. Stored XSS entity-unescape false positive elimination.
2. CSRF host-page fetching and extended enterprise SameSite cookie recognition.
3. Dynamic JWT verification with baseline comparisons against protected endpoints.
4. SSRF contextual CVSS v3.1 scoring (elimination of unconditional 10.0).
5. OAST infrastructure configurability and graceful offline reporting.
6. XXE indicator refinement (elimination of generic XML error patterns).
7. IDOR dual-session cross-user verification and public catalog parameter exclusion.
"""
from __future__ import annotations

import base64
import http.server
import json
import os
import socketserver
import sys
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlsplit

PROJECT_ROOT = Path(__file__).resolve().parents[1]
BACKEND_ROOT = PROJECT_ROOT / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import requests
from scanner.modules.csrf_scanner import CSRFScanner
from scanner.modules.idor_scanner import IDORScanner, PUBLIC_CATALOG_PARAMS
from scanner.modules.jwt_scanner import JWTScanner
from scanner.modules.ssrf_scanner import SSRFScanner, _OOBClient
from scanner.modules.xss_scanner import XSSScanner
from scanner.modules.xxe_scanner import XXEScanner
from scanner.utils.cvss_calculator import calculate_cvss, score_cvss_v31


class RemediationMockHandler(http.server.BaseHTTPRequestHandler):
    """Local mock HTTP server providing controlled endpoints for Phase 5 verification."""
    server_version = "GenericWebServer"
    sys_version = ""

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        parsed = urlsplit(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        # CSRF host page rendering a POST form
        if path == "/app/settings":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Set-Cookie", "PHPSESSID=session_secret_php; SameSite=Strict; Path=/")
            self.end_headers()
            self.wfile.write(b"<html><body><form action='/api/save-settings' method='POST'><input name='email'></form></body></html>")
            return

        # POST action endpoint returning 405 on GET
        if path == "/api/save-settings":
            self.send_response(405)
            self.send_header("Allow", "POST")
            self.end_headers()
            self.wfile.write(b"Method Not Allowed")
            return

        # JWT Protected Resource
        if path == "/api/jwt/profile":
            auth_header = self.headers.get("Authorization", "")
            if not auth_header.startswith("Bearer "):
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error": "Unauthorized"}')
                return

            token = auth_header.removeprefix("Bearer ").strip()
            parts = token.split(".")
            if len(parts) >= 2:
                try:
                    padded = parts[0] + "=" * (-len(parts[0]) % 4)
                    header = json.loads(base64.b64decode(padded, altchars=b"-_"))
                    alg = str(header.get("alg", "")).lower()
                    if alg == "none":
                        # Intentionally vulnerable to alg: none
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(b'{"user": "admin", "secret_data": "top_secret_classified"}')
                        return
                except Exception:
                    pass

            if "valid_token" in token or "fake_valid_token" in token or "ZmFrZV92YWxpZF90b2tlbl" in token:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"user": "admin", "secret_data": "top_secret_classified"}')
                return

            self.send_response(403)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"error": "Forbidden: invalid signature"}')
            return

        # IDOR Endpoint
        if path == "/api/user/document":
            doc_id = query.get("doc_id", [""])[0]
            auth_cookie = self.headers.get("Cookie", "")
            if "user=user_a" in auth_cookie:
                if doc_id == "101":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"doc_id": 101, "owner": "alice@example.com", "content": "Alice Secret Tax Record"}')
                    return
            elif "user=user_b" in auth_cookie:
                # User B requesting User A's document 101 -> IDOR vulnerable returns 200
                if doc_id == "101":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"doc_id": 101, "owner": "alice@example.com", "content": "Alice Secret Tax Record"}')
                    return
                elif doc_id == "202":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"doc_id": 202, "owner": "bob@example.com", "content": "Bob Public Note"}')
                    return

            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"Not Found")
            return

        self.send_response(404)
        self.end_headers()


class RemediationDefectsPhase5Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = socketserver.TCPServer(("127.0.0.1", 0), RemediationMockHandler)
        cls.port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    # =========================================================================
    # 1. Stored XSS Entity-Unescape False Positive Elimination (Defect 1)
    # =========================================================================
    def test_stored_xss_entity_encoded_markup_is_not_flagged(self):
        scanner = XSSScanner(timeout=5)
        marker = "XSSTEST_SAFE_123"

        # Safe HTML entity-encoded comment
        safe_body = f"<html><body><div class='comment'>&lt;script&gt;alert(&quot;{marker}&quot;)&lt;/script&gt;</div></body></html>"
        sink = scanner._find_marker_sink(safe_body, marker)
        self.assertIsNone(sink, "HTML entity-encoded text must NOT be detected as an executable sink.")

        # Executable unescaped markup
        exec_body = f"<html><body><div class='comment'><script>alert('{marker}')</script></div></body></html>"
        sink_exec = scanner._find_marker_sink(exec_body, marker)
        self.assertEqual(sink_exec, "script-tag", "Raw literal <script> must be detected as script-tag sink.")

    # =========================================================================
    # 2. CSRF Host-Page Fetching & Extended SameSite Cookies (Defects 2 & 3)
    # =========================================================================
    def test_csrf_host_page_fetching_and_samesite_cookie_protection(self):
        scanner = CSRFScanner(timeout=5)

        # Form points action to /api/save-settings (which 405s on GET)
        # but page_url points to /app/settings (which sets PHPSESSID with SameSite=Strict)
        form_data = {
            "action": f"{self.base_url}/api/save-settings",
            "page_url": f"{self.base_url}/app/settings",
            "method": "POST",
            "inputs": [{"name": "email", "type": "text"}],
        }

        findings = scanner.scan_form(form_data)
        # Because /app/settings sets PHPSESSID with SameSite=Strict, finding must be suppressed!
        self.assertEqual(len(findings), 0, "SameSite=Strict on PHPSESSID must suppress CSRF false positives.")

    # =========================================================================
    # 3. Dynamic JWT Verification with Baseline Comparisons (Defect 4)
    # =========================================================================
    def test_dynamic_jwt_verification_detects_server_acceptance(self):
        scanner = JWTScanner()

        # Construct a token declaring HS256
        h = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').rstrip(b"=").decode()
        p = base64.urlsafe_b64encode(b'{"user":"admin","role":"admin"}').rstrip(b"=").decode()
        sig = base64.urlsafe_b64encode(b'fake_valid_token_signature_12345').rstrip(b"=").decode()
        token = f"{h}.{p}.{sig}"

        # 1. Offline inspection marks as POTENTIAL
        offline_findings = scanner.scan_token(token)
        self.assertEqual(offline_findings, [], "Valid non-none token without weak secret produces 0 offline findings")

        # 2. Dynamic test against endpoint accepting alg=none
        session = requests.Session()
        endpoint = f"{self.base_url}/api/jwt/profile"

        dynamic_findings = scanner.verify_token_acceptance(token, endpoint, session)
        self.assertGreaterEqual(len(dynamic_findings), 1)
        accepted_finding = dynamic_findings[0]
        self.assertEqual(accepted_finding["type"], "jwt-none-algorithm-accepted")
        self.assertEqual(accepted_finding["validation_status"], "CONFIRMED")
        self.assertEqual(accepted_finding["confidence"], 98)
        self.assertIn("Server returned HTTP 200", accepted_finding["evidence"])

    # =========================================================================
    # 4. Contextual SSRF CVSS v3.1 Scoring (Defect 5)
    # =========================================================================
    def test_ssrf_cvss_scoring_is_contextual_not_unconditional_10(self):
        # Metadata SSRF should be 8.6 (High), not 10.0 (Critical)
        meta_res = calculate_cvss("ssrf-metadata")
        self.assertEqual(meta_res["score"], 8.6)
        self.assertEqual(meta_res["vector"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N")

        # Internal LAN SSRF should be 7.2 (High)
        lan_res = calculate_cvss("ssrf-internal")
        self.assertEqual(lan_res["score"], 7.2)
        self.assertEqual(lan_res["vector"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N")

        # Blind OOB SSRF should be 5.8 (Medium)
        oob_res = calculate_cvss("ssrf-oob")
        self.assertEqual(oob_res["score"], 5.8)
        self.assertEqual(oob_res["vector"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N")

        # RCE SSRF is 10.0
        rce_res = calculate_cvss("ssrf-rce")
        self.assertEqual(rce_res["score"], 10.0)

    # =========================================================================
    # 5. Configurable OAST Infrastructure & Offline Reporting (Defect 6)
    # =========================================================================
    def test_oast_client_configurable_provider_and_graceful_offline_status(self):
        # Test custom callback URL configuration
        custom_cb = "http://collaborator.internal.corp:8080/callback"
        client = _OOBClient(callback_url=custom_cb)
        self.assertTrue(client.available)
        payload_url = client.get_payload_url(tag="ssrf-test")
        self.assertIn("collaborator.internal.corp:8080", payload_url)
        self.assertIn("tag=ssrf-test", payload_url)

        # Test unreachable OAST server reports clear offline status
        unreachable = _OOBClient(server_url="http://127.0.0.1:1")
        self.assertFalse(unreachable.available)
        self.assertIn("unreachable", unreachable.status_message.lower())

    # =========================================================================
    # 6. XXE Refined Indicators (Defect 6 & Scoring)
    # =========================================================================
    def test_xxe_generic_xml_error_is_not_confirmed(self):
        scanner = XXEScanner(timeout=5)

        class MockResp:
            text = "XML error: Start tag expected, '<' not found at line 1"

        # Generic XML parse error must return None (eliminated false positive)
        res = scanner._check_xxe_response("http://test.local", "xml", "test", "target", MockResp())
        self.assertIsNone(res, "Generic XML parse errors must NOT be reported as XXE.")

        # Real entity resolution error
        class MockEntityErrorResp:
            text = "Warning: DOMDocument::loadXML(): failed to load external entity 'file:///etc/passwd'"

        res_err = scanner._check_xxe_response("http://test.local", "xml", "test", "target", MockEntityErrorResp())
        self.assertIsNotNone(res_err)
        self.assertEqual(res_err["type"], "xxe-error")
        self.assertEqual(res_err["validation_status"], "POTENTIAL")

        # Real in-band file read
        class MockFileResp:
            text = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"

        res_file = scanner._check_xxe_response("http://test.local", "xml", "test", "target", MockFileResp())
        self.assertIsNotNone(res_file)
        self.assertEqual(res_file["type"], "xxe-file-read")
        self.assertEqual(res_file["validation_status"], "CONFIRMED")

    # =========================================================================
    # 7. IDOR Dual-Session Cross-User Verification (Defect 7)
    # =========================================================================
    def test_idor_dual_session_confirms_cross_user_boundary_violation(self):
        session_a = requests.Session()
        session_a.headers.update({"Cookie": "user=user_a"})

        session_b = requests.Session()
        session_b.headers.update({"Cookie": "user=user_b"})

        scanner = IDORScanner(timeout=5, session=session_a, session_b=session_b)
        url = f"{self.base_url}/api/user/document"
        params = {"doc_id": "101"}

        findings = scanner.scan_url(url, params)
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding["type"], "idor")
        self.assertEqual(finding["validation_status"], "CONFIRMED")
        self.assertEqual(finding["confidence"], 95)
        self.assertIn("Cross-user IDOR confirmed", finding["evidence"])

    def test_idor_public_catalog_parameters_excluded(self):
        scanner = IDORScanner(timeout=5)
        self.assertFalse(scanner._is_likely_id_param("page"))
        self.assertFalse(scanner._is_likely_id_param("limit"))
        self.assertFalse(scanner._is_likely_id_param("category"))
        self.assertFalse(scanner._is_likely_id_param("sort"))
        self.assertTrue(scanner._is_likely_id_param("user_id"))
        self.assertTrue(scanner._is_likely_id_param("account_id"))
        self.assertTrue(scanner._is_likely_id_param("doc_id"))


if __name__ == "__main__":
    unittest.main()

