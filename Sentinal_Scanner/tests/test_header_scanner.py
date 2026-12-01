from __future__ import annotations

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock


BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from scanner.modules.header_scanner import HeaderScanner


class HeaderScannerTests(unittest.TestCase):
    def _scan(self, server_value: str):
        response = SimpleNamespace(
            status_code=200,
            headers={"Server": server_value},
        )
        session = Mock()
        session.get.side_effect = [response, response]
        return HeaderScanner(session=session).scan_url("https://example.test/")

    def test_generic_server_header_does_not_claim_version_disclosure(self):
        findings = self._scan("nginx")
        server_findings = [
            finding
            for finding in findings
            if finding.get("param") == "Server"
        ]

        self.assertEqual(len(server_findings), 1)
        finding = server_findings[0]
        self.assertEqual(finding["type"], "header-info-disclosure-generic")
        self.assertEqual(finding["severity"], "informational")
        self.assertIn("does not include a version", finding["description"])
        self.assertIn("no version pattern detected", finding["evidence"])

    def test_versioned_server_header_has_specific_evidence(self):
        findings = self._scan("Apache/2.4.51")
        server_findings = [
            finding
            for finding in findings
            if finding.get("param") == "Server"
        ]

        self.assertEqual(len(server_findings), 1)
        finding = server_findings[0]
        self.assertEqual(finding["type"], "header-info-disclosure-versioned")
        self.assertEqual(finding["severity"], "informational")
        self.assertIn("Apache/2.4.51", finding["evidence"])
        self.assertIn("verify whether", finding["description"])

    def test_obsolete_xss_header_absence_is_not_reported_or_scored(self):
        findings = self._scan("nginx")
        missing_headers = [
            finding.get("param")
            for finding in findings
            if finding.get("type") == "header-missing"
        ]

        self.assertNotIn("X-XSS-Protection", missing_headers)
        for finding in findings:
            if finding.get("type") == "header-missing":
                self.assertIn(finding["severity"], {"low", "informational"})
                self.assertNotIn("cvss_score", finding)

    def test_missing_security_headers_include_header_specific_remediation(self):
        findings = self._scan("nginx")
        missing_headers = {
            finding["param"]: finding
            for finding in findings
            if finding.get("type") == "header-missing"
        }

        self.assertEqual(
            set(missing_headers),
            {
                "X-Content-Type-Options",
                "X-Frame-Options",
                "Content-Security-Policy",
                "Referrer-Policy",
                "Permissions-Policy",
            },
        )
        self.assertIn("nosniff", missing_headers["X-Content-Type-Options"]["remediation"])
        self.assertIn("frame-ancestors", missing_headers["X-Frame-Options"]["remediation"])
        self.assertIn("restrictive", missing_headers["Content-Security-Policy"]["remediation"])

    def test_enforced_frame_ancestors_replaces_x_frame_options(self):
        response = SimpleNamespace(
            status_code=200,
            headers={"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"},
        )
        session = Mock()
        session.get.side_effect = [response, response]

        findings = HeaderScanner(session=session).scan_url("https://example.test/")

        self.assertNotIn(
            "X-Frame-Options",
            [finding.get("param") for finding in findings if finding["type"] == "header-missing"],
        )

    def test_report_only_frame_ancestors_does_not_replace_enforced_header(self):
        response = SimpleNamespace(
            status_code=200,
            headers={"Content-Security-Policy-Report-Only": "frame-ancestors 'none'"},
        )
        session = Mock()
        session.get.side_effect = [response, response]

        findings = HeaderScanner(session=session).scan_url("https://example.test/")

        self.assertIn(
            "X-Frame-Options",
            [finding.get("param") for finding in findings if finding["type"] == "header-missing"],
        )

    def test_non_document_response_does_not_report_browser_document_headers(self):
        response = SimpleNamespace(
            status_code=200,
            headers={"Content-Type": "application/json"},
        )
        session = Mock()
        session.get.side_effect = [response, response]

        findings = HeaderScanner(session=session).scan_url("https://example.test/api")

        missing_parameters = {
            finding.get("param")
            for finding in findings
            if finding.get("type") == "header-missing"
        }
        self.assertNotIn("Content-Security-Policy", missing_parameters)
        self.assertNotIn("X-Frame-Options", missing_parameters)
        self.assertNotIn("Referrer-Policy", missing_parameters)
        self.assertNotIn("Permissions-Policy", missing_parameters)
        self.assertIn("X-Content-Type-Options", missing_parameters)

    def test_hsts_is_checked_only_for_https(self):
        response = SimpleNamespace(status_code=200, headers={"Content-Type": "text/html"})
        session = Mock()
        session.get.side_effect = [response, response]
        https_findings = HeaderScanner(session=session).scan_url("https://example.test/")
        self.assertEqual(
            sum(finding.get("type") == "header-hsts-missing" for finding in https_findings),
            1,
        )

        session = Mock()
        session.get.side_effect = [response, response]
        http_findings = HeaderScanner(session=session).scan_url("http://example.test/")
        self.assertEqual(
            sum(finding.get("type") == "header-hsts-missing" for finding in http_findings),
            0,
        )

    def test_wildcard_cors_is_an_observation_not_a_confirmed_vulnerability(self):
        response = SimpleNamespace(
            status_code=200,
            headers={"Access-Control-Allow-Origin": "*"},
        )
        session = Mock()
        session.get.side_effect = [response, response]

        findings = HeaderScanner(session=session)._check_cors("https://example.test/", response)

        self.assertEqual(len(findings), 1)
        self.assertFalse(findings[0]["vulnerable"])
        self.assertEqual(findings[0]["severity"], "informational")
        self.assertEqual(findings[0]["finding_status"], "observation")
        self.assertNotIn("cvss_score", findings[0])

    def test_csp_unsafe_inline_is_not_flagged_when_a_nonce_is_present(self):
        findings = HeaderScanner()._check_csp_quality(
            "https://example.test/",
            "script-src 'unsafe-inline' 'nonce-abc123'",
        )
        self.assertEqual(findings, [])

    def test_csp_unsafe_inline_is_potential_and_not_a_cvss_finding(self):
        findings = HeaderScanner()._check_csp_quality(
            "https://example.test/",
            "default-src 'self'; script-src 'unsafe-inline'",
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["finding_status"], "potential")
        self.assertEqual(findings[0]["severity"], "low")
        self.assertFalse(findings[0]["vulnerable"])
        self.assertNotIn("cvss_score", findings[0])


if __name__ == "__main__":
    unittest.main()
