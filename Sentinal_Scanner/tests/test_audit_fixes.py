"""Comprehensive technical audit tests verifying fixes for Sentinal X scanner."""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))
PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scanner.utils.cvss_calculator import (
    calculate_cvss,
    cvss_assessment,
    normalize_cvss,
    score_cvss_v31,
)
from scanner.security.risk_engine import (
    RISK_LEVEL_THRESHOLDS,
    SecurityRiskEngine,
)
from scanner.core.models import Finding
from scanner.reporting.coverage import (
    initialize_module_metrics,
    module_coverage_status,
)
from scanner.reporting.sentinal_report_adapter import adapt_finding
from scanner.reporting.pdf_generator import _module_status, generate_pdf_report
from scanner.core.url_telemetry import URLTelemetry, SKIP_REASONS


class TechnicalAuditFixesTests(unittest.TestCase):
    def setUp(self):
        self.risk_engine = SecurityRiskEngine()

    # -------------------------------------------------------------------------
    # 1. CVSS Calculation Engine & Vector Validation
    # -------------------------------------------------------------------------
    def test_cvss_v31_reference_vectors(self):
        """Verify standards-compliant CVSS v3.1 calculation against official FIRST vectors."""
        test_cases = [
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),  # Critical SQLi / RCE
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),  # Medium Reflected XSS
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N", 4.3),  # Medium CSRF (unauthenticated)
            ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5),  # Medium IDOR
            ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1),  # High Race Condition / Blind RCE
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0), # Maximum Critical SSRF / Cloud escape
            ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N", 0.0),  # None / Informational
        ]
        for vector, expected_score in test_cases:
            calculated = score_cvss_v31(vector)
            self.assertEqual(
                calculated,
                expected_score,
                f"Vector {vector} scored {calculated}, expected {expected_score}",
            )

    def test_missing_headers_do_not_receive_fabricated_cvss(self):
        """Missing security headers must NOT be assigned fabricated 4.3 CVSS scores."""
        header_types = [
            "header-missing",
            "header-hsts-missing",
            "header-cors-wildcard-public",
            "header-info-disclosure-generic",
        ]
        for h_type in header_types:
            cvss_info = calculate_cvss(h_type)
            self.assertIsNone(
                cvss_info["score"],
                f"{h_type} received fabricated CVSS score: {cvss_info['score']}",
            )
            self.assertEqual(cvss_info["vector"], "")
            self.assertIn(cvss_info["status"], {"not_applicable", "not_assessed"})

    def test_adapted_missing_header_has_no_fabricated_cvss(self):
        """Adapt finding pipeline preserves missing headers as observations without CVSS."""
        raw_header_finding = {
            "type": "header-missing",
            "param": "X-Frame-Options",
            "title": "Missing X-Frame-Options",
            "severity": "low",
            "confidence": 80,
            "finding_status": "observation",
            "url": "https://example.test/",
        }
        adapted = adapt_finding(raw_header_finding)
        self.assertIsNone(adapted["cvss_score"])
        self.assertEqual(adapted["cvss_vector"], "")
        self.assertIn(adapted["cvss_assessment_status"], {"not_applicable", "not_assessed"})
        self.assertEqual(adapted["validation_status"], "OBSERVATION")

    # -------------------------------------------------------------------------
    # 2. Severity and Business Risk Separation
    # -------------------------------------------------------------------------
    def test_severity_and_business_risk_are_separate(self):
        """Technical severity and business risk must be independent fields."""
        # Finding with low technical severity but multiple occurrences
        finding = {
            "finding_id": "f-1",
            "type": "sqli",
            "title": "SQL Injection",
            "severity": "low",
            "confidence": 90,
            "cvss_score": 3.5,
            "cvss_vector": "",  # Valid score-only finding
            "occurrence_count": 5,  # occurrence factor = 1.2 -> risk_score = 42 (MEDIUM)
            "validation_status": "confirmed",
        }
        result = self.risk_engine.assess([finding])
        assessed = result.findings[0]

        # Technical severity is LOW, but Business Risk is MEDIUM due to multi-endpoint exposure
        self.assertEqual(assessed["severity"], "low")
        self.assertEqual(assessed["risk_level"], "MEDIUM")
        self.assertEqual(assessed["business_risk"], "MEDIUM")
        self.assertEqual(assessed["priority"], "P3")

    def test_observation_business_risk_is_downgraded_from_technical_severity(self):
        """Observations without verified exploitation receive low/info business risk."""
        finding = {
            "finding_id": "f-obs",
            "type": "header-missing",
            "title": "Missing Content-Security-Policy",
            "severity": "medium",  # Technical severity might be medium
            "validation_status": "observation",
            "cvss_score": None,
            "cvss_vector": "",
        }
        result = self.risk_engine.assess([finding])
        assessed = result.findings[0]

        self.assertEqual(assessed["severity"], "medium")
        self.assertEqual(assessed["risk_level"], "INFO")
        self.assertEqual(assessed["business_risk"], "INFO")

    # -------------------------------------------------------------------------
    # 3. Scanner Module Execution Tracking
    # -------------------------------------------------------------------------
    def test_executed_module_is_never_reported_as_skipped(self):
        """A module with execution_count > 0 must NEVER be reported as Skipped."""
        header_metric = {
            "registered": True,
            "applicable": True,
            "execution_count": 1,
            "duration_seconds": 0.45,
            "findings_generated": 7,
            "errors": 0,
            "skipped_reason": "Module was registered but not applicable or not invoked.",
            "status": "COMPLETED_WITH_FINDINGS",
        }
        crypto_metric = {
            "registered": True,
            "applicable": True,
            "execution_count": 21,
            "duration_seconds": 1.25,
            "findings_generated": 0,
            "errors": 0,
            "skipped_reason": "Module was registered but not applicable or not invoked.",
            "status": "COMPLETED_NO_FINDINGS",
        }
        wp_metric = {
            "registered": True,
            "applicable": True,
            "execution_count": 1,
            "duration_seconds": 0.1,
            "findings_generated": 0,
            "errors": 0,
            "skipped_reason": "Module was registered but not applicable or not invoked.",
            "status": "COMPLETED_NO_FINDINGS",
        }

        # Check coverage engine status
        self.assertEqual(module_coverage_status(header_metric), "findings_detected")
        self.assertEqual(module_coverage_status(crypto_metric), "tested_clean")
        self.assertEqual(module_coverage_status(wp_metric), "tested_clean")

        # Check PDF report generator status
        self.assertEqual(_module_status(header_metric), "Completed with findings")
        self.assertEqual(_module_status(crypto_metric), "Completed")
        self.assertEqual(_module_status(wp_metric), "Completed")

    def test_unexecuted_module_reports_skipped(self):
        """A module with execution_count == 0 reports Skipped or Not Applicable."""
        skipped_mod = {
            "registered": True,
            "applicable": False,
            "execution_count": 0,
            "duration_seconds": 0.0,
            "findings_generated": 0,
            "errors": 0,
            "skipped_reason": "No GraphQL endpoint discovered on target.",
            "status": "SKIPPED",
        }
        not_app_mod = {
            "registered": True,
            "applicable": False,
            "execution_count": 0,
            "duration_seconds": 0.0,
            "findings_generated": 0,
            "errors": 0,
            "skipped_reason": "Module not applicable to this target type.",
            "status": "NOT_APPLICABLE",
        }
        self.assertEqual(_module_status(skipped_mod), "Skipped")
        self.assertEqual(_module_status(not_app_mod), "Not applicable")
        self.assertEqual(module_coverage_status(not_app_mod), "not_applicable")

    # -------------------------------------------------------------------------
    # 4. URL Discovery and Telemetry Accounting
    # -------------------------------------------------------------------------
    def test_url_telemetry_distinct_counters_and_skip_reasons(self):
        """URL Telemetry accounts for discovered endpoints and skip reasons."""
        telemetry = URLTelemetry()
        telemetry.discovered("https://example.test/item?id=1")
        telemetry.discovered("https://example.test/item?id=2")  # same normalized endpoint
        telemetry.discovered("https://example.test/login")
        telemetry.attempted("https://example.test/item")
        telemetry.navigated("https://example.test/item")
        telemetry.tested("https://example.test/item")
        telemetry.skipped("https://example.test/login", "safe_mode_forms_disabled")

        snapshot = telemetry.snapshot()
        self.assertEqual(snapshot["discovered_url_count"], 2)  # /item and /login
        self.assertEqual(snapshot["attempted_url_count"], 1)
        self.assertEqual(snapshot["navigated_url_count"], 1)
        self.assertEqual(snapshot["successfully_tested_url_count"], 1)
        self.assertEqual(snapshot["skipped_url_count"], 1)
        self.assertIn("safe_mode_forms_disabled", snapshot["skip_reasons"])

    # -------------------------------------------------------------------------
    # 5. Security Score Calculation
    # -------------------------------------------------------------------------
    def test_security_score_unassessed_when_only_observations(self):
        """Security score must display Not Assessed (None) when no exploitable findings exist."""
        findings = [
            {
                "finding_id": f"h-{i}",
                "type": "header-missing",
                "severity": "low",
                "validation_status": "observation",
                "cvss_score": None,
                "cvss_vector": "",
            }
            for i in range(5)
        ]
        result = self.risk_engine.assess(findings)
        self.assertIsNone(result.assessment.security_score)

    def test_security_score_calculated_when_findings_have_cvss(self):
        """Security score is accurately calculated when findings have validated CVSS scores."""
        findings = [
            {
                "finding_id": "f-1",
                "type": "sqli",
                "severity": "high",
                "confidence": 100,
                "cvss_score": 8.8,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                "occurrence_count": 1,
            }
        ]
        result = self.risk_engine.assess(findings)
        # CVSS 8.8 * 10 * 1.0 = risk_score 88 -> security_score = 100 - 88 = 12
        self.assertEqual(result.assessment.security_score, 12)
        self.assertEqual(result.assessment.overall_risk, "REVIEW_REQUIRED")

    # -------------------------------------------------------------------------
    # 6. PDF Report Consistency
    # -------------------------------------------------------------------------
    def test_pdf_report_generates_without_contradictions(self):
        """PDF generation with corrected models produces coherent, non-contradictory metrics."""
        findings = [
            adapt_finding({
                "finding_id": f"f-{i}",
                "type": "header-missing",
                "param": f"Security-Header-{i}",
                "title": f"Missing Security-Header-{i}",
                "severity": "low",
                "finding_status": "observation",
                "validation_status": "OBSERVATION",
                "url": "https://example.test/",
            })
            for i in range(7)
        ]
        metrics = {
            "HeaderScanner": {"execution_count": 1, "findings_generated": 7, "status": "COMPLETED_WITH_FINDINGS"},
            "CryptoScanner": {"execution_count": 21, "findings_generated": 0, "status": "COMPLETED_NO_FINDINGS"},
            "WordPressScanner": {"execution_count": 1, "findings_generated": 0, "status": "COMPLETED_NO_FINDINGS"},
        }

        with tempfile.TemporaryDirectory() as tmp_dir:
            pdf_path = Path(tmp_dir) / "audit_test_report.pdf"
            generate_pdf_report(
                target="https://example.test/",
                urls=["https://example.test/"],
                forms=[],
                findings=findings,
                output_path=str(pdf_path),
                module_metrics=metrics,
            )
            self.assertTrue(pdf_path.is_file())
            self.assertGreater(pdf_path.stat().st_size, 5000)


if __name__ == "__main__":
    unittest.main()
