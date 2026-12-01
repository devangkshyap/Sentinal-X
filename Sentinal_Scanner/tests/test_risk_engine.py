from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

import api_server
from api_server import app
from scanner.core.models import Finding, ScanConfig
from scanner.reporting.json_export import build_scan_json
from scanner.reporting import pdf_generator
from scanner.security.risk_engine import RISK_ENGINE_VERSION, SecurityRiskEngine


class SecurityRiskEngineTests(unittest.TestCase):
    def setUp(self):
        self.engine = SecurityRiskEngine()

    def _finding(self, **overrides):
        raw = {
            "finding_id": "finding-1",
            "title": "Crypto Mixed Content",
            "type": "crypto-mixed-content",
            "severity": "medium",
            "confidence": 90,
            "cvss_score": 6.1,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            "url": "https://juice-shop.github.io/",
            "source_engine": "secprobe",
            "source_engines": ["secprobe"],
            "fingerprint": "fingerprint-stable",
            "validation_status": "confirmed",
            "occurrence_count": 1,
            "occurrences": [{"url": "https://juice-shop.github.io/"}],
        }
        raw.update(overrides)
        return Finding.from_legacy(
            raw,
            target_url="https://juice-shop.github.io/",
            scan_id="juice-shop-test",
        )

    def test_finding_score_formula_and_original_facts_are_preserved(self):
        original = self._finding()
        result = self.engine.assess([original])
        assessed = result.findings[0]

        self.assertEqual(assessed.risk_score, 61)
        self.assertEqual(assessed.risk_level, "MEDIUM")
        self.assertEqual(assessed.priority, "P3")
        self.assertEqual(assessed.severity, original.severity)
        self.assertEqual(assessed.cvss_score, original.cvss_score)
        self.assertEqual(assessed.occurrence_count, original.occurrence_count)
        self.assertEqual(assessed.fingerprint, original.fingerprint)
        self.assertEqual(assessed.source_engine, original.source_engine)
        self.assertIsNone(original.risk_score)

    def test_duplicate_occurrences_are_scored_once_with_occurrence_factor(self):
        finding = self._finding(
            occurrence_count=3,
            occurrences=[{"url": "first"}, {"url": "second"}, {"url": "third"}],
        )
        result = self.engine.assess([finding])

        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].risk_score, 67)
        self.assertEqual(result.findings[0].risk_factors["occurrence_factor"], 1.1)
        self.assertEqual(result.assessment.score_breakdown["logical_finding_count"], 1)
        self.assertEqual(result.assessment.score_breakdown["total_occurrences"], 3)

    def test_scan_assessment_distribution_and_top_risks(self):
        findings = [
            self._finding(
                finding_id=f"finding-{index}",
                cvss_score=score,
                cvss_vector="",
            )
            for index, score in enumerate((9.5, 8.0, 6.1, 3.0, 0.0, 5.1), start=1)
        ]
        result = self.engine.assess(findings)

        self.assertEqual(len(result.assessment.top_risks), 5)
        self.assertEqual(sum(result.assessment.risk_distribution.values()), 6)
        self.assertEqual(sum(result.assessment.priority_distribution.values()), 6)
        self.assertEqual(
            result.assessment.security_score,
            100 - round(
                sum(item.risk_score for item in result.findings) / len(result.findings)
            ),
        )

    def test_critical_risk_is_not_diluted_by_many_low_findings(self):
        critical = self._finding(
            finding_id="critical",
            severity="critical",
            cvss_score=9.8,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        )
        low_findings = [
            self._finding(
                finding_id=f"low-{index}",
                severity="low",
                cvss_score=1.0,
                cvss_vector="",
            )
            for index in range(100)
        ]

        result = self.engine.assess([critical, *low_findings])

        self.assertEqual(result.assessment.overall_risk, "CRITICAL")
        self.assertEqual(result.findings[0].risk_level, "CRITICAL")

    def test_unverified_critical_finding_requires_review_not_critical_overall(self):
        result = self.engine.assess([self._finding(
            finding_id="unverified-critical",
            severity="critical",
            cvss_score=9.8,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            validation_status="potential",
        )])

        self.assertEqual(result.findings[0].severity, "critical")
        self.assertEqual(result.findings[0].cvss_score, 9.8)
        self.assertEqual(result.assessment.overall_risk, "REVIEW_REQUIRED")
        self.assertEqual(
            result.assessment.score_breakdown["validation_status_counts"]["review_required"],
            1,
        )

    def test_missing_cvss_is_not_assessed_or_counted_as_zero_risk(self):
        finding = self._finding(
            type="unmapped-observation",
            severity="high",
            cvss_score=None,
            cvss_vector="",
            confidence=100,
        )
        result = self.engine.assess([finding])

        self.assertIsNone(result.findings[0].risk_score)
        self.assertEqual(result.findings[0].risk_level, "HIGH")
        self.assertEqual(result.assessment.security_score, None)
        self.assertEqual(result.assessment.overall_risk, "HIGH")
        self.assertEqual(result.assessment.risk_distribution["high"], 1)

    def test_mixed_severity_distribution_preserves_unassessed_findings(self):
        severities = (
            "critical", "high", "medium", "low", "informational", "not_assessed",
        )
        findings = [
            {
                "finding_id": f"severity-{severity}",
                "type": "unmapped-observation",
                "severity": severity,
                "validation_status": "confirmed",
                "cvss_score": None,
                "cvss_vector": "",
            }
            for severity in severities
        ]

        result = self.engine.assess(findings)

        self.assertEqual(result.assessment.overall_risk, "CRITICAL")
        self.assertEqual(
            result.assessment.severity_distribution,
            {
                "critical": 1,
                "high": 1,
                "medium": 1,
                "low": 1,
                "info": 1,
                "not_assessed": 1,
            },
        )
        self.assertEqual(result.assessment.score_breakdown["assessed_finding_count"], 0)
        self.assertEqual(
            result.assessment.score_breakdown["not_assessed_finding_count"],
            len(severities),
        )
        self.assertEqual(
            [finding["severity"] for finding in result.findings],
            list(severities),
        )

    def test_zero_and_large_finding_sets_aggregate_without_dropping_findings(self):
        empty_result = self.engine.assess([])
        self.assertEqual(empty_result.assessment.score_breakdown["logical_finding_count"], 0)
        self.assertEqual(
            empty_result.assessment.to_dict()["assessment_status"],
            "not_applicable",
        )

        findings = [
            {
                "finding_id": f"large-{index}",
                "type": "unmapped-observation",
                "severity": "low",
                "cvss_score": None,
                "cvss_vector": "",
            }
            for index in range(250)
        ]
        result = self.engine.assess(findings)

        self.assertEqual(len(result.findings), 250)
        self.assertEqual(result.assessment.severity_distribution["low"], 250)
        self.assertEqual(result.assessment.overall_risk, "NOT_ASSESSED")
        self.assertIsNone(result.assessment.security_score)

    def test_context_free_observations_remain_unassessed_without_cvss(self):
        result = self.engine.assess([
            {
                "type": "crypto-potential-mixed-content",
                "title": "Mixed content",
                "severity": "informational",
                "evidence": "An HTTP resource was loaded by an HTTPS page.",
            },
            {
                "type": "header-missing",
                "title": "Missing CSP",
                "param": "Content-Security-Policy",
                "evidence": "HTTP 200 response omitted Content-Security-Policy.",
            },
            {
                "type": "unmapped-observation",
                "title": "Unmapped observation",
                "evidence": "No rule metadata supports a severity or CVSS score.",
            },
        ])

        mixed_content, missing_header, unmapped = result.findings
        self.assertIsNone(mixed_content["cvss_score"])
        self.assertEqual(mixed_content["cvss_assessment_status"], "not_assessed")
        self.assertEqual(mixed_content["severity"], "informational")
        self.assertIsNone(missing_header["cvss_score"])
        self.assertIn(
            "missing header alone",
            missing_header["cvss_assessment_reason"],
        )
        self.assertEqual(missing_header["severity"], "not_assessed")
        self.assertIsNone(unmapped["cvss_score"])
        self.assertEqual(unmapped["severity"], "not_assessed")
        self.assertEqual(
            result.assessment.to_dict()["assessment_status"],
            "not_assessed",
        )
        self.assertEqual(result.assessment.score_breakdown["assessed_finding_count"], 0)
        self.assertEqual(result.assessment.score_breakdown["not_assessed_finding_count"], 3)
        self.assertEqual(result.assessment.severity_distribution["info"], 1)
        self.assertEqual(result.assessment.severity_distribution["not_assessed"], 2)

    def test_legacy_xss_protection_absence_is_not_a_risk_finding(self):
        result = self.engine.assess([
            self._finding(
                type="header-missing",
                title="Missing X-XSS-Protection",
                parameter_name="X-XSS-Protection",
            ),
        ])

        self.assertEqual(result.findings, [])
        self.assertEqual(
            result.assessment.to_dict()["assessment_status"],
            "not_applicable",
        )
        self.assertEqual(result.assessment.score_breakdown["logical_finding_count"], 0)

    def test_current_unassessed_findings_are_not_reassessed_on_every_read(self):
        assessed = self.engine.assess([{
            "finding_id": "unscored",
            "type": "unmapped-observation",
            "severity": "unknown",
            "cvss_score": None,
            "cvss_vector": "",
        }])
        scan = {
            "status": "completed",
            "canonical_findings": assessed.findings,
            "risk_assessment": assessed.assessment.to_dict(),
        }

        with patch("api_server.security_risk_engine.assess") as assess:
            refreshed = api_server._ensure_scan_risk(
                "scan-1",
                scan,
                refresh_artifacts=False,
            )

        self.assertIs(refreshed, scan)
        assess.assert_not_called()

    def test_legacy_risk_assessment_is_recomputed_for_unscored_findings(self):
        scan = {
            "status": "completed",
            "canonical_findings": [{
                "finding_id": "unscored",
                "type": "unmapped-observation",
                "severity": "unknown",
                "cvss_score": None,
                "cvss_vector": "",
                "risk_score": 10,
                "risk_level": "LOW",
                "priority": "P4",
            }, {
                "finding_id": "legacy-xss-header",
                "type": "header-missing",
                "parameter_name": "X-XSS-Protection",
                "severity": "unknown",
                "cvss_score": None,
                "cvss_vector": "",
                "risk_score": None,
                "risk_level": "NOT_ASSESSED",
                "priority": "NOT_ASSESSED",
            }],
            "findings": [{
                "type": "header-missing",
                "param": "X-XSS-Protection",
            }],
            "risk_assessment": {
                "score_breakdown": {
                    "risk_engine_version": "2.0.0",
                },
            },
        }

        def save_updates(_scan_id, updates):
            scan.update(updates)
            return scan

        with patch("api_server._update_scan_state", side_effect=save_updates):
            refreshed = api_server._ensure_scan_risk(
                "scan-1",
                scan,
                refresh_artifacts=False,
            )

        self.assertEqual(len(refreshed["canonical_findings"]), 1)
        self.assertNotEqual(
            refreshed["canonical_findings"][0].get("parameter_name"),
            "X-XSS-Protection",
        )
        self.assertEqual(refreshed["total_vulnerabilities"], 1)
        self.assertIsNone(refreshed["canonical_findings"][0]["risk_score"])
        self.assertEqual(len(refreshed["findings"]), 1)
        self.assertFalse(any(
            finding.get("param") == "X-XSS-Protection"
            for finding in refreshed["findings"]
        ))
        self.assertEqual(
            refreshed["risk_assessment"]["score_breakdown"]["risk_engine_version"],
            RISK_ENGINE_VERSION,
        )
        self.assertEqual(
            refreshed["risk_assessment"]["assessment_status"],
            "not_assessed",
        )

    def test_legacy_secprobe_findings_are_migrated_and_reported_with_rule_metadata(self):
        scan = {
            "status": "completed",
            "started_at": "2026-10-11T08:30:30Z",
            "completed_at": "2026-10-11T08:30:36Z",
            "canonical_findings": [{
                "finding_id": "header-finding",
                "fingerprint": "header-fingerprint",
                "vuln_type": "header-missing",
                "title": "Missing Content-Security-Policy",
                "severity": "unknown",
                "confidence": 80,
                "cvss_score": None,
                "cvss_vector": "",
            }],
            "findings": [{
                "finding_id": "header-finding",
                "fingerprint": "header-fingerprint",
                "type": "header-missing",
                "param": "Content-Security-Policy",
                "confidence": 80,
            }],
            "risk_assessment": {
                "score_breakdown": {"risk_engine_version": "2.0.0"},
            },
        }

        def save_updates(_scan_id, updates):
            scan.update(updates)
            return scan

        with (
            patch("api_server._update_scan_state", side_effect=save_updates),
            patch("api_server._refresh_scan_artifacts"),
        ):
            refreshed = api_server._ensure_scan_risk("scan-1", scan)

        assessed = refreshed["canonical_findings"][0]
        legacy = refreshed["findings"][0]
        self.assertEqual(assessed["severity"], "not_assessed")
        self.assertIsNone(assessed["cvss_score"])
        self.assertEqual(assessed["cvss_vector"], "")
        self.assertIsNone(assessed["risk_score"])
        self.assertEqual(legacy["severity"], assessed["severity"])
        self.assertEqual(legacy["cvss_score"], assessed["cvss_score"])
        self.assertEqual(legacy["risk_score"], assessed["risk_score"])
        self.assertEqual(refreshed["risk_assessment"]["overall_risk"], "NOT_ASSESSED")

    def test_mapping_with_conflicting_cvss_vector_rejects_the_score_and_vector(self):
        finding = self._finding().to_dict()
        finding["cvss_score"] = 8.8
        finding["cvss_vector"] = (
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        )

        result = self.engine.assess([finding])
        assessed = result.findings[0]

        self.assertIsNone(assessed["cvss_score"])
        self.assertEqual(assessed["cvss_vector"], "")
        self.assertIsNone(assessed["risk_score"])
        self.assertEqual(assessed["cvss_assessment_status"], "not_assessed")

    def test_json_export_contains_assessment_and_enriched_logical_finding(self):
        finding = self._finding()
        risk_result = self.engine.assess([finding])
        ai_analysis = {
            "status": "available",
            "executive_summary": "Advisory summary.",
        }
        payload = build_scan_json(
            scan_config=ScanConfig(
                scan_id="juice-shop-test",
                target_base_url="https://juice-shop.github.io/",
            ),
            findings=risk_result.findings,
            risk_assessment=risk_result.assessment.to_dict(),
            ai_analysis=ai_analysis,
            scan_context={
                "scan": {
                    "scan_id": "juice-shop-test",
                    "target": "https://juice-shop.github.io/",
                    "profile": "deep",
                    "status": "completed",
                    "started_at": "2026-10-11T08:30:30Z",
                    "completed_at": "2026-10-11T08:30:36Z",
                    "duration_seconds": 6.0,
                },
                "coverage": {"module_coverage": {"HeaderScanner": "tested_clean"}},
            },
        )

        self.assertEqual(
            payload["risk_assessment"]["security_score"],
            risk_result.assessment.security_score,
        )
        self.assertEqual(payload["findings"][0]["risk_score"], 61)
        self.assertEqual(payload["findings"][0]["risk_level"], "MEDIUM")
        self.assertEqual(payload["findings"][0]["priority"], "P3")
        self.assertEqual(payload["findings"][0]["cvss_assessment_status"], "assessed")
        self.assertIn(
            "supported by a validated vector",
            payload["findings"][0]["cvss_assessment_reason"],
        )
        self.assertIn("risk_factors", payload["findings"][0])
        self.assertEqual(payload["ai_analysis"], ai_analysis)
        self.assertEqual(payload["scan"]["status"], "completed")
        self.assertEqual(payload["scan"]["profile"], "deep")
        self.assertEqual(payload["scan"]["duration_seconds"], 6.0)
        self.assertEqual(
            payload["coverage"]["module_coverage"]["HeaderScanner"],
            "tested_clean",
        )

    def test_exports_reuse_the_same_current_assessment(self):
        finding = self._finding().to_dict()
        risk_result = self.engine.assess([finding])
        assessed_findings = [
            item.to_dict() if isinstance(item, Finding) else dict(item)
            for item in risk_result.findings
        ]
        config = ScanConfig(
            scan_id="juice-shop-test",
            target_base_url="https://juice-shop.github.io/",
        )
        with patch.object(
            pdf_generator.SecurityRiskEngine,
            "assess",
            side_effect=AssertionError("report must reuse the canonical assessment"),
        ):
            payload = build_scan_json(
                scan_config=config,
                findings=assessed_findings,
                risk_assessment=risk_result.assessment.to_dict(),
            )
            with tempfile.TemporaryDirectory() as directory:
                output_path = Path(directory) / "canonical-assessment.pdf"
                pdf_generator.generate_pdf_report(
                    config.target_base_url,
                    [],
                    [],
                    assessed_findings,
                    str(output_path),
                    risk_assessment=risk_result.assessment.to_dict(),
                    scan_context={
                        "scan": {
                            "scan_id": config.scan_id,
                            "status": "completed",
                            "profile": "deep",
                            "started_at": "2026-10-11T08:30:30Z",
                            "completed_at": "2026-10-11T08:30:36Z",
                            "duration_seconds": 6.0,
                        },
                    },
                )
                self.assertTrue(output_path.is_file())
                self.assertGreater(output_path.stat().st_size, 1000)

        self.assertEqual(
            payload["risk_assessment"],
            risk_result.assessment.to_dict(),
        )
        self.assertEqual(
            payload["findings"][0]["risk_score"],
            assessed_findings[0]["risk_score"],
        )

    def test_api_legacy_findings_receive_all_canonical_assessment_metadata(self):
        canonical = self.engine.assess([{
            "finding_id": "secprobe-finding-1",
            "fingerprint": "secprobe-fingerprint-1",
            "type": "sqli",
            "title": "SQL Injection",
            "severity": "critical",
            "cvss_score": 9.8,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "confidence": 96,
            "cwe": "CWE-89",
            "owasp_category": "A03:2021 Injection",
            "source_engine": "secprobe",
            "source_engines": ["secprobe", "nuclei"],
            "validation_status": "confirmed",
            "metadata": {"template_id": "sql/injection.yaml"},
        }])
        canonical_rows = [
            item.to_dict() if isinstance(item, Finding) else dict(item)
            for item in canonical.findings
        ]
        legacy = api_server._risk_enrich_legacy_findings(
            [{"id": "legacy-id", "fingerprint": "secprobe-fingerprint-1", "type": "sqli"}],
            canonical_rows,
        )[0]
        response = api_server._scan_status_payload(
            "scan-1",
            {
                "status": "completed",
                "started_at": "2026-10-11T08:30:30Z",
                "completed_at": "2026-10-11T08:30:36Z",
                "findings": [legacy],
                "canonical_findings": canonical_rows,
                "risk_assessment": canonical.assessment.to_dict(),
            },
            include_details=True,
        )

        self.assertEqual(legacy["severity"], "critical")
        self.assertEqual(legacy["cvss_score"], 9.8)
        self.assertEqual(legacy["cvss_vector"], canonical_rows[0]["cvss_vector"])
        self.assertEqual(legacy["cwe"], "CWE-89")
        self.assertEqual(legacy["owasp_category"], "A03:2021 Injection")
        self.assertEqual(legacy["source_engines"], ["secprobe", "nuclei"])
        self.assertEqual(legacy["metadata"]["template_id"], "sql/injection.yaml")
        self.assertEqual(response["findings"][0]["risk_score"], 98)
        self.assertEqual(response["security_score"], 2)
        self.assertEqual(response["overall_risk"], "CRITICAL")
        self.assertEqual(response["duration_seconds"], 6.0)

    def test_scan_duration_uses_elapsed_timestamps_not_overlapping_stage_sum(self):
        duration = api_server._scan_elapsed_seconds({
            "started_at": "2026-10-11T08:30:30Z",
            "completed_at": "2026-10-11T08:30:36Z",
            "scan_performance": {
                "stage_seconds": {
                    "crawler": 5.0,
                    "dast": 5.0,
                    "passive_checks": 5.0,
                },
            },
        })
        self.assertEqual(duration, 6.0)

    def test_json_export_default_ai_status_tracks_configuration(self):
        config = ScanConfig(
            scan_id="juice-shop-test",
            target_base_url="https://juice-shop.github.io/",
        )
        with patch.dict("os.environ", {"SECPROBE_AI_ENABLED": "true"}):
            enabled_payload = build_scan_json(scan_config=config)
        with patch.dict("os.environ", {"SECPROBE_AI_ENABLED": "false"}):
            disabled_payload = build_scan_json(scan_config=config)

        self.assertEqual(
            enabled_payload["ai_analysis"],
            {"status": "not_requested"},
        )
        self.assertEqual(
            disabled_payload["ai_analysis"],
            {"status": "disabled"},
        )

    def test_pdf_includes_risk_overview_and_finding_risk_fields(self):
        finding = self._finding().to_dict()
        result = self.engine.assess([finding])
        captured_tables = []
        original_table = pdf_generator.Table

        def capture_table(data, *args, **kwargs):
            captured_tables.append(data)
            return original_table(data, *args, **kwargs)

        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "risk-report.pdf"
            with patch.object(pdf_generator, "Table", side_effect=capture_table):
                pdf_generator.generate_pdf_report(
                    "https://juice-shop.github.io/",
                    ["https://juice-shop.github.io/"],
                    [],
                    result.findings,
                    str(output_path),
                    risk_assessment=result.assessment.to_dict(),
                    module_metrics={
                        "HeaderScanner": {
                            "execution_count": 1,
                            "findings_generated": 0,
                            "errors": 0,
                            "duration_seconds": 0.1,
                        },
                        "Nuclei": {
                            "execution_count": 0,
                            "findings_generated": 0,
                            "errors": 0,
                            "skipped_reason": "not enabled",
                        },
                    },
                    api_operation_count=3,
                    api_operation_source="authorized imported definitions",
                    scan_performance={"api_request_count": 4},
                )

            self.assertTrue(output_path.is_file())
            self.assertGreater(output_path.stat().st_size, 1000)

        table_text = [
            str(getattr(cell, "text", cell))
            for table in captured_tables
            for row in table
            for cell in row
        ]
        flattened = " ".join(table_text)
        self.assertIn("Risk Distribution", flattened)
        self.assertIn("Top Risks", flattened)
        self.assertIn("Risk Score", flattened)
        self.assertIn("Risk Level", flattened)
        self.assertIn("Priority", flattened)
        self.assertIn("Completed", flattened)
        self.assertIn("Skipped", flattened)
        self.assertIn("imported definitions", flattened)
        self.assertIn("Authorized API operations", flattened)
        self.assertIn("3 (authorized imported definitions)", flattened)
        self.assertIn("Api Request Count", flattened)
        self.assertIn("4", flattened)
        self.assertIn("NOT ASSESSED", flattened)

    def test_actual_risk_http_route_returns_scan_assessment(self):
        scan = {
            "status": "completed",
            "canonical_findings": [self._finding().to_dict()],
            "findings": [],
        }

        def save_scan_state(scan_id, updates):
            scan.update(updates)
            scan["scan_id"] = scan_id
            return scan

        with (
            patch("api_server._load_scan_for_response", return_value=scan),
            patch("api_server._update_scan_state", side_effect=save_scan_state),
            patch("api_server._refresh_scan_artifacts"),
        ):
            response = app.test_client().get("/api/scan/juice-shop-test/risk")

        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["security_score"], 39)
        self.assertIn("risk_distribution", payload)
        self.assertIn("priority_distribution", payload)
        self.assertEqual(payload["top_risks"][0]["risk_score"], 61)
        self.assertIn("score_breakdown", payload)


if __name__ == "__main__":
    unittest.main()
