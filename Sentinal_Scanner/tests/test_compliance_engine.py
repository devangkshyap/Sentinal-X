from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

import api_server
from scanner.core.models import Finding, ScanConfig
from scanner.reporting.compliance_engine import ComplianceEngine
from scanner.reporting.json_export import build_scan_json
from scanner.reporting import pdf_generator


class ComplianceEngineTests(unittest.TestCase):
    def setUp(self):
        self.engine = ComplianceEngine()

    def framework(self, report, framework_id):
        return next(framework for framework in report["frameworks"] if framework["id"] == framework_id)

    def test_cwe_mapping_also_maps_exact_owasp_category_without_false_api_mapping(self):
        report = self.engine.generate_compliance_report([{
            "finding_id": "finding-sqli",
            "type": "sqli",
            "cwe": "CWE-89",
            "severity": "HIGH",
        }])
        cwe = self.framework(report, "cwe")
        owasp = self.framework(report, "owasp_top_10_2021")
        api = self.framework(report, "owasp_api_security_top_10_2023")
        self.assertEqual(cwe["controls"][0]["control_id"], "CWE-89")
        self.assertEqual(owasp["controls"][0]["control_id"], "A03:2021")
        self.assertEqual(owasp["overall_status"], "POTENTIAL_CONTROL_GAP")
        self.assertEqual([c for c in api["controls"] if c["affected_findings"]], [])
        self.assertEqual(api["mapping_status"], "PARTIAL_IMPLEMENTATION")

    def test_explicit_owasp_metadata_maps_control(self):
        report = self.engine.generate_compliance_report([{
            "finding_id": "finding-access",
            "cwe": "CWE-639",
            "owasp_category": "A01:2021 Broken Access Control",
            "severity": "MEDIUM",
        }])
        framework = self.framework(report, "owasp_top_10_2021")
        self.assertEqual(framework["controls"][0]["control_id"], "A01:2021")
        self.assertEqual(framework["controls"][0]["status"], "POTENTIAL_CONTROL_GAP")
        self.assertEqual(len(framework["controls"][0]["affected_findings"]), 1)

    def test_owasp_top_10_mapping_supports_all_ten_categories(self):
        findings = [
            {
                "finding_id": f"finding-{category}",
                "owasp_category": f"{category}:2021",
                "severity": "MEDIUM",
            }
            for category in (f"A{number:02}" for number in range(1, 11))
        ]
        framework = self.framework(
            self.engine.generate_compliance_report(findings),
            "owasp_top_10_2021",
        )

        self.assertEqual(framework["mapping_status"], "IMPLEMENTED")
        self.assertEqual(
            {control["control_id"] for control in framework["controls"]},
            {f"A{number:02}:2021" for number in range(1, 11)},
        )
        self.assertIn("does not mean every category was tested", framework["coverage_note"])

    def test_owasp_cwe_mappings_cover_categories_not_previous_supported(self):
        fixtures = {
            "CWE-327": "A02:2021",
            "CWE-840": "A04:2021",
            "CWE-287": "A07:2021",
            "CWE-502": "A08:2021",
            "CWE-778": "A09:2021",
        }
        report = self.engine.generate_compliance_report([
            {
                "finding_id": f"finding-{cwe}",
                "cwe": cwe,
                "severity": "HIGH",
            }
            for cwe in fixtures
        ])
        framework = self.framework(report, "owasp_top_10_2021")

        mapped = {
            finding["cwe"]: control["control_id"]
            for control in framework["controls"]
            for finding in control["affected_findings"]
        }
        self.assertEqual(mapped, fixtures)

    def test_api_security_maps_only_object_level_authorization_evidence(self):
        report = self.engine.generate_compliance_report([{
            "finding_id": "finding-idor",
            "type": "idor",
            "cwe": "CWE-639",
            "severity": "CRITICAL",
        }])
        framework = self.framework(report, "owasp_api_security_top_10_2023")
        self.assertEqual(framework["controls"][0]["control_id"], "API1:2023")
        self.assertEqual(framework["overall_status"], "POTENTIAL_CONTROL_GAP")
        self.assertEqual(framework["mapping_status"], "PARTIAL_IMPLEMENTATION")
        self.assertIn("API1:2023 only", framework["coverage_note"])

    def test_control_status_is_deterministic_for_high_partial_and_unknown(self):
        status = ComplianceEngine._status_for_findings
        self.assertEqual(status([{"severity": "CRITICAL"}]), "POTENTIAL_CONTROL_GAP")
        self.assertEqual(status([{"severity": "MEDIUM"}]), "POTENTIAL_CONTROL_GAP")
        self.assertEqual(status([{"severity": "UNKNOWN"}]), "NOT_ASSESSED")
        self.assertEqual(status([]), "NOT_ASSESSED")

    def test_a05_aliases_map_to_owasp_and_cwe_consistently(self):
        report = self.engine.generate_compliance_report([
            {
                "finding_id": "generic-server",
                "type": "header-info-disclosure-generic",
                "severity": "INFORMATIONAL",
                "finding_status": "observation",
            },
            {
                "finding_id": "public-cors",
                "type": "header-cors-wildcard-public",
                "severity": "INFORMATIONAL",
                "finding_status": "observation",
            },
        ])
        framework = self.framework(report, "owasp_top_10_2021")
        a05 = next(control for control in framework["controls"] if control["control_id"] == "A05:2021")
        self.assertEqual(len(a05["affected_findings"]), 2)
        self.assertEqual(a05["status"], "NOT_ASSESSED")
        self.assertEqual(
            {finding["cwe"] for finding in a05["affected_findings"]},
            {"CWE-200", "CWE-942"},
        )

    def test_unverified_findings_do_not_change_control_status(self):
        report = self.engine.generate_compliance_report([{
            "finding_id": "observed-header",
            "type": "header-missing",
            "severity": "LOW",
            "finding_status": "observation",
        }])
        a05 = next(
            control
            for control in self.framework(report, "owasp_top_10_2021")["controls"]
            if control["control_id"] == "A05:2021"
        )
        self.assertEqual(a05["status"], "NOT_ASSESSED")

    def test_affected_finding_contains_only_actual_evidence_and_remediation(self):
        report = self.engine.generate_compliance_report([{
            "finding_id": "finding-xss",
            "type": "xss",
            "cwe": "CWE-79",
            "severity": "LOW",
            "url": "http://local.test/search",
            "discovery_evidence": "The reflected value was not encoded.",
            "remediation": "Encode output for its HTML context.",
            "fingerprint": "sha256:fixture",
        }], scan_id="scan-1", target="http://local.test")
        control = self.framework(report, "owasp_top_10_2021")["controls"][0]
        affected = control["affected_findings"][0]
        self.assertEqual(affected["finding_id"], "finding-xss")
        self.assertEqual(affected["fingerprint"], "sha256:fixture")
        self.assertEqual(affected["evidence"], "The reflected value was not encoded.")
        self.assertEqual(affected["remediation"], "Encode output for its HTML context.")
        self.assertEqual(affected["url"], "http://local.test/search")
        self.assertEqual(report["scan_id"], "scan-1")
        self.assertEqual(report["target"], "http://local.test")

    def test_duplicate_canonical_findings_are_not_counted_twice(self):
        finding = {
            "finding_id": "finding-duplicate",
            "fingerprint": "same-fingerprint",
            "type": "xss",
            "cwe": "CWE-79",
            "severity": "HIGH",
        }
        report = self.engine.generate_compliance_report([finding, dict(finding)])
        framework = self.framework(report, "owasp_top_10_2021")
        self.assertEqual(report["finding_count"], 1)
        self.assertEqual(len(framework["controls"][0]["affected_findings"]), 1)

    def test_frameworks_have_explicit_unassessed_controls_and_no_absence_pass(self):
        report = self.engine.generate_compliance_report([])
        for framework_id in ("pci_dss_v4_0", "nist_csf_v2_0", "iso_27001_2022"):
            framework = self.framework(report, framework_id)
            self.assertEqual(framework["mapping_status"], "PARTIAL_IMPLEMENTATION")
            self.assertEqual(framework["overall_status"], "NOT_ASSESSED")
            self.assertEqual(framework["message"], "No compliance-impacting findings")
            self.assertEqual(framework["passed"], 0)
            self.assertIn("only", framework["coverage_note"])
            self.assertGreater(framework["not_assessed"], 0)
            self.assertTrue(all(control["status"] == "NOT_ASSESSED" for control in framework["controls"]))
        self.assertTrue(all(item["overall_status"] != "PASS" for item in report["frameworks"]))
        self.assertEqual(report["finding_count"], 0)

    def test_unmatched_findings_leave_supported_controls_not_assessed(self):
        report = self.engine.generate_compliance_report([{
            "finding_id": "finding-unmapped-to-api",
            "type": "missing-security-header",
            "severity": "MEDIUM",
            "cwe": "CWE-693",
        }])
        api = self.framework(report, "owasp_api_security_top_10_2023")

        self.assertEqual(api["overall_status"], "NOT_ASSESSED")
        self.assertEqual(api["controls_assessed"], 0)
        self.assertEqual(api["not_assessed"], 1)
        self.assertEqual(
            api["message"],
            "No findings in this scan matched the framework's supported mappings",
        )
        self.assertEqual(api["controls"][0]["affected_findings"], [])

    def test_pci_dss_maps_web_application_findings_and_sast_code_findings(self):
        dast_report = self.engine.generate_compliance_report([{
            "finding_id": "finding-dast-sqli",
            "type": "sqli",
            "cwe": "CWE-89",
            "severity": "HIGH",
            "discovery_method": "dast",
            "discovery_evidence": "SQL injection confirmed by scanner response.",
            "remediation": "Use parameterized queries.",
        }])
        pci = self.framework(dast_report, "pci_dss_v4_0")
        self.assertEqual(pci["mapping_status"], "PARTIAL_IMPLEMENTATION")
        self.assertEqual([control["control_id"] for control in pci["controls"]], ["6.4.2"])
        self.assertEqual(pci["controls"][0]["status"], "POTENTIAL_CONTROL_GAP")
        self.assertEqual(
            pci["controls"][0]["affected_findings"][0]["evidence"],
            "SQL injection confirmed by scanner response.",
        )
        self.assertIn("public-facing", pci["controls"][0]["description"])

        sast_report = self.engine.generate_compliance_report([{
            "finding_id": "finding-sast-sqli",
            "type": "sqli",
            "cwe": "CWE-89",
            "severity": "MEDIUM",
            "discovery_method": "sast",
        }])
        sast_pci = self.framework(sast_report, "pci_dss_v4_0")
        self.assertEqual(
            {control["control_id"] for control in sast_pci["controls"]},
            {"6.2.4", "6.4.2"},
        )
        self.assertTrue(all(control["status"] == "POTENTIAL_CONTROL_GAP" for control in sast_pci["controls"]))

    def test_nist_csf_maps_only_recognized_cwe_findings(self):
        report = self.engine.generate_compliance_report([
            {
                "finding_id": "finding-cwe",
                "type": "xss",
                "cwe": "CWE-79",
                "severity": "HIGH",
                "discovery_evidence": "Reflected input was not encoded.",
                "remediation": "Encode output for its HTML context.",
            },
            {
                "finding_id": "finding-unmapped",
                "type": "unknown",
                "severity": "CRITICAL",
            },
        ])
        nist = self.framework(report, "nist_csf_v2_0")
        self.assertEqual(nist["mapping_status"], "PARTIAL_IMPLEMENTATION")
        self.assertEqual([control["control_id"] for control in nist["controls"]], ["ID.RA-01"])
        self.assertEqual(nist["controls"][0]["status"], "POTENTIAL_CONTROL_GAP")
        self.assertEqual(
            [finding["finding_id"] for finding in nist["controls"][0]["affected_findings"]],
            ["finding-cwe"],
        )
        self.assertIn("PR.PS-06", nist["coverage_note"])

    def test_iso_27001_maps_vulnerability_findings_and_sast_secure_coding(self):
        dast_report = self.engine.generate_compliance_report([{
            "finding_id": "finding-dast-path",
            "type": "path-traversal",
            "cwe": "CWE-22",
            "severity": "LOW",
            "discovery_method": "dast",
        }])
        iso = self.framework(dast_report, "iso_27001_2022")
        self.assertEqual([control["control_id"] for control in iso["controls"]], ["A.8.8"])
        self.assertEqual(iso["controls"][0]["status"], "POTENTIAL_CONTROL_GAP")

        sast_report = self.engine.generate_compliance_report([{
            "finding_id": "finding-sast-code",
            "type": "path-traversal",
            "cwe": "CWE-22",
            "severity": "HIGH",
            "discovery_method": "sast",
        }])
        sast_iso = self.framework(sast_report, "iso_27001_2022")
        self.assertEqual(
            {control["control_id"] for control in sast_iso["controls"]},
            {"A.8.8", "A.8.28"},
        )

    def test_sast_code_mapping_does_not_depend_on_duplicate_cwe_associations(self):
        report = self.engine.generate_compliance_report([{
            "finding_id": "finding-sast-shared-control",
            "type": "custom",
            "cwe": "CWE-89 CWE-79",
            "severity": "HIGH",
            "discovery_method": "sast",
        }])
        for framework_id, control_id in (
            ("pci_dss_v4_0", "6.2.4"),
            ("nist_csf_v2_0", "PR.PS-06"),
            ("iso_27001_2022", "A.8.28"),
        ):
            framework = self.framework(report, framework_id)
            control = next(item for item in framework["controls"] if item["control_id"] == control_id)
            self.assertEqual(len(control["affected_findings"]), 1)

    def test_unsupported_finding_is_not_used_to_infer_control_pass(self):
        report = self.engine.generate_compliance_report([{
            "finding_id": "finding-unmapped",
            "type": "unknown",
            "severity": "HIGH",
        }])
        owasp = self.framework(report, "owasp_top_10_2021")
        self.assertEqual(owasp["overall_status"], "NOT_ASSESSED")
        self.assertEqual(owasp["message"], "Not enough mapping data to assess this framework")
        self.assertEqual(owasp["controls"], [])

    def test_json_report_derives_risk_from_scored_findings(self):
        finding = Finding.from_legacy({
            "type": "sqli",
            "title": "SQL injection",
            "severity": "HIGH",
            "cwe": "CWE-89",
            "evidence": "SQL error from the fixture.",
            "remediation": "Use parameterized statements.",
            "risk_score": 71,
            "risk_level": "HIGH",
            "priority": "P1",
            "occurrence_count": 2,
            "fingerprint": "canonical-fingerprint",
        }, target_url="http://local.test/", scan_id="scan-report")
        payload = build_scan_json(
            scan_config=ScanConfig(scan_id="scan-report", target_base_url="http://local.test/"),
            findings=[finding],
        )
        self.assertEqual(payload["compliance"]["scan_id"], "scan-report")
        self.assertEqual(payload["compliance"]["finding_count"], 1)
        self.assertEqual(payload["compliance"]["frameworks"][0]["overall_status"], "POTENTIAL_CONTROL_GAP")
        self.assertIsNone(payload["findings"][0]["risk_score"])
        self.assertEqual(payload["findings"][0]["risk_level"], "REVIEW_REQUIRED")
        self.assertIsNone(payload["risk_assessment"]["security_score"])
        self.assertEqual(payload["findings"][0]["priority"], "P2")
        self.assertEqual(
            payload["risk_assessment"]["overall_risk"],
            "REVIEW_REQUIRED",
        )
        self.assertEqual(payload["findings"][0]["occurrence_count"], 2)
        self.assertEqual(
            self.framework(payload["compliance"], "pci_dss_v4_0")["controls"][0]["control_id"],
            "6.4.2",
        )
        self.assertEqual(
            self.framework(payload["compliance"], "nist_csf_v2_0")["controls"][0]["control_id"],
            "ID.RA-01",
        )
        self.assertEqual(
            self.framework(payload["compliance"], "iso_27001_2022")["controls"][0]["control_id"],
            "A.8.8",
        )

    def test_pdf_report_renders_compliance_control_evidence_and_remediation(self):
        captured_paragraphs = []
        original_paragraph = pdf_generator.Paragraph

        def capture_paragraph(text, *args, **kwargs):
            if isinstance(text, str):
                captured_paragraphs.append(text)
            return original_paragraph(text, *args, **kwargs)

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "compliance.pdf"
            with patch.object(pdf_generator, "Paragraph", side_effect=capture_paragraph):
                pdf_generator.generate_pdf_report(
                    "http://local.test",
                    ["http://local.test/"],
                    [],
                    [{
                        "finding_id": "finding-report",
                        "type": "sqli",
                        "severity": "HIGH",
                        "cwe": "CWE-89",
                        "discovery_evidence": "Fixture SQL error evidence.",
                        "remediation": "Use parameterized statements.",
                    }],
                    str(output),
                )
            self.assertTrue(output.is_file())
        rendered = "\n".join(captured_paragraphs)
        self.assertIn("Finding-backed Compliance Mapping Status", rendered)
        self.assertIn("A03:2021", rendered)
        self.assertIn("Fixture SQL error evidence.", rendered)
        self.assertIn("Use parameterized statements.", rendered)
        self.assertIn("OWASP API Security Top 10 (2023) — API1:2023\nNot Assessed", rendered)
        self.assertIn("Potential Control Gap", rendered)
        self.assertIn(
            "These are scan finding mappings, not a compliance certification",
            rendered,
        )
        self.assertIn("6.4.2", rendered)
        self.assertIn("ID.RA-01", rendered)
        self.assertIn("A.8.8", rendered)

    def test_pdf_report_splits_long_compliance_evidence_across_pages(self):
        finding = {
            "finding_id": "finding-long-report",
            "type": "sqli",
            "severity": "HIGH",
            "cwe": "CWE-89",
            "discovery_evidence": "Long fixture evidence. " * 350,
            "remediation": "Use parameterized statements.",
        }
        report = self.engine.generate_compliance_report([finding])
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "long-compliance.pdf"
            pdf_generator.generate_pdf_report(
                "http://local.test",
                ["http://local.test/"],
                [],
                [],
                str(output),
                compliance_report=report,
            )
            self.assertTrue(output.is_file())
            self.assertGreater(output.stat().st_size, 0)

    def test_sast_pdf_includes_compliance_coverage_and_long_evidence(self):
        finding = {
            "finding_id": "finding-long-sast-report",
            "type": "sqli",
            "severity": "HIGH",
            "cwe": "CWE-89",
            "discovery_evidence": "Long SAST compliance evidence. " * 350,
            "remediation": "Use parameterized statements.",
        }
        report = self.engine.generate_compliance_report([finding])
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "sast-compliance.pdf"
            api_server._generate_sast_pdf(
                "http://local.test",
                [],
                {},
                str(output),
                compliance_report=report,
            )
            self.assertTrue(output.is_file())
            self.assertGreater(output.stat().st_size, 0)


class ComplianceApiTests(unittest.TestCase):
    def test_compliance_endpoint_returns_deterministic_scan_data(self):
        scan = {
            "status": "completed",
            "target": "http://local.test/",
            "canonical_findings": [{
                "finding_id": "finding-api",
                "type": "idor",
                "cwe": "CWE-639",
                "severity": "HIGH",
                "discovery_evidence": "The object authorization check was bypassed.",
                "remediation": "Authorize each object request.",
            }],
        }
        with patch.object(api_server, "_load_scan_for_response", return_value=scan):
            response = api_server.app.test_client().get("/api/scan/scan-api/compliance")
        self.assertEqual(response.status_code, 200, response.get_json())
        payload = response.get_json()
        self.assertEqual(payload["scan_id"], "scan-api")
        self.assertEqual(payload["target"], "http://local.test/")
        api_framework = next(
            framework for framework in payload["frameworks"]
            if framework["id"] == "owasp_api_security_top_10_2023"
        )
        self.assertEqual(api_framework["controls"][0]["affected_findings"][0]["evidence"],
                         "The object authorization check was bypassed.")

    def test_legacy_compliance_endpoint_uses_canonical_scan_findings(self):
        scan = {
            "status": "completed",
            "target": "http://local.test/",
            "canonical_findings": [{
                "finding_id": "finding-canonical",
                "type": "sqli",
                "cwe": "CWE-89",
                "severity": "HIGH",
            }],
        }
        with patch.object(api_server, "_load_scan_for_response", return_value=scan):
            response = api_server.app.test_client().get(
                "/api/v1/reports/compliance?scan_id=scan-canonical"
            )
        self.assertEqual(response.status_code, 200, response.get_json())
        payload = response.get_json()
        self.assertEqual(payload["scan_id"], "scan-canonical")
        self.assertEqual(payload["finding_count"], 1)
        cwe = next(framework for framework in payload["frameworks"] if framework["id"] == "cwe")
        self.assertEqual(cwe["controls"][0]["affected_findings"][0]["finding_id"], "finding-canonical")

    def test_legacy_compliance_endpoint_requires_a_scan_id(self):
        response = api_server.app.test_client().get("/api/v1/reports/compliance")
        self.assertEqual(response.status_code, 400)

    def test_compliance_endpoint_rejects_foreign_tenant_scan(self):
        foreign_scan = {"tenant_id": "org_secprobebe_hq", "status": "completed"}
        with patch.dict(os.environ, {
            "secprobe_ENTERPRISE_AUTH": "true",
            "secprobe_API_KEYS": "tenant-compliance-key",
            "secprobe_API_TENANT_ID": "org_acme_corp",
        }):
            with (
                patch.object(api_server, "_restore_scan_states"),
                patch.object(api_server, "_get_scan_state", return_value=foreign_scan),
                patch.object(api_server, "_storage_repo", return_value=None),
            ):
                response = api_server.app.test_client().get(
                    "/api/scan/foreign/compliance",
                    headers={"X-API-KEY": "tenant-compliance-key"},
                )
        self.assertEqual(response.status_code, 404)


if __name__ == "__main__":
    unittest.main()
