from __future__ import annotations

import argparse
import json
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
import os
import base64
import re
import zlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlsplit

BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))
PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scanner.reporting.junit_exporter import JUnitExporter
from scanner.reporting.json_export import build_scan_json, report_finding_sources
from scanner.core.models import ScanConfig
from scanner.reporting.sarif_exporter import SARIFExporter
from scanner.reporting.sentinal_report_adapter import adapt_finding
from cli.__main__ import build_parser, main
from cli.commands import CliError, _gate, _report
from scanner.reporting.pdf_generator import _get_http_evidence_block, generate_pdf_report
from scanner.utils.deduplication import deduplicate_and_group
from scanner.utils.redaction import redact_text
import api_server


class _Repository:
    def __init__(self, scans: dict[str, dict]):
        self.scans = scans

    def get_scan_state(self, scan_id: str):
        return self.scans.get(scan_id)

    def get_scan(self, scan_id: str):
        return None

    def list_findings(self, scan_id: str):
        return []


def _backend(scan: dict):
    repository = _Repository({"scan-1": scan})
    return SimpleNamespace(
        _storage_repo=lambda: repository,
        _get_scan_state=lambda scan_id: repository.get_scan_state(scan_id),
        _ensure_scan_risk=lambda scan_id, value: value,
    )


class ReportingExportTests(unittest.TestCase):
    def test_partial_scan_pdf_remains_downloadable(self):
        partial_scan = {
            "status": "timed_out",
            "report_path": "C:\\reports\\Sentinal_X_scan.pdf",
            "target": "https://example.test",
        }
        with (
            patch.object(api_server, "_load_scan_for_response", return_value=partial_scan),
            patch.object(api_server, "_validated_report_path", return_value=partial_scan["report_path"]),
            patch.object(api_server, "send_file", return_value="pdf-response") as send_file,
        ):
            response = api_server.app.test_client().get("/api/download/scan-1")

        self.assertEqual(response.status_code, 200)
        send_file.assert_called_once()
        self.assertEqual(
            send_file.call_args.kwargs["download_name"],
            "Sentinal_X_example-test_PDF_scan-1.pdf",
        )

    def test_api_cors_exposes_report_download_filename_header(self):
        response = api_server.app.test_client().get(
            "/api/not-found",
            headers={"Origin": "http://127.0.0.1:8443"},
        )

        self.assertEqual(response.headers.get("Access-Control-Allow-Origin"), "http://127.0.0.1:8443")
        self.assertIn(
            "Content-Disposition",
            response.headers.get("Access-Control-Expose-Headers", ""),
        )

    def test_json_export_exposes_central_sentinal_identity(self):
        report = build_scan_json(
            scan_config=ScanConfig(
                scan_id="scan-identity",
                target_base_url="https://example.test",
            ),
            findings=[],
        )

        self.assertEqual(
            report["product"],
            {"name": "Sentinal", "id": "secprobe-a", "version": "4.0.0"},
        )

    def test_json_and_pdf_adapter_preserve_consolidated_affected_urls(self):
        affected_urls = [
            "https://example.test/one",
            "https://example.test/two",
        ]
        grouped = deduplicate_and_group(
            [
                {
                    "type": "crypto-missing-hsts",
                    "title": "HSTS header missing",
                    "severity": "low",
                    "validation_status": "observation",
                    "url": affected_urls[0],
                    "evidence": "header absent",
                },
                {
                    "type": "crypto-missing-hsts",
                    "title": "HSTS header missing",
                    "severity": "low",
                    "validation_status": "observation",
                    "url": affected_urls[0],
                    "evidence": "alternate header observation",
                },
                {
                    "type": "crypto-missing-hsts",
                    "title": "HSTS header missing",
                    "severity": "low",
                    "validation_status": "observation",
                    "url": affected_urls[1],
                    "evidence": "header absent",
                },
            ],
            target_url="https://example.test",
        )

        report = build_scan_json(
            scan_config=ScanConfig(
                scan_id="scan-hsts",
                target_base_url="https://example.test",
            ),
            legacy_findings=grouped,
        )
        finding = report["findings"][0]
        adapted = adapt_finding(finding)

        self.assertEqual(finding["affected_urls"], affected_urls)
        self.assertEqual(finding["occurrence_count"], 2)
        self.assertEqual(adapted["affected_urls"], affected_urls)
        self.assertEqual(adapted["validation_status"], "OBSERVATION")

    def test_report_source_engine_uses_sentinal_brand_recursively(self):
        finding = {
            "source_engine": "SecProbe A",
            "source_engines": ["secprobe", "nuclei"],
            "occurrences": [{"source_engine": "secprobe"}],
        }

        rendered = report_finding_sources(finding)

        self.assertEqual(rendered["source_engine"], "Sentinal")
        self.assertEqual(rendered["source_engines"], ["Sentinal", "Nuclei"])
        self.assertEqual(rendered["occurrences"][0]["source_engine"], "Sentinal")
        self.assertEqual(finding["source_engine"], "SecProbe A")

    def test_sarif_contains_rule_location_remediation_and_taxonomy(self):
        report = SARIFExporter().generate_sarif([{
            "type": "sql_injection",
            "title": "SQL Injection",
            "severity": "HIGH",
            "url": "https://example.test/items",
            "line": 8,
            "description": "An unsafe query was identified.",
            "remediation": "Use parameterized queries.",
            "cwe": "CWE-89",
            "owasp": "A03:2021",
            "risk_score": 82,
            "risk_level": "HIGH",
            "priority": "P2",
            "source_engine": "secprobe",
        }])
        self.assertEqual(report["version"], "2.1.0")
        run = report["runs"][0]
        self.assertEqual(run["tool"]["driver"]["rules"][0]["id"], "sql_injection")
        result = run["results"][0]
        self.assertEqual(result["level"], "error")
        self.assertEqual(result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "https://example.test/items")
        self.assertEqual(result["properties"]["remediation"], "Use parameterized queries.")
        self.assertEqual(result["properties"]["cwe"], "CWE-89")

    def test_sarif_redacts_credentials_before_serializing(self):
        result = SARIFExporter().generate_sarif([{
            "type": "secret",
            "severity": "HIGH",
            "url": "https://example.test/?api_key=never-export-this",
            "evidence": "Authorization: Bearer never-export-this",
        }])
        serialized = json.dumps(result)
        self.assertNotIn("never-export-this", serialized)

    def test_exports_do_not_invent_severity_or_cvss(self):
        finding = {"type": "unknown-check", "title": "Unrated observation"}
        sarif_result = SARIFExporter().generate_sarif([finding])["runs"][0]["results"][0]
        junit = ET.fromstring(JUnitExporter().generate_xml([finding]))

        self.assertEqual(sarif_result["level"], "none")
        self.assertEqual(sarif_result["properties"]["severity"], "NOT_ASSESSED")
        self.assertNotIn("cvssScore", sarif_result["properties"])
        self.assertIn("[NOT_ASSESSED]", junit.find(".//testcase").attrib["name"])

    def test_redaction_masks_credentials_in_target_url_userinfo(self):
        target = "https://alice:private-password@example.test/path"
        redacted = redact_text(target)
        self.assertEqual(redacted, "https://REDACTED@example.test/path")
        self.assertNotIn("private-password", redacted)
        parsed = urlsplit(redacted)
        self.assertEqual((parsed.scheme, parsed.hostname, parsed.path), (
            "https",
            "example.test",
            "/path",
        ))

    def test_redaction_preserves_scheme_host_port_path_and_query(self):
        urls = [
            "https://" + "user:password@" + "example.com/test",
            "https://" + "admin:secret@" + "example.com:8080/api",
            "http://" + "user:pass@" + "127.0.0.1:5000/test?a=1",
        ]
        for url in urls:
            with self.subTest(host=urlsplit(url).hostname):
                original = urlsplit(url)
                parsed = urlsplit(redact_text(url))
                self.assertEqual(
                    (
                        parsed.scheme,
                        parsed.hostname,
                        parsed.port,
                        parsed.path,
                        parsed.query,
                    ),
                    (
                        original.scheme,
                        original.hostname,
                        original.port,
                        original.path,
                        original.query,
                    ),
                )
                self.assertNotIn("password", parsed.username or "")
                self.assertNotIn("secret", parsed.username or "")

    def test_junit_represents_clean_scan_and_findings(self):
        exporter = JUnitExporter()
        clean = ET.fromstring(exporter.generate_xml([], scan_status="completed", scan_id="s1"))
        self.assertEqual(clean.attrib["tests"], "1")
        self.assertEqual(clean.find(".//testcase").attrib["name"], "Scan completed")

        report = ET.fromstring(exporter.generate_xml([{
            "type": "xss",
            "severity": "MEDIUM",
            "url": "https://example.test/search",
            "evidence": "reflected parameter",
        }], scan_status="completed", scan_id="s2"))
        self.assertEqual(report.find(".//testsuite").attrib["failures"], "1")
        failure = report.find(".//failure")
        self.assertIn("MEDIUM", failure.attrib["message"])
        self.assertIn("reflected parameter", failure.text)

    def test_junit_distinguishes_scanner_error_from_security_failures(self):
        report = ET.fromstring(JUnitExporter().generate_xml(
            [], scan_status="failed", scan_id="s3"
        ))
        suite = report.find(".//testsuite")
        self.assertEqual(suite.attrib["failures"], "0")
        self.assertEqual(suite.attrib["errors"], "1")
        self.assertIsNotNone(report.find(".//error"))

    def test_pdf_evidence_without_capture_is_not_fabricated(self):
        evidence = _get_http_evidence_block({
            "type": "xss",
            "url": "https://example.test/search",
            "payload": "<script>",
        })
        self.assertEqual(evidence, "Evidence: Not available")
        self.assertNotIn("HTTP/1.1 200 OK", evidence)

    def test_pdf_text_streams_redact_credentials_in_urls(self):
        credential_url = "https://" + "alice:private-password@" + "example.test/path"
        with tempfile.TemporaryDirectory() as directory:
            report_path = Path(directory) / "credentials.pdf"
            generate_pdf_report(
                "https://example.test",
                [credential_url],
                [],
                [{
                    "type": "credential-check",
                    "title": "Credential check",
                    "severity": "HIGH",
                    "url": "https://example.test/path",
                    "evidence": credential_url,
                    "description": credential_url,
                }],
                str(report_path),
                scan_performance={
                    "browser_request_count": 12,
                    "browser_policy_validation_count": 9,
                },
            )
            pdf_data = report_path.read_bytes()

        streams = [
            zlib.decompress(base64.a85decode(match.group(1), adobe=False))
            for match in re.finditer(rb"stream\n(.*?)~>endstream", pdf_data, re.S)
        ]
        self.assertTrue(streams)
        text = b"\n".join(streams)
        self.assertNotIn(b"alice:private-password", text)
        self.assertIn(b"Browser Request Count", text)
        self.assertIn(b"Browser Policy Validation Count", text)

    def test_machine_report_api_exports_the_canonical_finding_list(self):
        scan = {
            "status": "completed",
            "target": "https://example.test/path",
            "canonical_findings": [{
                "type": "xss",
                "severity": "HIGH",
                "url": "https://example.test/search",
            }],
        }
        with api_server.app.test_request_context("/api/download/scan-1/sarif"):
            with patch.object(api_server, "_load_scan_for_response", return_value=scan):
                with patch.object(api_server, "_ensure_scan_risk", return_value=scan):
                    response = api_server.download_machine_report("scan-1", "sarif")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.headers["Content-Disposition"],
            'attachment; filename="Sentinal_X_example-test_SARIF_scan-1.sarif"',
        )
        report = json.loads(response.get_data(as_text=True))
        self.assertEqual(report["runs"][0]["results"][0]["ruleId"], "xss")

    def test_junit_api_can_report_a_failed_scan_as_an_error(self):
        scan = {
            "status": "failed",
            "target": "https://example.test/path",
            "canonical_findings": [],
        }
        with api_server.app.test_request_context("/api/download/scan-1/junit"):
            with patch.object(api_server, "_load_scan_for_response", return_value=scan):
                response = api_server.download_machine_report("scan-1", "junit")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.headers["Content-Disposition"],
            'attachment; filename="Sentinal_X_example-test_XML_scan-1.xml"',
        )
        report = ET.fromstring(response.get_data())
        self.assertEqual(report.find(".//testsuite").attrib["errors"], "1")

    def test_sensitive_scan_data_routes_are_local_only_without_enterprise_auth(self):
        with patch.dict(os.environ, {"secprobe_ENTERPRISE_AUTH": "false"}):
            response = api_server.app.test_client().get(
                "/api/overview",
                environ_base={"REMOTE_ADDR": "203.0.113.10"},
            )
        self.assertEqual(response.status_code, 403)

    def test_remote_sensitive_api_namespace_fails_closed_by_default(self):
        with patch.dict(os.environ, {"secprobe_ENTERPRISE_AUTH": "false"}):
            response = api_server.app.test_client().get(
                "/api/evidence/artifacts",
                environ_base={"REMOTE_ADDR": "203.0.113.10"},
            )
        self.assertEqual(response.status_code, 403)

    def test_sensitive_scan_data_rejects_forwarded_local_requests_without_auth(self):
        with patch.dict(os.environ, {"secprobe_ENTERPRISE_AUTH": "false"}):
            response = api_server.app.test_client().get(
                "/api/overview",
                headers={"X-Forwarded-For": "198.51.100.23"},
                environ_base={"REMOTE_ADDR": "127.0.0.1"},
            )
        self.assertEqual(response.status_code, 403)

    def test_scan_access_is_tenant_scoped_for_scanner_role(self):
        with patch.dict(os.environ, {"secprobe_ENTERPRISE_AUTH": "true"}):
            with api_server.app.test_request_context("/api/scan/scan-1"):
                api_server.g.role = "scanner"
                api_server.g.tenant_id = "org_acme_corp"
                self.assertFalse(api_server._scan_access_allowed({
                    "tenant_id": "org_secprobe_hq",
                }))
                self.assertTrue(api_server._scan_access_allowed({
                    "tenant_id": "org_acme_corp",
                }))

    def test_scan_status_payload_redacts_legacy_url_credentials(self):
        target = "https://" + "alice:private-password@" + "example.test"
        payload = api_server._scan_status_payload("scan-1", {
            "status": "completed",
            "target": target,
        })
        self.assertEqual(payload["target"], "https://REDACTED@example.test")
        self.assertNotIn("private-password", json.dumps(payload))

    def test_scan_summary_and_details_expose_performance_metrics(self):
        performance = {
            "stage_seconds": {"crawler": 1.25, "report_generation": 0.2},
            "api_request_count": 4,
            "crawler_metrics": {
                "visited_page_count": 3,
                "browser_request_count": 12,
                "browser_policy_validation_count": 9,
                "navigation_timeouts": 0,
                "cleanup_completed": True,
                "navigation_samples": [{
                    "status": 200,
                    "duration_seconds": 0.4,
                }],
            },
            "module_metrics": {
                "HeaderScanner": {
                    "execution_count": 1,
                    "duration_seconds": 0.1,
                    "findings_generated": 0,
                    "errors": 0,
                },
            },
        }
        scan = {
            "status": "completed",
            "scan_performance": performance,
            "module_metrics": performance["module_metrics"],
            "findings": [],
            "canonical_findings": [],
            "urls": ["https://example.test/"],
            "forms": [{"action": "https://example.test/login"}],
            "api_operation_count": 2,
            "api_operation_source": "authorized imported definitions",
        }

        summary = api_server._scan_status_payload(
            "scan-1", scan, include_details=False
        )
        details = api_server._scan_status_payload(
            "scan-1", scan, include_details=True
        )

        self.assertEqual(summary["scan_performance"], performance)
        self.assertEqual(details["scan_performance"], performance)
        self.assertEqual(summary["module_metrics"], performance["module_metrics"])
        self.assertEqual(details["module_metrics"], performance["module_metrics"])
        self.assertEqual(summary["coverage"]["discovered_url_count"], 1)
        self.assertEqual(summary["coverage"]["discovered_form_count"], 1)
        self.assertEqual(summary["coverage"]["api_operation_count"], 2)
        self.assertEqual(summary["coverage"]["api_request_count"], 4)
        self.assertEqual(
            summary["coverage"]["module_outcomes"]["HeaderScanner"],
            "tested_clean",
        )

    def test_coverage_distinguishes_clean_findings_skipped_failed_and_unavailable(self):
        payload = api_server._scan_status_payload("scan-1", {
            "status": "completed",
            "module_metrics": {
                "clean": {"execution_count": 1, "findings_generated": 0},
                "finding": {"execution_count": 1, "findings_generated": 1},
                "skipped": {"execution_count": 0, "skipped_reason": "not enabled"},
                "timed_out": {"execution_count": 1, "timeouts": 1},
                "failed": {"execution_count": 1, "errors": 1},
                "not_run": {"execution_count": 0},
            },
        })

        self.assertEqual(payload["coverage"]["module_outcomes"], {
            "clean": "tested_clean",
            "finding": "findings_detected",
            "skipped": "skipped",
            "timed_out": "timed_out",
            "failed": "failed",
            "not_run": "not_tested",
        })
        self.assertEqual(
            payload["coverage"]["api_operation_status"],
            "not_recorded",
        )
        self.assertEqual(
            payload["coverage"]["module_outcome_counts"]["not_tested"],
            1,
        )

    def test_owasp_coverage_records_execution_and_keeps_unimplemented_categories_untested(self):
        payload = api_server._scan_status_payload("scan-1", {
            "status": "completed",
            "module_metrics": {
                "CryptoScanner": {
                    "execution_count": 1,
                    "findings_generated": 0,
                    "errors": 0,
                    "started_at": "2026-11-01T10:00:00Z",
                    "completed_at": "2026-11-01T10:00:01Z",
                },
                "HeaderScanner": {
                    "execution_count": 0,
                    "findings_generated": 0,
                    "errors": 0,
                    "skipped_reason": "target was not HTTPS",
                },
            },
            "findings": [],
        })
        owasp = payload["coverage"]["owasp"]
        self.assertEqual(
            owasp["categories"]["A02"]["status"],
            "Tested - No Findings Detected",
        )
        self.assertEqual(owasp["categories"]["A04"]["status"], "Not Tested")
        self.assertEqual(owasp["categories"]["A05"]["status"], "Not Tested")
        self.assertEqual(owasp["categories"]["A05"]["checks"][0]["skipped_reason"], "target was not HTTPS")
        self.assertEqual(owasp["coverage_percent"], 5.0)

    def test_owasp_coverage_marks_unverified_findings_for_review(self):
        payload = api_server._scan_status_payload("scan-review", {
            "status": "completed",
            "module_metrics": {},
            "findings": [{
                "type": "ssti",
                "owasp_category": "OWASP Top 10 2021: A03",
                "finding_status": "potential",
            }],
        })

        category = payload["coverage"]["owasp"]["categories"]["A03"]
        self.assertEqual(category["status"], "Requires Review")
        self.assertEqual(category["finding_count"], 0)
        self.assertEqual(category["review_finding_count"], 1)

    def test_unrecorded_modules_are_not_reported_as_clean(self):
        payload = api_server._scan_status_payload("scan-1", {
            "status": "completed",
            "findings": [],
            "canonical_findings": [],
        })

        self.assertEqual(payload["coverage"]["module_telemetry_status"], "not_recorded")
        self.assertEqual(payload["coverage"]["module_outcomes"], {})
        self.assertIsNone(payload["coverage"]["api_operation_count"])
        self.assertEqual(payload["coverage"]["api_operation_status"], "not_recorded")

    def test_performance_payload_redacts_credential_like_metric_values(self):
        scan = {
            "status": "completed",
            "scan_performance": {
                "module_metrics": {
                    "Probe": {
                        "duration_seconds": 0.1,
                        "authorization": "Bearer never-share-this-token",
                        "cookie": "sessionid=never-share-this-cookie",
                    },
                },
            },
            "module_metrics": {
                "Probe": {
                    "authorization": "Bearer never-share-this-token",
                    "cookie": "sessionid=never-share-this-cookie",
                },
            },
            "findings": [],
            "canonical_findings": [],
        }

        payload = api_server._scan_status_payload(
            "scan-1", scan, include_details=True
        )

        self.assertNotIn("never-share-this-token", json.dumps(payload))
        self.assertNotIn("never-share-this-cookie", json.dumps(payload))

    def test_scan_performance_redacts_sensitive_crawler_sample_data(self):
        scan = {
            "status": "completed",
            "scan_performance": {
                "browser_policy_validation_count": 2,
                "crawler_metrics": {
                    "navigation_samples": [{
                        "route_id": "navigation_0001",
                        "url": (
                            "https://example.test/?token=private-query-token"
                        ),
                        "authorization": "Bearer private-auth-token",
                        "cookie": "sessionid=private-cookie-value",
                    }],
                },
            },
            "findings": [],
            "canonical_findings": [],
        }
        scan["scan_performance"]["crawler_metrics"]["navigation_samples"][0][
            "authorization"
        ] = "Bearer private-auth-token"

        summaries = [
            api_server._scan_status_payload(
                "scan-1", scan, include_details=False
            ),
            api_server._scan_status_payload(
                "scan-1", scan, include_details=True
            ),
        ]

        for summary in summaries:
            self.assertEqual(
                summary["scan_performance"]["browser_policy_validation_count"],
                2,
            )
            serialized = json.dumps(summary)
            for secret in (
                "private-query-token",
                "private-cookie-value",
            ):
                self.assertNotIn(secret, serialized)

    def test_nested_browser_metrics_redact_authentication_secrets(self):
        secret = "private-auth-token"
        scan = {
            "status": "completed",
            "scan_performance": {
                "browser_policy_validation_count": 1,
                "crawler_metrics": {
                    "navigation_samples": [{
                        "route_id": "navigation_0001",
                        "authorization": "Bearer " + secret,
                        "cookie": "sessionid=private-cookie-value",
                        "url": "https://example.test/?token=private-query-token",
                    }],
                },
            },
            "findings": [],
            "canonical_findings": [],
        }

        for include_details in (False, True):
            payload = api_server._scan_status_payload(
                "scan-1", scan, include_details=include_details
            )
            serialized = json.dumps(payload)
            for secret_value in (
                secret,
                "private-cookie-value",
                "private-query-token",
            ):
                self.assertNotIn(secret_value, serialized)
            self.assertEqual(
                payload["scan_performance"]["browser_policy_validation_count"],
                1,
            )

    def test_scan_detail_route_hides_another_tenants_scan(self):
        foreign_scan = {"tenant_id": "org_secprobe_hq", "status": "completed"}
        with patch.dict(os.environ, {
            "secprobe_ENTERPRISE_AUTH": "true",
            "secprobe_API_KEYS": "tenant-test-key",
            "secprobe_API_TENANT_ID": "org_acme_corp",
        }):
            with (
                patch.object(api_server, "_restore_scan_states"),
                patch.object(api_server, "_get_scan_state", return_value=foreign_scan),
                patch.object(api_server, "_storage_repo", return_value=None),
            ):
                response = api_server.app.test_client().get(
                    "/api/scan/foreign-scan",
                    headers={"X-API-KEY": "tenant-test-key"},
                )
        self.assertEqual(response.status_code, 404)

    def test_tenant_cannot_access_foreign_scan_reports_risk_or_api_evidence(self):
        foreign_scan = {
            "tenant_id": "org_secprobe_hq",
            "status": "completed",
            "canonical_findings": [],
            "attack_paths": [],
        }
        routes = [
            ("GET", "/api/scan/foreign/summary", None),
            ("GET", "/api/scan/foreign", None),
            ("GET", "/api/scan/foreign/risk", None),
            ("GET", "/api/scan/foreign/attack-paths", None),
            ("GET", "/api/download/foreign", None),
            ("GET", "/api/download-json/foreign", None),
            ("GET", "/api/download/foreign/sarif", None),
            ("GET", "/api/download/foreign/junit", None),
            ("GET", "/api/corpus/foreign/requests", None),
            ("GET", "/api/corpus/foreign/findings", None),
            ("GET", "/api/v1/reports/compliance?scan_id=foreign", None),
            ("POST", "/api/intel/cve/enrich", {"scan_id": "foreign"}),
            ("POST", "/api/authz/matrix/run", {"scan_id": "foreign"}),
        ]
        with patch.dict(os.environ, {
            "secprobe_ENTERPRISE_AUTH": "true",
            "secprobe_API_KEYS": "tenant-test-key",
            "secprobe_API_TENANT_ID": "org_acme_corp",
        }):
            with (
                patch.object(api_server, "_restore_scan_states"),
                patch.object(api_server, "_get_scan_state", return_value=foreign_scan),
                patch.object(api_server, "_storage_repo", return_value=None),
            ):
                client = api_server.app.test_client()
                for method, path, payload in routes:
                    response = client.open(
                        path,
                        method=method,
                        json=payload,
                        headers={"X-API-KEY": "tenant-test-key"},
                    )
                    self.assertEqual(response.status_code, 404, path)

    def test_tenant_cannot_access_foreign_evidence_or_proof_resources(self):
        class EvidenceRepository(_Repository):
            def get_finding(self, finding_id):
                return {"finding_id": finding_id, "scan_id": "foreign-scan"}

            def get_proof_task(self, task_id):
                return {"task_id": task_id, "finding_id": "foreign-finding"}

            def get_request(self, request_id):
                return {"request_id": request_id, "scan_id": "foreign-scan"}

        repo = EvidenceRepository({})
        foreign_scan = {"tenant_id": "org_secprobe_hq", "status": "completed"}
        routes = [
            ("GET", "/api/evidence/artifacts?finding_id=foreign-finding", None),
            ("GET", "/api/evidence/bundle/foreign-finding", None),
            ("POST", "/api/proof/foreign-finding/task", {}),
            ("GET", "/api/proof/tasks?finding_id=foreign-finding", None),
            ("POST", "/api/proof/foreign-task/run", {}),
            ("POST", "/api/v1/findings/foreign-finding/retest", {}),
            ("GET", "/api/corpus/request/foreign-request", None),
        ]
        with patch.dict(os.environ, {
            "secprobe_ENTERPRISE_AUTH": "true",
            "secprobe_API_KEYS": "tenant-test-key",
            "secprobe_API_TENANT_ID": "org_acme_corp",
        }):
            with (
                patch.object(api_server, "_restore_scan_states"),
                patch.object(api_server, "_get_scan_state", return_value=foreign_scan),
                patch.object(api_server, "_storage_repo", return_value=repo),
            ):
                client = api_server.app.test_client()
                for method, path, payload in routes:
                    response = client.open(
                        path,
                        method=method,
                        json=payload,
                        headers={"X-API-KEY": "tenant-test-key"},
                    )
                    self.assertEqual(response.status_code, 404, path)

    def test_enterprise_scan_route_rejects_missing_invalid_and_accepts_valid_key(self):
        scan = {
            "tenant_id": "org_acme_corp",
            "status": "completed",
            "attack_paths": [],
        }
        with patch.dict(os.environ, {
            "secprobe_ENTERPRISE_AUTH": "true",
            "secprobe_API_KEYS": "acme_corp_key_999",
        }):
            with patch.object(api_server, "_load_scan_for_response", return_value=scan):
                client = api_server.app.test_client()
                missing = client.get("/api/scan/local/attack-paths")
                invalid = client.get(
                    "/api/scan/local/attack-paths",
                    headers={"X-API-KEY": "not-valid"},
                )
                valid = client.get(
                    "/api/scan/local/attack-paths",
                    headers={"X-API-KEY": "acme_corp_key_999"},
                )
        self.assertEqual(
            (missing.status_code, invalid.status_code, valid.status_code),
            (401, 401, 200),
        )

    def test_socket_progress_requires_authentication_and_is_tenant_scoped(self):
        server = api_server.socketio.server
        # Flask-SocketIO's test client replaces these global callbacks.
        self.addCleanup(setattr, server, "_send_packet", server._send_packet)
        self.addCleanup(setattr, server, "_send_eio_packet", server._send_eio_packet)
        self.addCleanup(setattr, server, "async_handlers", server.async_handlers)
        self.addCleanup(
            setattr,
            server.eio,
            "async_handlers",
            server.eio.async_handlers,
        )
        with patch.dict(os.environ, {
            "secprobe_ENTERPRISE_AUTH": "true",
            "secprobe_API_KEYS": "tenant-a-key,tenant-b-key",
        }):
            with patch.dict("scanner.security.enterprise_auth.API_KEYS", {
                "tenant-a-key": {"role": "scanner", "tenant_id": "tenant-a", "org": "A"},
                "tenant-b-key": {"role": "scanner", "tenant_id": "tenant-b", "org": "B"},
            }):
                unauthenticated = api_server.socketio.test_client(api_server.app)
                tenant_a = api_server.socketio.test_client(
                    api_server.app,
                    auth={"api_key": "tenant-a-key"},
                )
                self.addCleanup(
                    lambda client=tenant_a: client.disconnect()
                    if client.is_connected()
                    else None
                )
                tenant_b = api_server.socketio.test_client(
                    api_server.app,
                    auth={"api_key": "tenant-b-key"},
                )
                self.addCleanup(
                    lambda client=tenant_b: client.disconnect()
                    if client.is_connected()
                    else None
                )
                self.assertFalse(unauthenticated.is_connected())
                self.assertTrue(tenant_a.is_connected())
                self.assertTrue(tenant_b.is_connected())
                scan = {"tenant_id": "tenant-b", "events": []}
                with (
                    patch.object(api_server.state_mgr, "get_scan_state", return_value=scan),
                    patch.object(api_server, "_get_scan_state", return_value=scan),
                    patch.object(api_server, "_update_scan_state"),
                ):
                    api_server.emit_progress(
                        "tenant-b-scan",
                        "request URL " + "https://user:pass@" + "internal.example/path",
                        "info",
                    )
                events_a = tenant_a.get_received()
                events_b = tenant_b.get_received()
                self.assertFalse(any(event["name"] == "scan_progress" for event in events_a))
                progress = [event for event in events_b if event["name"] == "scan_progress"]
                self.assertEqual(len(progress), 1)
                message = progress[0]["args"][0]["message"]
                self.assertNotIn("user:pass", message)
                self.assertIn("REDACTED@internal.example", message)
                tenant_a.disconnect()
                tenant_b.disconnect()

    def test_gate_passes_when_thresholds_are_not_met(self):
        backend = _backend({
            "status": "completed",
            "canonical_findings": [{"title": "Low", "severity": "low"}],
            "risk_assessment": {"security_score": 91, "overall_risk": "LOW"},
        })
        output = tempfile.SpooledTemporaryFile(mode="w+t")
        with patch("cli.commands._load_backend", return_value=backend):
            with patch("sys.stdout", output):
                result = _gate(argparse.Namespace(
                    scan_id="scan-1",
                    fail_on=["high"],
                    min_security_score=80,
                    json=False,
                ))
        self.assertEqual(result, 0)
        output.seek(0)
        self.assertIn("Security Gate: PASS", output.read())

    def test_gate_fails_on_severity_and_score_using_risk_engine_values(self):
        backend = _backend({
            "status": "completed",
            "canonical_findings": [{
                "title": "Critical issue",
                "severity": "critical",
                "risk_score": 95,
                "url": "https://example.test/",
            }],
            "risk_assessment": {"security_score": 20, "overall_risk": "CRITICAL"},
        })
        with patch("cli.commands._load_backend", return_value=backend):
            result = _gate(argparse.Namespace(
                scan_id="scan-1",
                fail_on=["high"],
                min_security_score=80,
                json=True,
            ))
        self.assertEqual(result, 1)

    def test_gate_reports_incomplete_scan_as_infrastructure_failure(self):
        backend = _backend({"status": "running"})
        with patch("cli.commands._load_backend", return_value=backend):
            result = _gate(argparse.Namespace(
                scan_id="scan-1",
                fail_on=None,
                min_security_score=None,
                json=False,
            ))
        self.assertEqual(result, 3)

    def test_gate_rejects_out_of_range_score_as_configuration_error(self):
        backend = _backend({"status": "completed"})
        with patch("cli.commands._load_backend", return_value=backend):
            with self.assertRaisesRegex(CliError, "between 0 and 100"):
                _gate(argparse.Namespace(
                    scan_id="scan-1",
                    fail_on=None,
                    min_security_score=101,
                    json=False,
                ))

    def test_cli_parser_accepts_gate_and_machine_report_formats(self):
        args = build_parser().parse_args([
            "gate", "scan-1", "--fail-on", "high", "--min-security-score", "80", "--json"
        ])
        self.assertEqual(args.fail_on, ["high"])
        self.assertTrue(args.json)
        report = build_parser().parse_args(["report", "scan-1", "--format", "sarif"])
        self.assertEqual(report.format, "sarif")

    def test_cli_maps_expected_and_unexpected_errors_to_stable_exit_codes(self):
        with patch("cli.__main__.run_command", side_effect=CliError("bad configuration")):
            self.assertEqual(main(["gate", "scan-1"]), 2)
        with patch("cli.__main__.run_command", side_effect=RuntimeError("scanner crashed")):
            self.assertEqual(main(["gate", "scan-1"]), 3)

    def test_cli_generates_sarif_from_stored_scan_findings(self):
        backend = _backend({
            "status": "completed",
            "canonical_findings": [{"type": "xss", "severity": "HIGH", "url": "https://example.test"}],
        })
        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "result.sarif"
            args = argparse.Namespace(scan_id="scan-1", format="sarif", output=str(output_path))
            with patch("cli.commands._load_backend", return_value=backend):
                result = _report(args)
            self.assertEqual(result, 0)
            self.assertEqual(json.loads(output_path.read_text(encoding="utf-8"))["version"], "2.1.0")


if __name__ == "__main__":
    unittest.main()
