from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
BACKEND_ROOT = PROJECT_ROOT / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from scanner.core.models import Finding, ScanConfig
from scanner.storage.repository import StorageRepository
from scanner.utils.cvss_calculator import calculate_cvss, score_cvss_v31
from scanner.utils.deduplication import (
    finding_fingerprint,
    normalize_and_deduplicate_findings,
)
from scanner.utils.finding_status import (
    normalize_finding_status,
    summarize_finding_statuses,
)
from scanner.utils.severity import severity_from_cvss


def finding(**overrides):
    result = {
        "type": "ssrf",
        "url": "https://example.com/login?url=target",
        "method": "GET",
        "param": "url",
        "evidence": "The scanner confirmed an outbound request.",
        "payload": "https://callback.invalid/probe",
        "severity": "high",
        "cvss_score": 8.1,
        "confidence": 80,
        "references": ["https://example.invalid/advisory"],
    }
    result.update(overrides)
    return result


class FindingNormalizationTests(unittest.TestCase):
    def test_validation_statuses_are_conservative_and_count_review_separately(self):
        findings = [
            {"validation_status": "CONFIRMED"},
            {"finding_status": "potential"},
            {"finding_status": "observation"},
            {"finding_status": "false_positive"},
            {},
        ]

        self.assertEqual(
            [normalize_finding_status(item) for item in findings],
            ["confirmed", "suspected", "observation", "rejected", "requires_review"],
        )
        self.assertEqual(
            summarize_finding_statuses(findings),
            {
                "confirmed": 1,
                "suspected": 1,
                "observation": 1,
                "rejected": 1,
                "requires_review": 1,
                "review_required": 2,
            },
        )

    def test_cvss_v31_matches_independent_reference_vectors_and_rejects_invalid(self):
        self.assertEqual(
            score_cvss_v31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            9.8,
        )
        self.assertEqual(
            score_cvss_v31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
            7.5,
        )
        self.assertEqual(
            score_cvss_v31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"),
            10.0,
        )
        self.assertEqual(
            score_cvss_v31("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N"),
            5.4,
        )
        self.assertEqual(
            score_cvss_v31("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L"),
            3.8,
        )
        self.assertIsNone(score_cvss_v31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H"))
        self.assertIsNone(
            score_cvss_v31(
                "CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
            )
        )
        self.assertIsNone(
            score_cvss_v31(
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/EXTRA"
            )
        )
        self.assertIsNone(
            score_cvss_v31(
                "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CVSS:3.1"
            )
        )

    def test_cvss_severity_bands_and_explicit_severity_without_cvss(self):
        for score, expected in (
            (9.0, "critical"),
            (7.0, "high"),
            (4.0, "medium"),
            (0.1, "low"),
            (0.0, "informational"),
            (None, "not_assessed"),
            (10.1, "not_assessed"),
        ):
            with self.subTest(score=score):
                self.assertEqual(severity_from_cvss(score), expected)

        explicit = Finding.from_legacy({
            "type": "unmapped-observation",
            "severity": "high",
            "cvss_score": None,
        })
        self.assertEqual(explicit.severity, "high")

    def test_same_finding_has_same_fingerprint(self):
        self.assertEqual(
            finding_fingerprint(finding()),
            finding_fingerprint(finding(scan_id="another-scan", timestamp="later")),
        )

    def test_url_case_default_port_slash_and_tracking_parameters_normalize(self):
        first = finding(
            url="HTTPS://EXAMPLE.COM:443/login/?url=first&utm_source=mail"
        )
        second = finding(
            url="https://example.com/login?utm_campaign=test&url=second"
        )
        self.assertEqual(finding_fingerprint(first), finding_fingerprint(second))

    def test_same_vulnerability_on_different_endpoints_stays_separate(self):
        findings = normalize_and_deduplicate_findings([
            finding(url="https://example.com/Login.asp?RetURL=x", param="RetURL"),
            finding(url="https://example.com/Register.asp?RetURL=x", param="RetURL"),
        ])
        self.assertEqual(len(findings), 2)

    def test_host_and_method_are_part_of_identity(self):
        findings = normalize_and_deduplicate_findings([
            finding(url="https://example.com/login?url=x", method="GET"),
            finding(url="https://other.example.com/login?url=x", method="GET"),
            finding(url="https://example.com/login?url=x", method="POST"),
        ])
        self.assertEqual(len(findings), 3)

    def test_same_vulnerability_with_different_parameters_stays_separate(self):
        findings = normalize_and_deduplicate_findings([
            finding(param="username"),
            finding(param="id"),
        ])
        self.assertEqual(len(findings), 2)

    def test_two_scanner_engines_merge_and_keep_source_engines(self):
        findings = normalize_and_deduplicate_findings([
            finding(source_engine="secprobe", evidence="SecProbe A evidence"),
            finding(source_engine="nuclei", evidence="Nuclei evidence"),
        ])
        self.assertEqual(len(findings), 1)
        self.assertEqual(set(findings[0]["source_engines"]), {"secprobe", "nuclei"})
        self.assertEqual(findings[0]["occurrence_count"], 1)
        self.assertEqual(len(findings[0]["occurrences"]), 1)
        self.assertEqual(
            set(findings[0]["occurrences"][0]["supporting_evidence"]),
            {"SecProbe A evidence", "Nuclei evidence"},
        )

    def test_missing_hsts_is_host_grouped_across_paths_and_module_aliases(self):
        findings = normalize_and_deduplicate_findings([
            finding(
                type="crypto-missing-hsts",
                url=f"https://example.com/page-{index}",
                param="Strict-Transport-Security",
                source_engine="secprobe",
                evidence=f"Crypto check on page {index}",
            )
            for index in range(1, 14)
        ] + [
            finding(
                type="header-hsts-missing",
                url="https://example.com/page-1",
                param="Strict-Transport-Security",
                source_engine="header-scanner",
                evidence="Header check on page 1",
            )
        ])

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["type"], "crypto-missing-hsts")
        self.assertEqual(findings[0]["occurrence_count"], 13)
        self.assertEqual(len(findings[0]["affected_urls"]), 13)
        self.assertEqual(len(findings[0]["occurrences"]), 13)
        self.assertEqual(
            set(findings[0]["source_engines"]),
            {"secprobe", "header-scanner"},
        )

    def test_different_vulnerability_types_stay_separate(self):
        findings = normalize_and_deduplicate_findings([
            finding(type="ssrf"),
            finding(type="sqli"),
        ])
        self.assertEqual(len(findings), 2)

    def test_separator_aliases_normalize_without_aliasing_other_types(self):
        findings = normalize_and_deduplicate_findings([
            finding(type="crypto-http-form-submission"),
            finding(type="crypto_http_form_submission"),
        ])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["type"], "crypto-http-form-submission")

    def test_repeated_crypto_form_finding_merges_but_login_and_register_ssrf_do_not(self):
        crypto_findings = normalize_and_deduplicate_findings([
            finding(
                type="crypto-http-form-submission",
                url="http://example.com/Register.asp",
                method="POST",
                param="form-action",
                evidence="Form submits over HTTP.",
            ),
            finding(
                type="crypto_http_form_submission",
                url="HTTP://EXAMPLE.COM:80/Register.asp/?utm_source=crawler",
                method="post",
                param="form-action",
                evidence="The form action sends credentials without TLS.",
            ),
            finding(
                type="crypto-http-form-submission",
                url="http://example.com/Register.asp?gclid=tracking",
                method="POST",
                param="form-action",
                evidence="Repeated detection with additional response context.",
            ),
        ])
        ssrf_findings = normalize_and_deduplicate_findings([
            finding(url="https://example.com/Login.asp?RetURL=x", param="RetURL"),
            finding(url="https://example.com/Register.asp?RetURL=x", param="RetURL"),
        ])
        self.assertEqual(len(crypto_findings), 1)
        self.assertEqual(crypto_findings[0]["occurrence_count"], 3)
        self.assertEqual(len(ssrf_findings), 2)

    def test_duplicate_evidence_is_stored_once(self):
        findings = normalize_and_deduplicate_findings([
            finding(finding_id="first", scan_id="scan-1", timestamp="1"),
            finding(finding_id="second", scan_id="scan-1", timestamp="2"),
        ])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["occurrence_count"], 1)
        self.assertEqual(len(findings[0]["occurrences"]), 1)

    def test_different_evidence_is_retained_as_multiple_occurrences(self):
        findings = normalize_and_deduplicate_findings([
            finding(evidence="First response confirmed the issue."),
            finding(evidence="Second response confirmed the issue.", payload="alternate"),
        ])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["occurrence_count"], 2)
        self.assertEqual(
            {entry["evidence"] for entry in findings[0]["occurrences"]},
            {
                "First response confirmed the issue.",
                "Second response confirmed the issue.",
            },
        )

    def test_highest_severity_confidence_and_valid_cvss_are_preserved(self):
        findings = normalize_and_deduplicate_findings([
            finding(severity="high", cvss_score=8.1, confidence=80),
            finding(severity="critical", cvss_score=9.8, confidence=96, evidence="second"),
            finding(severity="medium", cvss_score=99, confidence=60, evidence="third"),
        ])
        self.assertEqual(findings[0]["severity"], "critical")
        self.assertEqual(findings[0]["cvss_score"], 9.8)
        self.assertEqual(findings[0]["confidence"], 96)

    def test_missing_cvss_remains_unassessed_and_does_not_change_severity(self):
        normalized = normalize_and_deduplicate_findings([
            finding(cvss_score=None, severity=None, confidence=95)
        ])[0]
        canonical = Finding.from_legacy(normalized, scan_id="scan")
        self.assertIsNone(canonical.cvss_score)
        self.assertEqual(canonical.cvss_vector, "")
        self.assertEqual(canonical.severity, "not_assessed")

    def test_mismatched_cvss_score_does_not_keep_a_conflicting_vector(self):
        finding_data = finding(
            cvss_score=8.8,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            severity=None,
            confidence=20,
        )
        canonical = Finding.from_legacy(finding_data, scan_id="scan")
        self.assertIsNone(canonical.cvss_score)
        self.assertEqual(canonical.cvss_vector, "")
        self.assertEqual(canonical.severity, "not_assessed")

    def test_valid_cvss_v31_vector_supplies_a_missing_score(self):
        canonical = Finding.from_legacy({
            "type": "remote-code-execution",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "severity": "critical",
        })
        self.assertEqual(canonical.cvss_score, 9.8)
        self.assertTrue(canonical.cvss_vector)

    def test_valid_cvss_vector_overrides_a_conflicting_explicit_severity(self):
        canonical = Finding.from_legacy({
            "type": "remote-code-execution",
            "severity": "low",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        })

        self.assertEqual(canonical.cvss_score, 9.8)
        self.assertEqual(canonical.severity, "critical")

    def test_calculated_cvss_is_vector_consistent_and_confidence_independent(self):
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        low_confidence = calculate_cvss("sqli", confidence=20, vector=vector)
        high_confidence = calculate_cvss("sqli", confidence=100, vector=vector)
        self.assertEqual(low_confidence["score"], 9.8)
        self.assertEqual(low_confidence, high_confidence)

    def test_unknown_cvss_type_has_no_generic_score_or_vector(self):
        cvss = calculate_cvss("unmapped-vulnerability", confidence=100)
        self.assertIsNone(cvss["score"])
        self.assertEqual(cvss["vector"], "")
        self.assertEqual(cvss["severity"], "NOT_ASSESSED")

    def test_deterministic_rule_mapping_is_limited_to_supported_facts(self):
        versioned = Finding.from_legacy({
            "type": "header-info-disclosure-versioned",
            "param": "Server",
            "evidence": "Server: Apache/2.4.51",
        })
        generic = Finding.from_legacy({
            "type": "header-info-disclosure-generic",
            "param": "Server",
            "evidence": "Server: nginx; no version pattern detected",
        })
        missing_header = Finding.from_legacy({
            "type": "header-missing",
            "param": "Content-Security-Policy",
            "evidence": "HTTP 200 response omitted Content-Security-Policy.",
        })
        unknown_rule = Finding.from_legacy({
            "type": "unmapped-observation",
            "evidence": "No authoritative severity metadata.",
        })

        self.assertIsNone(versioned.cvss_score)
        self.assertEqual(versioned.severity, "not_assessed")
        self.assertEqual(versioned.cvss_assessment_status, "not_assessed")
        self.assertIsNone(generic.cvss_score)
        self.assertEqual(generic.severity, "not_assessed")
        self.assertIsNone(missing_header.cvss_score)
        self.assertEqual(missing_header.severity, "not_assessed")
        self.assertEqual(missing_header.cvss_vector, "")
        self.assertIn("missing header alone", missing_header.cvss_assessment_reason)
        self.assertIsNone(unknown_rule.cvss_score)
        self.assertEqual(unknown_rule.severity, "not_assessed")

    def test_cvss_assessment_status_distinguishes_vector_score_and_missing_data(self):
        vector_assessed = Finding.from_legacy({
            "type": "sqli",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        })
        historical_score = Finding.from_legacy({
            "type": "sqli",
            "cvss_score": 9.8,
        })

        self.assertEqual(vector_assessed.cvss_assessment_status, "assessed")
        self.assertEqual(historical_score.cvss_assessment_status, "score_only")
        self.assertIn(
            "without a validated CVSS vector",
            historical_score.cvss_assessment_reason,
        )

    def test_obsolete_xss_protection_absence_is_removed_during_normalization(self):
        normalized = normalize_and_deduplicate_findings([
            finding(
                type="header-missing",
                param="X-XSS-Protection",
                severity=None,
                cvss_score=None,
            ),
            finding(
                type="header-missing",
                param="Content-Security-Policy",
                severity=None,
                cvss_score=None,
            ),
        ])

        self.assertEqual(len(normalized), 1)
        self.assertEqual(normalized[0]["param"], "Content-Security-Policy")

    def test_unique_references_are_merged(self):
        findings = normalize_and_deduplicate_findings([
            finding(references=["https://example.invalid/one"]),
            finding(
                references=[
                    "https://example.invalid/one",
                    "https://example.invalid/two",
                ],
                evidence="second",
            ),
        ])
        self.assertEqual(
            findings[0]["references"],
            ["https://example.invalid/one", "https://example.invalid/two"],
        )

    def test_deduplication_merges_source_metadata_and_assessment_fields(self):
        first = finding(
            severity="low",
            cvss_score=3.1,
            cvss_vector="",
            metadata={"source_rule": "legacy-rule"},
            evidence="First observation",
        )
        second = finding(
            severity="high",
            cvss_score=7.5,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            source_engine="nuclei",
            metadata={"template_id": "http/example.yaml"},
            evidence="Second observation",
        )

        normalized = normalize_and_deduplicate_findings([first, second])[0]

        self.assertEqual(normalized["severity"], "high")
        self.assertEqual(normalized["cvss_score"], 7.5)
        self.assertEqual(
            normalized["cvss_vector"],
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        )
        self.assertEqual(normalized["source_engines"], ["secprobe-a", "nuclei"])
        self.assertEqual(
            normalized["metadata"],
            {
                "source_rule": "legacy-rule",
                "template_id": "http/example.yaml",
            },
        )

    def test_sast_lines_are_distinct_and_same_line_engines_merge(self):
        first = finding(
            type="rule-123",
            url="",
            source_engine="sast",
            file="src/app.py",
            line=12,
            parameter_location="unknown",
        )
        same_line_other_engine = {
            **first,
            "source_engine": "another-sast-adapter",
            "evidence": "Additional evidence",
        }
        other_line = {**first, "line": 14, "evidence": "Different line"}
        normalized = normalize_and_deduplicate_findings(
            [first, same_line_other_engine, other_line],
            target_url="https://github.com/org/project",
            source_root="C:\\temp\\checkout",
            discovery_method="sast",
        )
        self.assertEqual(len(normalized), 2)

    def test_legacy_findings_without_fingerprint_still_parse_and_persist(self):
        legacy = Finding.from_legacy(
            {
                "type": "xss",
                "url": "https://example.com/search?q=term",
                "param": "q",
                "evidence": "legacy evidence",
            },
            scan_id="legacy-scan",
        )
        self.assertFalse(legacy.fingerprint)
        self.assertEqual(legacy.source_engine, "secprobe-a")
        self.assertEqual(legacy.occurrence_count, 1)
        with tempfile.TemporaryDirectory() as directory:
            with StorageRepository(str(Path(directory) / "findings.sqlite3")) as repository:
                repository.create_scan(ScanConfig(
                    scan_id="legacy-scan",
                    target_base_url="https://example.com",
                ))
                repository.save_finding(legacy)
                stored = repository.get_finding(legacy.finding_id)
                self.assertEqual(stored["finding_id"], legacy.finding_id)
                self.assertEqual(stored["occurrence_count"], 1)
                self.assertIsNone(stored["cvss_score"])

    def test_fingerprint_backed_finding_ids_are_unique_per_scan(self):
        grouped = normalize_and_deduplicate_findings([finding()])[0]
        first = Finding.from_legacy(grouped, scan_id="scan-1")
        second = Finding.from_legacy(grouped, scan_id="scan-2")
        self.assertEqual(first.fingerprint, second.fingerprint)
        self.assertNotEqual(first.finding_id, second.finding_id)

    def test_normalized_occurrences_round_trip_through_storage(self):
        grouped = normalize_and_deduplicate_findings([
            finding(evidence="evidence-one"),
            finding(evidence="evidence-two", payload="alternate"),
        ])[0]
        canonical = Finding.from_legacy(grouped, scan_id="scan-1")
        with tempfile.TemporaryDirectory() as directory:
            with StorageRepository(str(Path(directory) / "findings.sqlite3")) as repository:
                repository.create_scan(ScanConfig(
                    scan_id="scan-1",
                    target_base_url="https://example.com",
                ))
                repository.save_finding(canonical)
                stored = repository.get_finding(canonical.finding_id)
                self.assertEqual(stored["fingerprint"], grouped["fingerprint"])
                self.assertEqual(stored["occurrence_count"], 2)
                self.assertEqual(len(stored["occurrences"]), 2)

    def test_assessment_metadata_round_trips_through_storage(self):
        raw = {
            "type": "sqli",
            "title": "SQL Injection",
            "url": "https://example.com/items",
            "method": "GET",
            "param": "id",
            "severity": "critical",
            "cvss_score": 9.8,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "cwe": "CWE-89",
            "owasp_category": "A03:2021 Injection",
            "confidence": 96,
            "references": ["https://example.invalid/advisory"],
            "cve_id": "CVE-2024-12345",
            "source_engine": "nuclei",
            "source_engines": ["nuclei", "secprobe"],
            "metadata": {"template_id": "sql/injection.yaml"},
        }
        canonical = Finding.from_legacy(raw, scan_id="scan-1")
        with tempfile.TemporaryDirectory() as directory:
            with StorageRepository(str(Path(directory) / "findings.sqlite3")) as repository:
                repository.create_scan(ScanConfig(
                    scan_id="scan-1",
                    target_base_url="https://example.com",
                ))
                repository.save_finding(canonical)
                stored = repository.get_finding(canonical.finding_id)

        self.assertEqual(stored["severity"], "critical")
        self.assertEqual(stored["cvss_score"], 9.8)
        self.assertEqual(stored["cvss_vector"], raw["cvss_vector"])
        self.assertEqual(stored["cwe"], "CWE-89")
        self.assertEqual(stored["owasp_category"], "A03:2021 Injection")
        self.assertEqual(stored["confidence"], 96)
        self.assertEqual(stored["source_engines"], ["nuclei", "secprobe"])
        self.assertEqual(
            stored["metadata"],
            {
                **raw["metadata"],
                "cve_id": raw["cve_id"],
            },
        )


if __name__ == "__main__":
    unittest.main()
