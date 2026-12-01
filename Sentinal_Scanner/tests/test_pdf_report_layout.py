from __future__ import annotations

import sys
import re
import tempfile
import unittest
from importlib import import_module
from pathlib import Path
from unittest.mock import patch

from reportlab.lib.units import inch
from reportlab.platypus import Paragraph


BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

pdf_generator = import_module("scanner.reporting.pdf_generator")
sast_pdf_generator = import_module("scanner.reporting.pdf_generator_sast_patch")
url_telemetry_module = import_module("scanner.core.url_telemetry")


class PdfReportLayoutTests(unittest.TestCase):
    def test_findings_flow_without_forced_page_breaks_between_details(self):
        captured = {}

        class CaptureDocument:
            def __init__(self, *args, **kwargs):
                pass

            def build(self, story, **kwargs):
                captured["story"] = story

        findings = [
            {
                "type": "header-missing",
                "title": "First synthetic finding",
                "severity": "low",
                "url": "https://example.test/first",
            },
            {
                "type": "header-missing",
                "title": "Second synthetic finding",
                "severity": "low",
                "url": "https://example.test/second",
            },
        ]
        with patch.object(pdf_generator, "SimpleDocTemplate", CaptureDocument):
            pdf_generator.generate_pdf_report(
                "https://example.test",
                ["https://example.test/"],
                [],
                findings,
                "unused.pdf",
            )

        story = captured["story"]
        first_detail = max(
            index
            for index, flowable in enumerate(story)
            if isinstance(flowable, Paragraph) and "First synthetic finding" in flowable.text
        )
        second_detail = max(
            index
            for index, flowable in enumerate(story)
            if isinstance(flowable, Paragraph) and "Second synthetic finding" in flowable.text
        )
        self.assertLess(first_detail, second_detail)
        self.assertFalse(any(
            isinstance(flowable, pdf_generator.PageBreak)
            for flowable in story[first_detail + 1:second_detail]
        ))
        self.assertTrue(any(
            isinstance(flowable, pdf_generator.CondPageBreak)
            for flowable in story[first_detail + 1:second_detail]
        ))

    def test_compliance_statuses_are_rendered_as_readable_labels(self):
        captured = {}
        original_table = pdf_generator.Table

        def capture_table(data, *args, **kwargs):
            if data and isinstance(data[0][0], Paragraph) and data[0][0].text == "<b>Framework / Control</b>":
                captured["status"] = data[1][1].text
                captured["widths"] = kwargs["colWidths"]
            return original_table(data, *args, **kwargs)

        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "compliance-status.pdf"
            with patch.object(pdf_generator, "Table", side_effect=capture_table):
                pdf_generator.generate_pdf_report(
                    "https://example.test",
                    [],
                    [],
                    [],
                    str(output_path),
                    compliance_report={
                        "frameworks": [{
                            "name": "Synthetic framework",
                            "controls": [{
                                "control_id": "TEST-1",
                                "status": "POTENTIAL_CONTROL_GAP",
                                "affected_findings": [],
                            }],
                        }],
                    },
                )
            self.assertTrue(output_path.is_file())

        self.assertEqual(captured["status"], "Potential Control Gap")
        self.assertAlmostEqual(sum(captured["widths"]), 6.5 * inch)

    def test_summary_section_headings_are_not_orphaned_at_page_bottom(self):
        captured = {}

        class CaptureDocument:
            def __init__(self, *args, **kwargs):
                pass

            def build(self, story, **kwargs):
                captured["story"] = story

        with patch.object(pdf_generator, "SimpleDocTemplate", CaptureDocument):
            pdf_generator.generate_pdf_report(
                "https://example.test",
                ["https://example.test/"],
                [],
                [{
                    "type": "header-missing",
                    "title": "Synthetic finding",
                    "severity": "low",
                    "url": "https://example.test/",
                }],
                "unused.pdf",
            )

        story = captured["story"]
        for heading in ("<b>Validation Status Distribution</b>", "<b>Findings Summary</b>"):
            index = next(
                index
                for index, flowable in enumerate(story)
                if isinstance(flowable, Paragraph) and flowable.text == heading
            )
            self.assertIsInstance(story[index - 1], pdf_generator.CondPageBreak)

    def test_sentinal_appendix_follows_Sentinal_core_sections_and_findings(self):
        captured = {}

        class CaptureDocument:
            def __init__(self, *args, **kwargs):
                pass

            def build(self, story, **kwargs):
                captured["story"] = story

        with patch.object(pdf_generator, "SimpleDocTemplate", CaptureDocument):
            pdf_generator.generate_pdf_report(
                "https://example.test",
                ["https://example.test/"],
                [],
                [{
                    "type": "header-missing",
                    "title": "Test finding",
                    "severity": "low",
                    "url": "https://example.test/",
                }],
                "unused.pdf",
            )

        paragraphs = [
            flowable.text
            for flowable in captured["story"]
            if isinstance(flowable, Paragraph)
        ]
        ordered_sections = [
            "Methodology &amp; Scope",
            "Potential Attack Scenarios",
            "Confidence Calculation Methodology",
            "<b>Table of Contents</b>",
            "Test finding (/)",
            "Sentinal Scan Data Appendix",
            "Disclaimer",
        ]
        positions = [paragraphs.index(section) for section in ordered_sections]
        self.assertEqual(positions, sorted(positions))

    def test_long_http_evidence_lines_are_wrapped_to_page_width(self):
        captured = {}
        original_preformatted = pdf_generator.Preformatted

        def capture_preformatted(text, style, *args, **kwargs):
            flowable = original_preformatted(text, style, *args, **kwargs)
            captured["max_line_length"] = kwargs.get("maxLineLength")
            captured["lines"] = flowable.lines
            return flowable

        with tempfile.TemporaryDirectory() as directory:
            with patch.object(pdf_generator, "Preformatted", side_effect=capture_preformatted):
                pdf_generator.generate_pdf_report(
                    "https://example.test",
                    ["https://example.test/"],
                    [],
                    [{
                        "type": "header-missing",
                        "title": "Long evidence",
                        "severity": "low",
                        "url": "https://example.test/",
                        "evidence": "X" * 200,
                    }],
                    str(Path(directory) / "wrapped-evidence.pdf"),
                )

        self.assertEqual(captured["max_line_length"], 90)
        self.assertLessEqual(max(map(len, captured["lines"])), 90)

    def test_pdf_redacts_personal_data_from_finding_evidence(self):
        paragraphs = []
        original_paragraph = pdf_generator.Paragraph

        def capture_paragraph(text, *args, **kwargs):
            if isinstance(text, str):
                paragraphs.append(text)
            return original_paragraph(text, *args, **kwargs)

        private_values = (
            "alice.person@example.test",
            "415-555-0132",
            "123-45-6789",
            "4111111111111111",
            "secret-password",
        )
        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "redacted-finding.pdf"
            with patch.object(pdf_generator, "Paragraph", side_effect=capture_paragraph):
                pdf_generator.generate_pdf_report(
                    "https://example.test",
                    ["https://example.test/"],
                    [],
                    [{
                        "type": "sensitive-data-exposure",
                        "title": "Potential sensitive data",
                        "severity": "medium",
                        "evidence": (
                            "email alice.person@example.test; phone 415-555-0132; "
                            "SSN 123-45-6789; card 4111111111111111"
                        ),
                        "payload": "password=secret-password",
                    }],
                    str(output_path),
                )
            self.assertTrue(output_path.is_file())

        report_text = "\n".join(paragraphs)
        for private_value in private_values:
            with self.subTest(value=private_value):
                self.assertNotIn(private_value, report_text)
        self.assertIn("[REDACTED]", report_text)

    def test_owasp_coverage_is_derived_from_findings_and_module_execution(self):
        clean_metrics = {
            name: {"execution_count": 1, "findings_generated": 0, "errors": 0}
            for name in pdf_generator.OWASP_CHECK_MODULES["A03"]
        }

        self.assertEqual(
            pdf_generator._owasp_coverage_status("A01", [], {}),
            "Not Tested",
        )
        self.assertEqual(
            pdf_generator._owasp_coverage_status(
                "A03",
                [],
                {"SQLiScanner": {"execution_count": 1}},
            ),
            "Partial",
        )
        self.assertEqual(
            pdf_generator._owasp_coverage_status("A03", [], clean_metrics),
            "Tested — No Findings Detected",
        )
        self.assertEqual(
            pdf_generator._owasp_coverage_status(
                "A03",
                [],
                {
                    name: {"execution_count": 1, "errors": 1}
                    for name in pdf_generator.OWASP_CHECK_MODULES["A03"]
                },
            ),
            "Partial",
        )
        self.assertEqual(
            pdf_generator._owasp_coverage_status(
                "A03",
                [{"type": "sqli", "finding_status": "confirmed"}],
                {},
                ("sqli", "xss"),
            ),
            "Findings Detected",
        )
        self.assertEqual(
            pdf_generator._owasp_coverage_status(
                "A03",
                [{"type": "ssti", "finding_status": "potential"}],
                {},
                ("ssti",),
            ),
            "Requires Review",
        )

    def test_report_escape_preserves_zero_values(self):
        self.assertEqual(pdf_generator._esc(0), "0")
        self.assertEqual(pdf_generator._esc(0.0), "0.0")
        self.assertEqual(pdf_generator._esc(None), "N/A")

    def test_unverified_critical_finding_requires_review_instead_of_confirmed_risk(self):
        paragraphs = []
        original_paragraph = pdf_generator.Paragraph

        def capture_paragraph(text, *args, **kwargs):
            paragraphs.append(str(text))
            return original_paragraph(text, *args, **kwargs)

        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "review-required.pdf"
            with patch.object(pdf_generator, "Paragraph", side_effect=capture_paragraph):
                pdf_generator.generate_pdf_report(
                    "https://example.test",
                    [],
                    [],
                    [{
                        "type": "ssti",
                        "severity": "CRITICAL",
                        "evidence": "Redacted evaluation output",
                    }],
                    str(output_path),
                )

        report_text = "\n".join(paragraphs)
        self.assertIn("Manual Review Required", report_text)
        self.assertNotIn("Critical Risk Identified", report_text)

    def test_confidence_methodology_avoids_extra_interpretation_table(self):
        interpretation_tables = []
        original_table = pdf_generator.Table

        def capture_table(data, *args, **kwargs):
            if data and data[0] == ["Interpretation", "Meaning"]:
                interpretation_tables.append(data)
            return original_table(data, *args, **kwargs)

        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "confidence-layout.pdf"
            with patch.object(pdf_generator, "Table", side_effect=capture_table):
                pdf_generator.generate_pdf_report(
                    "https://example.test",
                    [],
                    [],
                    [],
                    str(output_path),
                )
            self.assertTrue(output_path.is_file())

        self.assertEqual(interpretation_tables, [])

    def test_pdf_reports_shared_url_outcome_telemetry_and_definitions(self):
        telemetry = url_telemetry_module.URLTelemetry()
        telemetry.discovered("https://example.test/items?token=private")
        telemetry.discovered("https://example.test/login")
        telemetry.attempted("https://example.test/items")
        telemetry.navigated("https://example.test/items")
        telemetry.tested("https://example.test/items")
        telemetry.failed("https://example.test/items", "module_error")
        telemetry.skipped("https://example.test/login", "safe_mode_forms_disabled")
        snapshot = telemetry.snapshot()
        captured = {}
        original_table = pdf_generator.Table

        def capture_table(data, *args, **kwargs):
            if data and data[0] == ["Outcome", "Count", "Definition"]:
                captured["rows"] = data
            return original_table(data, *args, **kwargs)

        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "url-telemetry.pdf"
            with patch.object(pdf_generator, "Table", side_effect=capture_table):
                pdf_generator.generate_pdf_report(
                    "https://example.test",
                    [],
                    [],
                    [],
                    str(output_path),
                    scan_performance={"url_telemetry": snapshot},
                )
            self.assertTrue(output_path.is_file())

        rows = captured["rows"]
        table_rows = {
            row[0].text: (row[1].text, row[2].text)
            for row in rows[1:]
        }
        self.assertEqual(table_rows["Discovered"], ("2", snapshot["definitions"]["discovered_url_count"]))
        self.assertEqual(
            table_rows["Successfully Tested"],
            ("1", snapshot["definitions"]["successfully_tested_url_count"]),
        )
        self.assertIn("Skip Reasons: safe_mode_forms_disabled", table_rows)
        self.assertIn("Failure Reasons: module_error", table_rows)

    def test_pdf_escapes_untrusted_markup_and_keeps_real_page_breaks(self):
        paragraphs = []
        detail_tables = []
        original_paragraph = pdf_generator.Paragraph
        original_table = pdf_generator.Table

        def capture_paragraph(text, *args, **kwargs):
            if isinstance(text, str):
                paragraphs.append(text)
            return original_paragraph(text, *args, **kwargs)

        def capture_table(data, *args, **kwargs):
            if (
                len(data) == 14
                and isinstance(data[0][0], Paragraph)
                and data[0][0].text == "<b>Affected Parameters</b>"
            ):
                detail_tables.append(data)
            return original_table(data, *args, **kwargs)

        findings = [
            {
                "type": "xss",
                "title": '<script>alert("title")</script>',
                "url": "https://example.test/search?q=%3Cscript%3E",
                "param": "<script>",
                "evidence": "<script>alert('evidence')</script>",
                "payload": "<img src=x onerror=alert(1)>",
                "references": ["https://example.test/<script>"],
                "severity": "critical",
                "cvss_score": 6.1,
                "cvss_assessment_status": "score_only",
                "cvss_assessment_reason": "Numeric score retained without a validated vector.",
                "confidence": 150,
            }
            for _ in range(12)
        ]

        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "synthetic-markup-report.pdf"
            with (
                patch.object(pdf_generator, "Paragraph", side_effect=capture_paragraph),
                patch.object(pdf_generator, "Table", side_effect=capture_table),
            ):
                pdf_generator.generate_pdf_report(
                    "https://example.test/<report>",
                    ["https://example.test/"],
                    [],
                    findings,
                    str(output_path),
                    module_metrics={
                        "XSSScanner": {
                            "execution_count": 1,
                            "findings_generated": 12,
                            "errors": 0,
                        },
                    },
                )

            self.assertTrue(output_path.is_file())
            pdf_data = output_path.read_bytes()
            self.assertGreater(len(pdf_data), 1000)
            self.assertGreaterEqual(len(re.findall(rb"/Type /Page\b", pdf_data)), 3)

        captured_text = "\n".join(paragraphs)
        self.assertNotIn("<script>", captured_text)
        self.assertNotIn("<img", captured_text)
        self.assertIn("&lt;script&gt;", captured_text)
        self.assertIn("CVSS Score:</b> 6.1 (MEDIUM)", captured_text)
        self.assertIn("Numeric score retained without a validated vector.", captured_text)
        self.assertIn("100%", captured_text)
        self.assertIn("does not establish exploitability", captured_text)
        self.assertNotIn("Direct exploitation confirmed", captured_text)
        self.assertNotIn('<font color="#', captured_text)
        self.assertIn("\u2588", captured_text)
        self.assertEqual(detail_tables[0][3][0].text, "<b>Vulnerable URL</b>")

    def test_risk_overview_nested_tables_fit_parent_columns(self):
        captured = {}
        original_table = pdf_generator.Table

        def capture_table(data, *args, **kwargs):
            if data and data[0] == ["Risk Distribution", "Count"]:
                captured["distribution"] = kwargs["colWidths"]
            if (
                data
                and len(data[0]) == 2
                and isinstance(data[0][0], Paragraph)
                and data[0][0].text == "<b>Top Risks</b>"
            ):
                captured["top_risks"] = kwargs["colWidths"]
            return original_table(data, *args, **kwargs)

        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "risk-overview.pdf"
            with patch.object(pdf_generator, "Table", side_effect=capture_table):
                pdf_generator.generate_pdf_report(
                    "https://example.test",
                    ["https://example.test/"],
                    [],
                    [],
                    str(output_path),
                )

        self.assertEqual(captured["distribution"], [1.10 * pdf_generator.inch, 0.45 * pdf_generator.inch])
        self.assertAlmostEqual(sum(captured["distribution"]), 1.55 * pdf_generator.inch)
        self.assertEqual(captured["top_risks"], [2.25 * pdf_generator.inch, 0.95 * pdf_generator.inch])
        self.assertAlmostEqual(sum(captured["top_risks"]), 3.20 * pdf_generator.inch)

    def test_pdf_shows_unassessed_risk_and_cve_coverage_without_fabricating_scores(self):
        captured_paragraphs = []
        captured_cve_tables = []
        captured_detail_tables = []
        captured_risk_overview = []
        captured_finding_risk_tables = []
        captured_glance_risk_rows = []
        original_paragraph = pdf_generator.Paragraph
        original_table = pdf_generator.Table

        def capture_paragraph(text, *args, **kwargs):
            if isinstance(text, str):
                captured_paragraphs.append(text)
            return original_paragraph(text, *args, **kwargs)

        def capture_table(data, *args, **kwargs):
            if data and data[0] == [
                "Finding", "Severity", "CVSS", "Risk", "Level", "Pri.", "Occ.",
            ]:
                captured_finding_risk_tables.append(data)
            if data and data[0] == ["CVE", "CVSS", "EPSS", "KEV", "Priority"]:
                captured_cve_tables.append(data)
            if (
                data
                and isinstance(data[0][0], Paragraph)
                and data[0][0].text == "<b>Affected Parameters</b>"
            ):
                captured_detail_tables.append(data)
            if (
                data
                and len(data[0]) == 3
                and kwargs.get("colWidths")
                == [1.75 * pdf_generator.inch, 1.55 * pdf_generator.inch, 3.2 * pdf_generator.inch]
            ):
                captured_risk_overview.append(data)
            if any(
                row
                and isinstance(row[0], Paragraph)
                and row[0].text == "Risk Score"
                for row in data or []
            ):
                captured_glance_risk_rows.extend(
                    row for row in data
                    if row and isinstance(row[0], Paragraph) and row[0].text == "Risk Score"
                )
            return original_table(data, *args, **kwargs)

        findings = [
            {
                "type": "header-missing",
                "title": "Missing security header",
                "severity": "low",
                "url": "https://example.test/",
                "cvss_score": None,
                "metadata": {"cve_id": "CVE-2021-44228"},
            },
            {
                "type": "server-disclosure",
                "title": "Server version disclosure",
                "severity": "info",
                "url": "https://example.test/status",
                "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-12345"],
            },
            {
                "type": "cors-misconfiguration",
                "title": "Wildcard CORS observed",
                "severity": "unknown",
                "url": "https://example.test/api",
            },
        ]

        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "risk-cve-coverage.pdf"
            with (
                patch.object(pdf_generator, "Paragraph", side_effect=capture_paragraph),
                patch.object(pdf_generator, "Table", side_effect=capture_table),
            ):
                pdf_generator.generate_pdf_report(
                    "https://example.test",
                    ["https://example.test/"],
                    [],
                    findings,
                    str(output_path),
                )
            self.assertTrue(output_path.is_file())

        report_text = "\n".join(captured_paragraphs)
        self.assertIn("Security Score:</b> Not assessed", report_text)
        self.assertIn("Overall Risk:</b> NOT ASSESSED", report_text)
        self.assertIn("CVSS Summary:</b> 0/3 findings", report_text)
        self.assertIn("weighted risk total Not assessed", report_text)
        self.assertIn("risk index Not assessed", report_text)
        self.assertIn("CVE and Nuclei Coverage", report_text)
        self.assertIn("CVE identifiers:</b> 2.", report_text)
        self.assertIn("Highest assigned finding severity:</b> LOW", report_text)
        self.assertEqual(len(captured_risk_overview), 1)
        risk_summary_text = " ".join(
            cell.text
            for cell in captured_risk_overview[0][0]
            if isinstance(cell, Paragraph)
        )
        self.assertIn("Not assessed (0/3 risk-assessed)", risk_summary_text)
        self.assertEqual(captured_glance_risk_rows, [])
        self.assertEqual(len(captured_finding_risk_tables), 1)
        self.assertEqual(captured_finding_risk_tables[0][1][0].text, "Missing security header")
        self.assertEqual(captured_finding_risk_tables[0][1][2].text, "Not assessed")
        self.assertEqual(captured_finding_risk_tables[0][1][3].text, "Not assessed")
        self.assertIn("CVSS", report_text)
        self.assertEqual(len(captured_cve_tables), 1)
        cve_rows = captured_cve_tables[0][1:]
        self.assertEqual(
            {row[0].text for row in cve_rows},
            {"CVE-2021-44228", "CVE-2024-12345"},
        )
        self.assertTrue(all(row[1].text == "—" for row in cve_rows))
        cve_detail_values = [
            row[1].text
            for table in captured_detail_tables
            for row in table
            if row[0].text == "<b>CVE IDs</b>"
        ]
        self.assertEqual(
            cve_detail_values,
            [
                "CVE-2021-44228",
                "CVE-2024-12345",
                "No associated CVE identified",
            ],
        )

    def test_pdf_explicitly_reports_no_cve_ids_when_none_were_identified(self):
        paragraphs = []
        original_paragraph = pdf_generator.Paragraph

        def capture_paragraph(text, *args, **kwargs):
            if isinstance(text, str):
                paragraphs.append(text)
            return original_paragraph(text, *args, **kwargs)

        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "no-cve-coverage.pdf"
            with patch.object(pdf_generator, "Paragraph", side_effect=capture_paragraph):
                pdf_generator.generate_pdf_report(
                    "https://example.test",
                    ["https://example.test/"],
                    [],
                    [{
                        "type": "header-missing",
                        "title": "Missing security header",
                        "severity": "low",
                        "url": "https://example.test/",
                        "cvss_score": None,
                    }],
                    str(output_path),
                    nuclei_summary={"enabled": False, "status": "not_enabled"},
                )
        report_text = "\n".join(paragraphs)
        self.assertIn("CVE and Nuclei Coverage", report_text)
        self.assertIn("Nuclei scan:</b> Not enabled", report_text)
        self.assertIn("CVE identifiers:</b> 0.", report_text)
        self.assertIn("No CVE IDs identified.", report_text)
        self.assertIn("Highest assigned finding severity:</b> LOW", report_text)

    def test_pdf_owasp_matrix_does_not_mark_unexecuted_checks_clean(self):
        captured = {}
        original_table = pdf_generator.Table

        def capture_table(data, *args, **kwargs):
            if data and data[0] == ["Category", "Status", "Findings"]:
                captured["rows"] = data
                captured["repeat_rows"] = kwargs.get("repeatRows")
            return original_table(data, *args, **kwargs)

        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "owasp-coverage.pdf"
            with patch.object(pdf_generator, "Table", side_effect=capture_table):
                pdf_generator.generate_pdf_report(
                    "https://example.test",
                    ["https://example.test/"],
                    [],
                    [{
                        "type": "sqli",
                        "url": "https://example.test/search",
                        "finding_status": "confirmed",
                    }],
                    str(output_path),
                    module_metrics={
                        "SQLiScanner": {
                            "execution_count": 1,
                            "findings_generated": 0,
                            "errors": 0,
                        },
                    },
                )



            self.assertEqual(captured["repeat_rows"], 1)
            rows = {
                row[0].text.split(":", 1)[0]: (row[1].text, row[2].text)
                for row in captured["rows"][1:]
            }
            self.assertEqual(rows["A01"], ("Not Tested", "0"))
            self.assertEqual(rows["A03"], ("Findings Detected", "1"))
            self.assertEqual(rows["A05"], ("Not Tested", "0"))
            a08_label = next(
                row[0].text for row in captured["rows"]
                if isinstance(row[0], Paragraph) and row[0].text.startswith("A08:")
            )
            self.assertEqual(a08_label, "A08: Software &amp; Data Integrity")

    def test_pdf_uses_the_dashboard_sentinal_mark_asset(self):
        logo_path = Path(pdf_generator._logo_path())

        self.assertTrue(logo_path.is_file())
        self.assertEqual(logo_path.name, "sentinal-mark.png")

    def test_pdf_displays_sentinal_brand_for_legacy_engine_alias(self):
        paragraphs = []
        original_paragraph = pdf_generator.Paragraph

        def capture_paragraph(text, *args, **kwargs):
            if isinstance(text, str):
                paragraphs.append(text)
            return original_paragraph(text, *args, **kwargs)

        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "secprobe-branding.pdf"
            with patch.object(pdf_generator, "Paragraph", side_effect=capture_paragraph):
                pdf_generator.generate_pdf_report(
                    "https://example.test",
                    ["https://example.test"],
                    [],
                    [{
                        "type": "ssrf",
                        "url": "https://example.test/login",
                        "source_engine": "SecProbe A",
                        "source_engines": ["SecProbe A", "nuclei"],
                        "occurrences": [{
                            "url": "https://example.test/login",
                            "source_engine": "SecProbe A",
                        }],
                        "evidence": "Confirmed server-side request behavior.",
                    }],
                    str(output_path),
                    scanner_engines=["SecProbe A", "nuclei"],
                )

            self.assertTrue(output_path.is_file())
            pdf_data = output_path.read_bytes()
            self.assertIn(b"/Title (Sentinal X Security Assessment Report)", pdf_data)
            self.assertIn(b"/Author (Sentinal X Security Team)", pdf_data)
            self.assertIn(b"/Creator (Sentinal X)", pdf_data)

        rendered_text = "\n".join(paragraphs)
        self.assertNotIn("SecProbe A", rendered_text)
        self.assertIn(
            "<b>Scanner Version:</b> Sentinal X Security Scanner · "
            "<b>Engine:</b> Sentinal + Nuclei",
            paragraphs,
        )
        self.assertFalse(any(value == "Sentinal, Nuclei" for value in paragraphs))

    def test_module_coverage_renders_findings_failures_and_timeouts(self):
        captured = {}
        original_table = pdf_generator.Table

        def capture_table(data, *args, **kwargs):
            if data and getattr(data[0][0], "text", data[0][0]) == "Module":
                captured["rows"] = data
            return original_table(data, *args, **kwargs)

        metrics = {
            "CleanScanner": {"execution_count": 1, "findings_generated": 0},
            "FindingScanner": {"execution_count": 1, "findings_generated": 1},
            "SkippedScanner": {"execution_count": 0, "skipped_reason": "not applicable"},
            "FailedScanner": {"execution_count": 1, "errors": 1},
            "TimedOutScanner": {"execution_count": 1, "timeouts": 1, "timed_out": True},
        }
        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "module-coverage.pdf"
            with patch.object(pdf_generator, "Table", side_effect=capture_table):
                pdf_generator.generate_pdf_report(
                    "https://example.test",
                    [],
                    [],
                    [],
                    str(output_path),
                    module_metrics=metrics,
                )
            self.assertTrue(output_path.is_file())

        rendered = {
            getattr(row[1], "text", row[1])
            for row in captured["rows"][1:]
        }
        self.assertEqual(
            rendered,
            {"Completed", "Completed with findings", "Skipped", "Failed", "Timed out"},
        )

    def test_sast_pdf_displays_sentinal_for_legacy_source_engine(self):
        captured_source_engines = []
        original_table = sast_pdf_generator.Table

        def capture_table(data, *args, **kwargs):
            for row in data or []:
                for index, cell in enumerate(row[:-1]):
                    if getattr(cell, "text", "") == "Source engines":
                        captured_source_engines.append(row[index + 1].text)
            return original_table(data, *args, **kwargs)

        styles = pdf_generator.getSampleStyleSheet()
        with patch.object(sast_pdf_generator, "Table", side_effect=capture_table):
            pdf_generator._render_sast_finding(
                {
                    "type": "sql-injection",
                    "source_engine": "SecProbe A",
                    "source_engines": ["SecProbe A", "semgrep"],
                },
                styles,
                styles["Normal"],
                styles["Heading2"],
                styles["Code"],
            )

        self.assertEqual(captured_source_engines, ["Sentinal, Semgrep"])

    def test_summary_shortens_types_and_wraps_reference_cells(self):
        finding_types = [
            "crypto-http-form-submission",
            "header-info-disclosure-generic",
            "crypto-plaintext-http",
            "header-missing",
            "ssrf",
            "sqli",
            "xss",
            "csrf",
            "path-traversal",
            "xxe",
            "ssti",
            "idor",
            "open-redirect",
        ]
        findings = [
            {
                "type": finding_type,
                "severity": "high",
                "cvss_score": 8.1,
                "occurrence_count": 3 if finding_type == "crypto-http-form-submission" else 1,
                "param": "long_parameter_name_that_should_wrap",
                "url": f"https://example.test/{finding_type}/a/long/endpoint/path",
            }
            for finding_type in finding_types
        ]
        captured_summary = {}
        original_table = pdf_generator.Table

        def capture_table(data, *args, **kwargs):
            if data and len(data[0]) == 6 and getattr(data[0][1], "text", "") == "Type":
                captured_summary["rows"] = data
                captured_summary["col_widths"] = kwargs["colWidths"]
                captured_summary["repeat_rows"] = kwargs["repeatRows"]
            if data and data[0] == [
                "Finding", "Severity", "CVSS", "Risk", "Level", "Pri.", "Occ.",
            ]:
                captured_summary["finding_risk_rows"] = data
            return original_table(data, *args, **kwargs)

        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "summary-layout.pdf"
            with patch.object(pdf_generator, "Table", side_effect=capture_table):
                pdf_generator.generate_pdf_report(
                    "https://example.test",
                    ["https://example.test"],
                    [],
                    findings,
                    str(output_path),
                )

            self.assertTrue(output_path.is_file())
            self.assertGreater(output_path.stat().st_size, 1000)

        rows = captured_summary["rows"]
        self.assertEqual(len(rows), 14)
        self.assertEqual(captured_summary["repeat_rows"], 1)
        self.assertAlmostEqual(sum(captured_summary["col_widths"]), 6.5 * inch)
        self.assertGreaterEqual(captured_summary["col_widths"][3], 0.9 * inch)
        self.assertEqual(
            [cell.text for cell in rows[0]][4:],
            ["Parameter", "URL"],
        )
        for index, finding_type in enumerate(finding_types, start=1):
            self.assertEqual(rows[index][1].text, finding_type)
            self.assertIsInstance(rows[index][1], Paragraph)
            self.assertEqual(rows[index][1].style.wordWrap, "CJK")
        self.assertEqual(rows[1][4].text, "long_parameter_name_that_should_wrap")
        self.assertEqual(rows[1][5].text, "/crypto-http-form-submission/a/long/endpoint/path")
        self.assertEqual(captured_summary["finding_risk_rows"][1][6].text, "3")

    def test_variable_coverage_table_text_wraps_inside_its_columns(self):
        captured = {}
        original_table = pdf_generator.Table
        module_name = "scanner-module-" + ("unbrokenname" * 12)
        stage_name = "stage-" + ("unbrokenname" * 12)

        def capture_table(data, *args, **kwargs):
            widths = kwargs.get("colWidths")
            if widths and len(widths) == 7 and abs(sum(widths) - 5.5 * inch) < 0.01:
                captured["module_rows"] = data
            if widths == [3.0 * inch, 2.0 * inch] and data and data[0] == ["Metric", "Value"]:
                captured["performance_rows"] = data
            return original_table(data, *args, **kwargs)

        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "wrapped-coverage.pdf"
            with patch.object(pdf_generator, "Table", side_effect=capture_table):
                pdf_generator.generate_pdf_report(
                    "https://example.test",
                    ["https://example.test"],
                    [],
                    [],
                    str(output_path),
                    module_metrics={
                        module_name: {
                            "execution_count": 1,
                            "findings_generated": 0,
                            "errors": 0,
                            "duration_seconds": 1.25,
                        },
                    },
                    scan_performance={"stage_seconds": {stage_name: 2.5}},
                )
            self.assertTrue(output_path.is_file())

        module_cell = captured["module_rows"][1][0]
        self.assertIsInstance(module_cell, Paragraph)
        self.assertEqual(module_cell.text, module_name)
        stage_cell = next(
            row[0]
            for row in captured["performance_rows"][1:]
            if isinstance(row[0], Paragraph) and stage_name in row[0].text
        )
        self.assertIsInstance(stage_cell, Paragraph)
        self.assertIn(stage_name, stage_cell.text)

    def test_sast_finding_table_stays_within_letter_printable_width(self):
        captured = {}
        original_table = sast_pdf_generator.Table
        styles = pdf_generator.getSampleStyleSheet()

        def capture_table(data, *args, **kwargs):
            captured["widths"] = kwargs["colWidths"]
            captured["rows"] = data
            return original_table(data, *args, **kwargs)

        with patch.object(sast_pdf_generator, "Table", side_effect=capture_table):
            sast_pdf_generator._render_sast_finding(
                {
                    "type": "secret",
                    "file": "src/" + ("verylongfilenamewithoutbreaks" * 8) + ".py",
                    "line": 42,
                },
                styles,
                styles["Normal"],
                styles["Heading2"],
                styles["Code"],
            )

        self.assertAlmostEqual(sum(captured["widths"]), 6.5 * inch)
        self.assertLessEqual(sum(captured["widths"]), 6.5 * inch)
        self.assertIsInstance(captured["rows"][0][1], Paragraph)
        self.assertEqual(captured["rows"][0][1].style.wordWrap, "CJK")

    def test_vulnerability_distribution_matches_Sentinal_bar_chart(self):
        distribution_tables = []
        paragraphs = []
        original_table = pdf_generator.Table
        original_paragraph = pdf_generator.Paragraph

        def capture_table(data, *args, **kwargs):
            if (
                data
                and len(data) == 6
                and len(data[0]) == 3
                and isinstance(data[0][0], Paragraph)
                and data[0][0].text == "<b>CRITICAL</b>"
            ):
                distribution_tables.append(data)
            return original_table(data, *args, **kwargs)

        def capture_paragraph(text, *args, **kwargs):
            if isinstance(text, str) and "Vulnerability Distribution" in text:
                paragraphs.append(text)
            return original_paragraph(text, *args, **kwargs)

        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "severity-distribution-layout.pdf"
            with (
                patch.object(pdf_generator, "Table", side_effect=capture_table),
                patch.object(pdf_generator, "Paragraph", side_effect=capture_paragraph),
            ):
                pdf_generator.generate_pdf_report(
                    "https://example.test",
                    ["https://example.test"],
                    [],
                    [],
                    str(output_path),
                )

            self.assertTrue(output_path.is_file())

        self.assertEqual(len(paragraphs), 1)
        self.assertEqual([len(rows) for rows in distribution_tables], [6])
        self.assertEqual(
            [row[0].text for row in distribution_tables[0]],
            [
                "<b>CRITICAL</b>",
                "<b>HIGH</b>",
                "<b>MEDIUM</b>",
                "<b>LOW</b>",
                "<b>INFORMATIONAL</b>",
                "<b>NOT ASSESSED</b>",
            ],
        )

    def test_findings_summary_table_is_not_forced_as_a_single_block(self):
        captured_sections = []
        original_keep_together = pdf_generator.KeepTogether

        def capture_keep_together(content, *args, **kwargs):
            if any(
                isinstance(item, Paragraph)
                and "Findings Summary" in item.text
                for item in content or []
            ):
                captured_sections.append(content)
            return original_keep_together(content, *args, **kwargs)

        findings = [
            {
                "type": f"finding-{index}",
                "severity": "low",
                "cvss_score": 2.5,
                "url": f"https://example.test/{index}",
            }
            for index in range(1, 14)
        ]
        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "findings-summary-layout.pdf"
            with patch.object(
                pdf_generator,
                "KeepTogether",
                side_effect=capture_keep_together,
            ):
                pdf_generator.generate_pdf_report(
                    "https://example.test",
                    ["https://example.test"],
                    [],
                    findings,
                    str(output_path),
                )

            self.assertTrue(output_path.is_file())

        self.assertEqual(captured_sections, [])

    def test_pdf_renders_available_ai_analysis_as_advisory_content(self):
        paragraphs = []
        original_paragraph = pdf_generator.Paragraph

        def capture_paragraph(text, *args, **kwargs):
            if isinstance(text, str):
                paragraphs.append(text)
            return original_paragraph(text, *args, **kwargs)

        finding = {
            "type": "header-missing",
            "title": "Missing Header",
            "severity": "medium",
            "cvss_score": 4.0,
            "url": "https://example.test/",
            "fingerprint": "fingerprint-1",
            "risk_score": 37,
            "risk_level": "LOW",
            "priority": "P4",
            "ai_analysis": {
                "status": "available",
                "summary": "A response header is missing.",
                "technical_explanation": "The endpoint response omits the header.",
                "business_impact": "This may expose users to browser-side risks.",
                "exploit_scenario": "An attacker could potentially abuse content handling.",
                "remediation": "Configure the required response header.",
                "developer_fix": "The framework is unknown; configure the web server.",
                "validation_steps": ["Request the endpoint.", "Inspect its headers."],
            },
        }
        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "ai-advisory-report.pdf"
            with patch.object(
                pdf_generator,
                "Paragraph",
                side_effect=capture_paragraph,
            ):
                pdf_generator.generate_pdf_report(
                    "https://example.test",
                    ["https://example.test"],
                    [],
                    [finding],
                    str(output_path),
                    ai_analysis={
                        "status": "available",
                        "key_risks": ["Missing Header"],
                        "priority_actions": ["Configure the missing response header."],
                    },
                )
            self.assertTrue(output_path.is_file())

        flattened = " ".join(paragraphs)
        self.assertIn("AI SECURITY ANALYSIS", flattened)
        self.assertIn("AI-Generated Analysis — Advisory", flattened)
        self.assertIn("AI Summary", flattened)
        self.assertIn("Technical Explanation", flattened)
        self.assertIn("Validation Steps", flattened)
        self.assertIn("Scanner severity, CVSS", flattened)
        self.assertIn("AI Key Risks", flattened)
        self.assertIn("Missing Header", flattened)
        self.assertIn("AI Priority Actions", flattened)

    def _capture_header_paragraphs(self, fn):
        paragraphs = []
        original_paragraph = pdf_generator.Paragraph

        def capture_paragraph(text, *args, **kwargs):
            if isinstance(text, str):
                paragraphs.append(text)
            return original_paragraph(text, *args, **kwargs)

        with patch.object(pdf_generator, "Paragraph", side_effect=capture_paragraph):
            fn()
        return "\n".join(paragraphs)

    def test_adapter_forwards_complete_timestamp_metadata(self):
        from scanner.reporting import sentinal_report_adapter

        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "complete-ts.pdf"
            rendered = self._capture_header_paragraphs(
                lambda: sentinal_report_adapter.generate_sentinal_pdf_report(
                    "https://example.test",
                    ["https://example.test/"],
                    [],
                    [],
                    str(output_path),
                    scan_metadata={
                        "scan_id": "scan-ts-1",
                        "status": "completed",
                        "started_at": "2026-11-29T10:00:00+00:00",
                        "completed_at": "2026-11-29T10:02:15+00:00",
                        "generated_at": "2026-11-29T10:02:20Z",
                        "duration_seconds": 135,
                    },
                )
            )
            self.assertTrue(output_path.is_file())
        self.assertIn("<b>Scan Started:</b> 2026-11-29T10:00:00+00:00", rendered)
        self.assertIn("<b>Scan Finished:</b> 2026-11-29T10:02:15+00:00", rendered)
        self.assertIn("<b>Report Generated:</b> 2026-11-29T10:02:20Z", rendered)
        self.assertIn("<b>Scan Duration:</b> 2m 15s", rendered)

    def test_partial_and_legacy_timestamp_metadata_never_fabricates(self):
        with tempfile.TemporaryDirectory() as directory:
            only_start_pdf = Path(directory) / "only-start.pdf"
            rendered_start = self._capture_header_paragraphs(
                lambda: pdf_generator.generate_pdf_report(
                    "https://example.test",
                    ["https://example.test/"],
                    [],
                    [],
                    str(only_start_pdf),
                    scan_context={"scan": {"started_at": "2026-11-29T10:00:00+00:00"}},
                )
            )
            self.assertIn("<b>Scan Started:</b> 2026-11-29T10:00:00+00:00", rendered_start)
            self.assertIn("<b>Scan Finished:</b> Not recorded", rendered_start)

            only_end_pdf = Path(directory) / "only-end.pdf"
            rendered_end = self._capture_header_paragraphs(
                lambda: pdf_generator.generate_pdf_report(
                    "https://example.test",
                    ["https://example.test/"],
                    [],
                    [],
                    str(only_end_pdf),
                    scan_context={"scan": {"completed_at": "2026-11-29T10:05:00+00:00"}},
                )
            )
            self.assertIn("<b>Scan Started:</b> Not recorded", rendered_end)
            self.assertIn("<b>Scan Finished:</b> 2026-11-29T10:05:00+00:00", rendered_end)

            legacy_pdf = Path(directory) / "legacy-ts.pdf"
            rendered_legacy = self._capture_header_paragraphs(
                lambda: pdf_generator.generate_pdf_report(
                    "https://example.test",
                    ["https://example.test/"],
                    [],
                    [],
                    str(legacy_pdf),
                    scan_timestamp="2026-11-29T09:30:00+00:00",
                )
            )
            self.assertIn("<b>Scan Date:</b> 2026-11-29T09:30:00+00:00", rendered_legacy)
            self.assertNotIn("<b>Scan Started:</b>", rendered_legacy)

    def test_missing_timestamp_metadata_shows_not_recorded(self):
        with tempfile.TemporaryDirectory() as directory:
            missing_pdf = Path(directory) / "missing-ts.pdf"
            rendered = self._capture_header_paragraphs(
                lambda: pdf_generator.generate_pdf_report(
                    "https://example.test",
                    ["https://example.test/"],
                    [],
                    [],
                    str(missing_pdf),
                )
            )
            self.assertTrue(missing_pdf.is_file())
        self.assertIn("<b>Scan Date:</b> Not recorded", rendered)
        self.assertIn("<b>Report Generated:</b>", rendered)
        self.assertNotIn("<b>Scan Started:</b>", rendered)
        self.assertNotIn("<b>Scan Finished:</b>", rendered)

    def test_executive_summary_hsts_remediation_cors_escaping_and_empty_partial_reports(self):
        findings = [
            {
                "finding_id": "f-hsts",
                "type": "crypto-missing-hsts",
                "title": "Crypto Missing Hsts",
                "severity": "low",
                "validation_status": "observation",
                "remediation": "Validate the finding manually, then apply input validation, output encoding, and least privilege as appropriate.",
                "evidence": "HSTS header absent.",
                "url": "https://example.test/",
            },
            {
                "finding_id": "f-cors",
                "type": "header-cors-wildcard-public",
                "title": "Wildcard CORS origin observed",
                "severity": "informational",
                "validation_status": "observation",
                "evidence": 'Access-Control-Allow-Origin is "*".',
                "url": "https://example.test/",
            },
            {
                "finding_id": "f-pan",
                "type": "crypto-sensitive-data-exposure",
                "title": "Potential sensitive-data pattern in response",
                "severity": "not_assessed",
                "validation_status": "not_validated",
                "evidence": "Credit card number detected. Matched value is [REDACTED].",
                "url": "https://example.test/",
            },
        ]
        with tempfile.TemporaryDirectory() as directory:
            out_mixed = Path(directory) / "mixed.pdf"
            rendered = self._capture_header_paragraphs(
                lambda: pdf_generator.generate_pdf_report(
                    "https://example.test",
                    ["https://example.test/"],
                    [],
                    findings,
                    str(out_mixed),
                    scan_status="partially_completed",
                    scan_performance={
                        "url_telemetry": {
                            "discovered_url_count": 10,
                            "attempted_url_count": 4,
                            "successfully_tested_url_count": 1,
                        }
                    },
                )
            )
            self.assertTrue(out_mixed.is_file())
            self.assertIn("1 low-severity observation(s)", rendered)
            self.assertIn("1 informational observation(s)", rendered)
            self.assertIn("1 unassessed finding(s) requiring review", rendered)
            self.assertIn("1 of 4 attempted URLs and 10 normalized discovered URLs", rendered)
            self.assertIn("partially completed", rendered)
            self.assertIn("Strict-Transport-Security", rendered)
            self.assertNotIn("apply input validation, output encoding", rendered)
            self.assertIn('Access-Control-Allow-Origin is "*".', rendered)
            self.assertNotIn("&quot;", rendered)
            self.assertNotIn("&amp;quot;", rendered)
            self.assertIn("Potential payment-card number pattern observed", rendered)
            self.assertNotIn("Credit card number detected", rendered)

            out_empty = Path(directory) / "empty.pdf"
            rendered_empty = self._capture_header_paragraphs(
                lambda: pdf_generator.generate_pdf_report(
                    "https://example.test",
                    [],
                    [],
                    [],
                    str(out_empty),
                    scan_status="failed",
                )
            )
            self.assertTrue(out_empty.is_file())
            self.assertIn("No findings were recorded during this assessment.", rendered_empty)
            self.assertIn("failed", rendered_empty)


if __name__ == "__main__":
    unittest.main()
