"""JUnit XML export for canonical SecProbe findings and scan status."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any

from scanner.utils.redaction import redact
from scanner.core.product_identity import PRODUCT_NAME


class JUnitExporter:
    """Represent security findings as failures and scanner errors as errors."""

    def generate_xml(
        self,
        findings: list[dict[str, Any]],
        *,
        scan_status: str = "completed",
        scan_id: str = "",
    ) -> bytes:
        safe_findings = [
            redact(item) for item in findings if isinstance(item, dict)
        ]
        status = str(scan_status or "unknown").lower()
        scan_failed = status in {"failed", "error", "timed_out", "cancelled"}
        test_count = len(safe_findings) or 1
        if scan_failed:
            test_count += 1

        testsuites = ET.Element(
            "testsuites",
            name=f"{PRODUCT_NAME} Security Scan",
            tests=str(test_count),
            failures=str(len(safe_findings)),
            errors="1" if scan_failed else "0",
        )
        testsuite = ET.SubElement(
            testsuites,
            "testsuite",
            name="SecurityVulnerabilities",
            tests=str(test_count),
            failures=str(len(safe_findings)),
            errors="1" if scan_failed else "0",
        )
        properties = ET.SubElement(testsuite, "properties")
        ET.SubElement(properties, "property", name="scan.status", value=status)
        if scan_id:
            ET.SubElement(properties, "property", name="scan.id", value=scan_id)
        repository_metadata = next(
            (
                finding.get("metadata") or {}
                for finding in safe_findings
                if (finding.get("metadata") or {}).get("repository")
            ),
            {},
        )
        for key in ("source_type", "repository", "branch", "commit"):
            value = repository_metadata.get(key)
            if value:
                ET.SubElement(
                    properties,
                    "property",
                    name=f"repository.{key}",
                    value=str(value),
                )

        if not safe_findings and not scan_failed:
            ET.SubElement(
                testsuite,
                "testcase",
                name="Scan completed",
                classname=PRODUCT_NAME,
            )

        for finding in safe_findings:
            title = str(
                finding.get("title")
                or finding.get("vuln_type")
                or finding.get("type")
                or "Vulnerability"
            )
            severity = str(finding.get("severity") or "NOT_ASSESSED").upper()
            location = str(
                finding.get("url")
                or finding.get("target_url")
                or finding.get("file")
                or "unknown"
            )
            testcase = ET.SubElement(
                testsuite,
                "testcase",
                name=f"[{severity}] {title}",
                classname=location,
            )
            evidence = finding.get("evidence") or finding.get("discovery_evidence")
            description = str(finding.get("description") or title)
            message = (
                f"Severity: {severity}; risk: {finding.get('risk_level', 'not assessed')}; "
                f"risk score: {finding.get('risk_score', 'not assessed')}; location: {location}"
            )
            if finding.get("cvss_score") is not None:
                message += f"; CVSS: {finding['cvss_score']}"
            details = (
                f"{description}\n{message}\n"
                f"Evidence: {evidence if evidence else 'Not available'}"
            )
            failure = ET.SubElement(
                testcase,
                "failure",
                message=message,
                type=title,
            )
            failure.text = details

        if scan_failed:
            testcase = ET.SubElement(
                testsuite,
                "testcase",
                name="Scanner execution",
                classname=PRODUCT_NAME,
            )
            error = ET.SubElement(
                testcase,
                "error",
                message=f"Scan ended with status {status}",
                type="ScannerError",
            )
            error.text = f"Scan ended with status {status}; results may be incomplete."

        return ET.tostring(testsuites, encoding="utf-8", xml_declaration=True)

    def export_to_file(
        self,
        findings: list[dict[str, Any]],
        filepath: str,
        *,
        scan_status: str = "completed",
        scan_id: str = "",
    ) -> None:
        from scanner.reporting.file_output import atomic_write_bytes

        atomic_write_bytes(
            filepath,
            self.generate_xml(
                findings,
                scan_status=scan_status,
                scan_id=scan_id,
            )
        )
