import json
import re

from scanner.utils.redaction import redact
from scanner.core.product_identity import PRODUCT_NAME, PRODUCT_VERSION

class SARIFExporter:
    """Generates SARIF v2.1.0 reports for GitHub Advanced Security integration."""
    
    SEVERITY_MAP = {
        "CRITICAL": "error",
        "HIGH": "error",
        "MEDIUM": "warning",
        "LOW": "note",
        "INFO": "none",
        "INFORMATIONAL": "none",
        "NOT_ASSESSED": "none",
    }

    def generate_sarif(self, findings: list) -> dict:
        rules = {}
        results = []
        
        for raw_finding in findings:
            finding = redact(raw_finding if isinstance(raw_finding, dict) else {})
            raw_rule_id = str(
                finding.get("type")
                or finding.get("vuln_type")
                or finding.get("title")
                or "VULN"
            )
            rule_id = re.sub(r"[^A-Za-z0-9_.-]+", "-", raw_rule_id).strip("-") or "VULN"
            severity = str(finding.get("severity") or "NOT_ASSESSED").upper()
            level = self.SEVERITY_MAP.get(severity, "none")
            title = str(finding.get("title") or raw_rule_id)
            remediation = finding.get("remediation")
            cwe = finding.get("cwe")
            owasp = finding.get("owasp") or finding.get("owasp_category")

            # 1. Build Rules dictionary (deduplicated by rule_id)
            if rule_id not in rules:
                rule = {
                    "id": rule_id,
                    "name": rule_id.replace("_", " ").title(),
                    "shortDescription": {"text": title},
                    "fullDescription": {"text": finding.get("description", "Vulnerability found")},
                    "defaultConfiguration": {
                        "level": level
                    },
                }
                if remediation:
                    rule["help"] = {"text": str(remediation)}
                if cwe or owasp:
                    rule["properties"] = {
                        key: value
                        for key, value in (("cwe", cwe), ("owasp", owasp))
                        if value
                    }
                rules[rule_id] = rule

            # 2. Build Results array
            location_uri = str(
                finding.get("url")
                or finding.get("target_url")
                or finding.get("file")
                or "unknown"
            )
            raw_line_num = finding.get("line", 1)
            try:
                line_num = max(1, int(raw_line_num or 1))
            except (TypeError, ValueError):
                line_num = 1
            message_text = (
                finding.get("description")
                or finding.get("title")
                or rule_id
            )
            finding_metadata = finding.get("metadata") or {}

            result = {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": str(message_text)},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": location_uri},
                        "region": {"startLine": line_num}
                    }
                }],
                "partialFingerprints": {
                    "primaryLocationLineHash": f"{location_uri}:{line_num}:{rule_id}"
                },
                "properties": {
                    key: value
                    for key, value in (
                        ("severity", severity),
                        ("cvssScore", finding.get("cvss_score")),
                        ("cvssVector", finding.get("cvss_vector")),
                        ("riskLevel", finding.get("risk_level")),
                        ("riskScore", finding.get("risk_score")),
                        ("priority", finding.get("priority")),
                        ("confidence", finding.get("confidence")),
                        ("sourceEngine", finding.get("source_engine")),
                        ("sourceType", finding_metadata.get("source_type")),
                        ("repository", finding_metadata.get("repository")),
                        ("repositoryUrl", finding_metadata.get("repository_url")),
                        ("branch", finding_metadata.get("branch")),
                        ("commit", finding_metadata.get("commit")),
                        ("cwe", cwe),
                        ("owasp", owasp),
                        ("remediation", remediation),
                        ("evidence", finding.get("evidence") or finding.get("discovery_evidence")),
                    )
                    if value is not None and value != ""
                },
            }
            results.append(result)

        sarif_report = {
            "version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": f"{PRODUCT_NAME} Scanner",
                        "version": PRODUCT_VERSION,
                        "informationUri": "https://github.com/harshraj211/secprobe-scanner",
                        "rules": list(rules.values())
                    }
                },
                "results": results
            }]
        }
        return sarif_report

    def export_to_file(self, findings: list, filepath: str):
        from scanner.reporting.file_output import atomic_write_text

        atomic_write_text(
            filepath,
            json.dumps(self.generate_sarif(findings), indent=4),
        )
