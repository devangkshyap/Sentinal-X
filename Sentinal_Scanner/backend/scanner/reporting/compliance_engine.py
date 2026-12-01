from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, Iterable

from scanner.core.models import CWE_BY_TYPE, OWASP_BY_TYPE


class ComplianceEngine:
    """Deterministic, finding-backed compliance classification."""

    FRAMEWORKS = (
        {
            "id": "owasp_top_10_2021",
            "name": "OWASP Top 10 (2021)",
            "mapping_status": "IMPLEMENTED",
            "coverage_note": (
                "Finding mappings support all A01–A10 categories from normalized OWASP metadata "
                "and selected CWE associations. This does not mean every category was tested or "
                "that the scan is a compliance assessment."
            ),
        },
        {
            "id": "cwe",
            "name": "CWE",
            "mapping_status": "IMPLEMENTED",
        },
        {
            "id": "owasp_api_security_top_10_2023",
            "name": "OWASP API Security Top 10 (2023)",
            "mapping_status": "PARTIAL_IMPLEMENTATION",
            "coverage_note": "Deterministic mappings currently cover API1:2023 only.",
        },
        {
            "id": "pci_dss_v4_0",
            "name": "PCI DSS v4.0.1",
            "mapping_status": "PARTIAL_IMPLEMENTATION",
            "coverage_note": (
                "Maps web-application vulnerability findings to 6.4.2 and SAST code findings "
                "to 6.2.4 only. These are finding-linked signals, not a PCI DSS assessment."
            ),
        },
        {
            "id": "nist_csf_v2_0",
            "name": "NIST CSF v2.0",
            "mapping_status": "PARTIAL_IMPLEMENTATION",
            "coverage_note": (
                "Maps recognized CWE findings to ID.RA-01 and SAST code findings to PR.PS-06 "
                "only. This does not assess the organization's full CSF profile."
            ),
        },
        {
            "id": "iso_27001_2022",
            "name": "ISO/IEC 27001:2022",
            "mapping_status": "PARTIAL_IMPLEMENTATION",
            "coverage_note": (
                "Maps recognized CWE findings to Annex A 8.8 and SAST code findings to 8.28 "
                "only. This does not assess the ISMS or statement of applicability."
            ),
        },
    )

    OWASP_TOP_10_CONTROLS = {
        "A01": ("A01:2021 - Broken Access Control", "Enforce authorization for protected resources and actions."),
        "A02": ("A02:2021 - Cryptographic Failures", "Protect sensitive data with appropriate cryptographic storage, transport, and key-management controls."),
        "A03": ("A03:2021 - Injection", "Prevent untrusted input from changing interpreter or query semantics."),
        "A04": ("A04:2021 - Insecure Design", "Use threat modeling and secure design requirements to address risks in application workflows and architecture."),
        "A05": ("A05:2021 - Security Misconfiguration", "Apply secure configuration to application and HTTP response behavior."),
        "A06": ("A06:2021 - Vulnerable and Outdated Components", "Identify and remediate vulnerable or outdated components."),
        "A07": ("A07:2021 - Identification and Authentication Failures", "Implement secure identification, authentication, and session management."),
        "A08": ("A08:2021 - Software and Data Integrity Failures", "Verify the integrity and trustworthiness of software, updates, and serialized data."),
        "A09": ("A09:2021 - Security Logging and Monitoring Failures", "Record and monitor security-relevant events and respond to detected incidents."),
        "A10": ("A10:2021 - Server-Side Request Forgery", "Validate and restrict server-side requests to untrusted destinations."),
    }
    OWASP_CWE_CONTROLS = {
        "22": "A01",
        "23": "A01",
        "35": "A01",
        "284": "A01",
        "285": "A01",
        "352": "A01",
        "601": "A01",
        "639": "A01",
        "862": "A01",
        "863": "A01",
        "321": "A02",
        "326": "A02",
        "327": "A02",
        "328": "A02",
        "330": "A02",
        "338": "A02",
        "345": "A08",
        "494": "A08",
        "502": "A08",
        "829": "A08",
        "840": "A04",
        "841": "A04",
        "74": "A03",
        "77": "A03",
        "90": "A03",
        "91": "A03",
        "89": "A03",
        "79": "A03",
        "78": "A03",
        "94": "A03",
        "918": "A10",
        "16": "A05",
        "693": "A05",
        "942": "A05",
        "611": "A05",
        "1035": "A06",
        "1104": "A06",
        "287": "A07",
        "306": "A07",
        "307": "A07",
        "384": "A07",
        "521": "A07",
        "522": "A07",
        "613": "A07",
        "640": "A07",
        "223": "A09",
        "778": "A09",
        "779": "A09",
    }
    CWE_TITLES = {
        "22": "Path Traversal",
        "23": "Relative Path Traversal",
        "35": "Path Traversal: '.../...//'",
        "74": "Improper Neutralization of Special Elements in Output Used by a Downstream Component",
        "77": "Command Injection",
        "78": "OS Command Injection",
        "79": "Cross-Site Scripting",
        "89": "SQL Injection",
        "90": "LDAP Injection",
        "91": "XML Injection",
        "94": "Code Injection",
        "259": "Use of Hard-coded Password",
        "284": "Improper Access Control",
        "285": "Improper Authorization",
        "287": "Improper Authentication",
        "306": "Missing Authentication for Critical Function",
        "307": "Improper Restriction of Excessive Authentication Attempts",
        "321": "Use of Hard-coded Cryptographic Key",
        "326": "Inadequate Encryption Strength",
        "327": "Use of a Broken or Risky Cryptographic Algorithm",
        "328": "Use of Weak Hash",
        "330": "Use of Insufficiently Random Values",
        "338": "Use of Cryptographically Weak Pseudo-Random Number Generator",
        "345": "Insufficient Verification of Data Authenticity",
        "352": "Cross-Site Request Forgery",
        "384": "Session Fixation",
        "494": "Download of Code Without Integrity Check",
        "502": "Deserialization of Untrusted Data",
        "521": "Weak Password Requirements",
        "522": "Insufficiently Protected Credentials",
        "601": "Open Redirect",
        "611": "XML External Entity (XXE)",
        "613": "Insufficient Session Expiration",
        "639": "Authorization Bypass Through User-Controlled Key",
        "640": "Weak Password Recovery Mechanism for Forgotten Password",
        "693": "Protection Mechanism Failure",
        "778": "Insufficient Logging",
        "779": "Logging of Excessive Data",
        "829": "Inclusion of Functionality from Untrusted Control Sphere",
        "840": "Business Logic Errors",
        "841": "Improper Enforcement of Behavioral Workflow",
        "918": "Server-Side Request Forgery",
        "942": "Permissive Cross-domain Policy with Untrusted Domains",
        "1035": "Using Components with Known Vulnerabilities",
        "1104": "Use of Unmaintained Third Party Components",
    }
    API_CONTROL = (
        "API1:2023",
        "API1:2023 - Broken Object Level Authorization",
        "Enforce object-level authorization for every API resource access.",
    )
    API_IDOR_TYPES = {"idor", "bola", "broken-object-level-authorization"}
    API_CONTROL_CODES = {
        "API1": API_CONTROL,
    }
    STANDARD_CONTROLS = {
        "pci_dss_v4_0": {
            "6.2.4": (
                "PCI DSS 6.2.4 - Secure software engineering",
                "Relevant only to bespoke or custom software: use software engineering techniques "
                "to prevent or mitigate common software attacks and related vulnerabilities.",
            ),
            "6.4.2": (
                "PCI DSS 6.4.2 - Public-facing web application protection",
                "Relevant to public-facing web applications: protect against known attacks using "
                "an automated technical solution or the prescribed application assessment process.",
            ),
        },
        "nist_csf_v2_0": {
            "ID.RA-01": (
                "ID.RA-01 - Vulnerabilities are identified, validated, and recorded",
                "Identify, validate, and record vulnerabilities in assets.",
            ),
            "PR.PS-06": (
                "PR.PS-06 - Secure software development practices",
                "Integrate and monitor secure software development practices throughout the "
                "software development life cycle.",
            ),
        },
        "iso_27001_2022": {
            "A.8.8": (
                "A.8.8 - Management of technical vulnerabilities",
                "Obtain information about technical vulnerabilities, evaluate exposure, and take "
                "appropriate measures.",
            ),
            "A.8.28": (
                "A.8.28 - Secure coding",
                "Apply secure coding principles to software development.",
            ),
        },
    }
    PCI_WEB_APPLICATION_CWES = {
        "22", "78", "79", "89", "94", "352", "601", "611", "639", "918", "942",
    }
    SECURE_CODING_CWES = {
        "22", "78", "79", "89", "94", "352", "601", "611", "639", "918", "942",
    }
    STANDARD_CONTROL_FRAMEWORKS = (
        "pci_dss_v4_0",
        "nist_csf_v2_0",
        "iso_27001_2022",
    )

    @classmethod
    def _is_sast_finding(cls, finding: dict[str, Any]) -> bool:
        discovery_method = cls._normalize_type(finding.get("discovery_method"))
        source_engine = cls._normalize_type(finding.get("source_engine"))
        source_engines = finding.get("source_engines")
        engines = {
            cls._normalize_type(engine)
            for engine in source_engines
        } if isinstance(source_engines, list) else set()
        return (
            discovery_method == "sast"
            or source_engine in {"sast", "semgrep", "taint-analyzer"}
            or bool(engines & {"sast", "semgrep", "taint-analyzer"})
            or str(finding.get("category") or "").strip().lower() == "code"
        )

    @classmethod
    def _standard_mapping(
        cls,
        framework_id: str,
        control_id: str,
    ) -> dict[str, str]:
        control, description = cls.STANDARD_CONTROLS[framework_id][control_id]
        return {
            "framework_id": framework_id,
            "control_id": control_id,
            "control": control,
            "description": description,
        }

    @staticmethod
    def _normalize_type(value: Any) -> str:
        return re.sub(r"[-_\s]+", "-", str(value or "").strip().lower())

    @staticmethod
    def _severity(value: Any) -> str:
        normalized = str(value or "").strip().upper()
        return normalized if normalized in {
            "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "INFO", "NOT_ASSESSED",
        } else ""

    @staticmethod
    def _status_for_findings(findings: list[dict[str, Any]]) -> str:
        compliance_findings = [
            finding for finding in findings
            if str(finding.get("finding_status") or "").strip().lower()
            not in {"observation", "potential", "unverified", "skipped", "failed"}
        ]
        has_confirmed = any(
            str(
                finding.get("validation_status")
                or finding.get("finding_status")
                or finding.get("proof_status")
                or ""
            ).strip().lower() in {"confirmed", "validated", "verified", "reproduced", "exploitable"}
            for finding in compliance_findings
        )
        severities = {
            ComplianceEngine._severity(finding.get("severity") or finding.get("risk_level"))
            for finding in compliance_findings
        }
        if not compliance_findings:
            return "NOT_ASSESSED"
        if not severities or severities == {""}:
            return "NOT_ASSESSED"
        if not has_confirmed:
            return "POTENTIAL_CONTROL_GAP"
        if severities & {"CRITICAL", "HIGH"}:
            return "EVIDENCE_IDENTIFIED"
        if severities & {"MEDIUM", "LOW"}:
            return "PARTIAL_ASSESSMENT"
        return "NOT_ASSESSED"

    @staticmethod
    def _finding_id(finding: dict[str, Any]) -> str:
        return str(
            finding.get("finding_id")
            or finding.get("id")
            or finding.get("fingerprint")
            or ""
        ).strip()

    @classmethod
    def _cwe_ids(cls, finding: dict[str, Any]) -> list[str]:
        raw = str(finding.get("cwe") or "")
        matches = re.findall(r"\bCWE[- ]?(\d+)\b", raw, flags=re.IGNORECASE)
        if not matches:
            vuln_type = cls._normalize_type(
                finding.get("vuln_type") or finding.get("type") or finding.get("category")
            )
            fallback = CWE_BY_TYPE.get(vuln_type)
            matches = re.findall(r"\bCWE[- ]?(\d+)\b", str(fallback or ""), flags=re.IGNORECASE)
        return list(dict.fromkeys(matches))

    @classmethod
    def _owasp_codes(cls, finding: dict[str, Any], prefix: str) -> list[str]:
        values = " ".join(
            str(finding.get(key) or "")
            for key in ("owasp", "owasp_category")
        ).upper()
        return list(dict.fromkeys(re.findall(rf"\b{prefix}\s*[-:]?\s*(\d+)\b", values)))

    @classmethod
    def _mappings_for_finding(cls, finding: dict[str, Any]) -> list[dict[str, str]]:
        mappings: list[dict[str, str]] = []
        cwe_ids = cls._cwe_ids(finding)
        vuln_type = cls._normalize_type(
            finding.get("vuln_type") or finding.get("type") or finding.get("category")
        )

        for cwe_id in cwe_ids:
            label = f"CWE-{cwe_id}"
            title = cls.CWE_TITLES.get(cwe_id)
            mappings.append({
                "framework_id": "cwe",
                "control_id": label,
                "control": f"{label}: {title}" if title else label,
                "description": f"Finding classified under {label}.",
            })

        top10_codes = [
            code[-2:] for code in cls._owasp_codes(finding, "A")
        ]
        if not top10_codes:
            vuln_type_category = OWASP_BY_TYPE.get(vuln_type, "")
            top10_codes.extend(
            re.findall(r"\bA(\d{2})\b", vuln_type_category.upper())
            )
        for cwe_id in cwe_ids:
            code = cls.OWASP_CWE_CONTROLS.get(cwe_id)
            if code:
                top10_codes.append(code[-2:])
        for code in dict.fromkeys(top10_codes):
            category = f"A{code}"
            control = cls.OWASP_TOP_10_CONTROLS.get(category)
            if control:
                mappings.append({
                    "framework_id": "owasp_top_10_2021",
                    "control_id": f"{category}:2021",
                    "control": control[0],
                    "description": control[1],
                })

        api_codes = cls._owasp_codes(finding, "API")
        if vuln_type in cls.API_IDOR_TYPES and "API1" not in api_codes:
            api_codes.append("1")
        for code in dict.fromkeys(f"API{value}" for value in api_codes):
            control = cls.API_CONTROL_CODES.get(code)
            if control:
                mappings.append({
                    "framework_id": "owasp_api_security_top_10_2023",
                    "control_id": control[0],
                    "control": control[1],
                    "description": control[2],
                })

        if cwe_ids:
            for cwe_id in cwe_ids:
                if cwe_id in cls.PCI_WEB_APPLICATION_CWES:
                    mappings.append(cls._standard_mapping("pci_dss_v4_0", "6.4.2"))
                mappings.append(cls._standard_mapping("nist_csf_v2_0", "ID.RA-01"))
                mappings.append(cls._standard_mapping("iso_27001_2022", "A.8.8"))

                if cls._is_sast_finding(finding) and cwe_id in cls.SECURE_CODING_CWES:
                    mappings.append(cls._standard_mapping("pci_dss_v4_0", "6.2.4"))
                    mappings.append(cls._standard_mapping("nist_csf_v2_0", "PR.PS-06"))
                    mappings.append(cls._standard_mapping("iso_27001_2022", "A.8.28"))

        return mappings

    @classmethod
    def _affected_finding(cls, finding: dict[str, Any]) -> dict[str, Any]:
        evidence = str(
            finding.get("discovery_evidence")
            or finding.get("evidence")
            or finding.get("description")
            or ""
        ).replace("Credit card number detected", "Potential payment-card number pattern observed")
        vuln_type = cls._normalize_type(
            finding.get("vuln_type") or finding.get("type") or finding.get("category")
        )
        raw_remediation = str(finding.get("remediation") or "").strip()
        if not raw_remediation or (
            "validate the finding manually" in raw_remediation.lower()
            and "input validation, output encoding" in raw_remediation.lower()
        ):
            try:
                from scanner.core.models import remediation_for
                resolved_remediation = remediation_for(
                    vuln_type,
                    str(finding.get("title") or finding.get("vuln_type") or finding.get("type") or ""),
                )
                if resolved_remediation:
                    raw_remediation = resolved_remediation
            except Exception:
                pass
        return {
            "finding_id": cls._finding_id(finding),
            "fingerprint": str(finding.get("fingerprint") or ""),
            "title": str(
                finding.get("title")
                or finding.get("vuln_type")
                or finding.get("type")
                or "Finding"
            ),
            "severity": cls._severity(finding.get("severity") or finding.get("risk_level")) or "NOT_ASSESSED",
            "cwe": str(finding.get("cwe") or CWE_BY_TYPE.get(vuln_type) or ""),
            "owasp": str(
                finding.get("owasp_category")
                or finding.get("owasp")
                or OWASP_BY_TYPE.get(vuln_type)
                or ""
            ),
            "url": str(finding.get("target_url") or finding.get("url") or finding.get("normalized_endpoint") or ""),
            "evidence": evidence,
            "remediation": raw_remediation,
            "finding_status": str(finding.get("finding_status") or ""),
        }

    def generate_compliance_report(
        self,
        findings: Iterable[dict[str, Any]] | None,
        *,
        scan_id: str = "",
        target: str = "",
    ) -> dict[str, Any]:
        actual_findings = []
        seen_finding_ids: set[tuple[str, str]] = set()
        for finding in findings or []:
            if not isinstance(finding, dict):
                continue
            fingerprint = str(finding.get("fingerprint") or "").strip()
            finding_id = self._finding_id(finding)
            identity = ("fingerprint", fingerprint) if fingerprint else ("finding_id", finding_id)
            if identity[1] and identity in seen_finding_ids:
                continue
            if identity[1]:
                seen_finding_ids.add(identity)
            actual_findings.append(finding)

        framework_controls: dict[str, dict[str, dict[str, Any]]] = {
            framework["id"]: {} for framework in self.FRAMEWORKS
        }

        has_recognized_mapping_data = False
        for finding in actual_findings:
            cwe_ids = self._cwe_ids(finding)
            vuln_type = self._normalize_type(
                finding.get("vuln_type") or finding.get("type") or finding.get("category")
            )
            owasp_a = self._owasp_codes(finding, "A")
            owasp_api = self._owasp_codes(finding, "API")
            if (
                cwe_ids
                or owasp_a
                or owasp_api
                or vuln_type in self.API_IDOR_TYPES
                or vuln_type in CWE_BY_TYPE
                or vuln_type in OWASP_BY_TYPE
            ):
                has_recognized_mapping_data = True

            for mapping in self._mappings_for_finding(finding):
                controls = framework_controls[mapping["framework_id"]]
                control = controls.setdefault(mapping["control_id"], {
                    **mapping,
                    "status": "NOT_ASSESSED",
                    "severity": "UNKNOWN",
                    "affected_findings": [],
                })
                affected = self._affected_finding(finding)
                identity = affected["fingerprint"] or affected["finding_id"]
                if not any(
                    existing["fingerprint"] == identity
                    if affected["fingerprint"]
                    else existing["finding_id"] == identity
                    for existing in control["affected_findings"]
                ):
                    control["affected_findings"].append(affected)

        framework_results = []
        for framework in self.FRAMEWORKS:
            fid = framework["id"]
            controls = list(framework_controls[fid].values())

            if not controls:
                if not actual_findings:
                    if fid in self.STANDARD_CONTROL_FRAMEWORKS:
                        for control_id in self.STANDARD_CONTROLS[fid]:
                            control = self._standard_mapping(fid, control_id)
                            controls.append({
                                **control,
                                "status": "NOT_ASSESSED",
                                "severity": "UNKNOWN",
                                "affected_findings": [],
                            })
                elif has_recognized_mapping_data:
                    if fid == "owasp_api_security_top_10_2023":
                        api_control_id, api_control_name, api_description = self.API_CONTROL
                        controls.append({
                            "framework_id": "owasp_api_security_top_10_2023",
                            "control_id": api_control_id,
                            "control": api_control_name,
                            "description": api_description,
                            "status": "NOT_ASSESSED",
                            "severity": "UNKNOWN",
                            "affected_findings": [],
                        })

            for control in controls:
                control["status"] = self._status_for_findings(control["affected_findings"])
                severities = [
                    finding["severity"]
                    for finding in control["affected_findings"]
                    if finding["severity"] not in {"UNKNOWN", "NOT_ASSESSED"}
                ]
                severity_order = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFORMATIONAL": 1, "INFO": 1}
                control["severity"] = max(severities, key=lambda value: severity_order.get(value, 0)) if severities else "UNKNOWN"

            controls.sort(key=lambda c: (0 if c["affected_findings"] else 1, c["control_id"]))

            counts = {
                "passed": sum(control["status"] == "PASS" for control in controls),
                "failed": sum(control["status"] == "FAIL" for control in controls),
                "partial": sum(control["status"] == "PARTIAL" for control in controls),
                "not_assessed": sum(control["status"] == "NOT_ASSESSED" for control in controls),
                "potential_control_gaps": sum(
                    control["status"] == "POTENTIAL_CONTROL_GAP" for control in controls
                ),
                "partial_assessments": sum(
                    control["status"] == "PARTIAL_ASSESSMENT" for control in controls
                ),
                "evidence_identified": sum(
                    bool(control["affected_findings"]) for control in controls
                ),
            }
            if counts["potential_control_gaps"]:
                overall_status = "POTENTIAL_CONTROL_GAP"
            elif counts["partial_assessments"]:
                overall_status = "PARTIALLY_ASSESSED"
            elif counts["evidence_identified"]:
                overall_status = "EVIDENCE_IDENTIFIED"
            else:
                overall_status = "NOT_ASSESSED"

            mapping_status = framework["mapping_status"]
            if mapping_status == "NOT_IMPLEMENTED" or (actual_findings and not has_recognized_mapping_data):
                message = "Not enough mapping data to assess this framework"
                overall_status = "NOT_ASSESSED"
                controls = []
                counts = {"passed": 0, "failed": 0, "partial": 0, "not_assessed": 0}
            elif not actual_findings:
                message = "No compliance-impacting findings"
            elif not any(control["affected_findings"] for control in controls):
                message = "No findings in this scan matched the framework's supported mappings"
            elif not controls:
                message = "Not enough mapping data to assess this framework"
            else:
                message = ""

            framework_results.append({
                **framework,
                "overall_status": overall_status,
                "controls_assessed": sum(counts[key] for key in ("passed", "failed", "partial")),
                "potential_control_gaps": counts.get("potential_control_gaps", 0),
                "partial_assessments": counts.get("partial_assessments", 0),
                "passed": counts["passed"],
                "failed": counts["failed"],
                "partial": counts["partial"],
                "not_assessed": counts["not_assessed"],
                "message": message,
                "controls": controls,
            })

        return {
            "scan_id": scan_id,
            "target": target,
            "finding_count": len(actual_findings),
            "frameworks": framework_results,
        }
