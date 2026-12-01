"""PDF report generator for vulnerability findings."""
from __future__ import annotations

from typing import Any, Dict, List, Optional
import datetime
import html as html_mod
import math
import re
from pathlib import Path
from urllib.parse import urlparse
from functools import partial
from collections import defaultdict

from reportlab.lib.pagesizes import letter
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, CondPageBreak, Preformatted, Image as RLImage, KeepTogether,
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from reportlab.lib.units import inch
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from scanner.utils.cvss_calculator import normalize_cvss
from scanner.reporting.pdf_generator_sast_patch import _render_sast_finding
from scanner.reporting.json_export import report_engine_label
from scanner.reporting.compliance_engine import ComplianceEngine
from scanner.utils.redaction import redact, redact_text
from scanner.utils.severity import classify_severity, normalize_severity, severity_from_cvss
from scanner.utils.finding_status import (
    normalize_finding_status,
    summarize_finding_statuses,
)
from scanner.security.risk_engine import SecurityRiskEngine, security_risk_engine

try:
    pdfmetrics.registerFont(TTFont("Helvetica", "Helvetica.ttf"))
except Exception:
    pass


VULN_DESCRIPTIONS = {
    "sqli": (
        "SQL Injection",
        "SQL Injection occurs when user input is directly used in database queries without proper "
        "validation. An attacker can manipulate these queries to access, modify, or delete data "
        "they shouldn't have access to. In severe cases, attackers can gain complete control over "
        "the database.",
    ),
    "xss": (
        "Cross-Site Scripting (XSS)",
        "Cross-Site Scripting allows attackers to inject malicious scripts into web pages viewed "
        "by other users. When a victim visits the affected page, the malicious script executes in "
        "their browser, potentially stealing their login credentials, session tokens, or performing "
        "actions on their behalf.",
    ),
    "idor": (
        "Insecure Direct Object Reference (IDOR)",
        "IDOR vulnerabilities occur when the application exposes direct references to internal "
        "objects (like user IDs or file names) without proper authorization checks. Attackers can "
        "manipulate these references to access data belonging to other users.",
    ),
    "open-redirect": (
        "Open Redirect",
        "Open Redirect vulnerabilities allow attackers to redirect users to malicious websites. "
        "This is commonly used in phishing attacks where victims think they're visiting a trusted "
        "site but are actually redirected to a fake login page designed to steal their credentials.",
    ),
    "command-injection": (
        "Command Injection",
        "Command Injection allows attackers to execute arbitrary operating system commands on the "
        "server. This can lead to complete system compromise, data theft, or using the server as a "
        "launching point for further attacks.",
    ),
    "path-traversal": (
        "Path Traversal",
        "Path Traversal vulnerabilities allow attackers to access files and directories outside the "
        "web root. Attackers can read sensitive configuration files, source code, or system files "
        "like /etc/passwd.",
    ),
    "csrf": (
        "Cross-Site Request Forgery (CSRF)",
        "CSRF tricks authenticated users into performing unwanted actions on a web application. "
        "Attackers can force users to change passwords, transfer funds, or perform other "
        "state-changing operations without their knowledge.",
    ),
    "crypto": (
        "Cryptographic Failures",
        "Cryptographic Failures occur when sensitive data is transmitted or stored without adequate "
        "encryption. This includes using HTTP instead of HTTPS, weak TLS configurations, missing "
        "HSTS, insecure cookie flags, and sensitive data exposed in responses.",
    ),
    "ssrf": (
        "Server-Side Request Forgery (SSRF)",
        "SSRF vulnerabilities allow attackers to induce the server to make HTTP requests to "
        "arbitrary internal or external URLs. This can expose internal services, cloud metadata "
        "endpoints (AWS/GCP/Azure), or be used to bypass firewalls and access controls.",
    ),
    "xxe": (
        "XML External Entity Injection (XXE)",
        "XXE vulnerabilities arise when XML input containing a reference to an external entity is "
        "processed by a weakly configured XML parser. Attackers can use XXE to read local files, "
        "perform SSRF, or in some cases execute remote code.",
    ),
    "ssti": (
        "Server-Side Template Injection (SSTI)",
        "SSTI occurs when user input is embedded directly into a server-side template without "
        "sanitization. Depending on the template engine, this can lead to full remote code "
        "execution on the server.",
    ),
    "header": (
        "Security Misconfiguration — Missing HTTP Headers",
        "Missing or misconfigured HTTP security headers leave applications vulnerable to a range "
        "of attacks including XSS, clickjacking, and SSL stripping.",
    ),
    "vulnerable-component": (
        "Vulnerable and Outdated Components",
        "Using components with known vulnerabilities exposes the application to public exploits. "
        "Attackers actively scan for version disclosures to identify targets.",
    ),
}

REMEDIATIONS = {
    "sqli": [
        "Use parameterized queries / prepared statements",
        "Never concatenate user input into SQL queries",
        "Apply least privilege to database accounts",
        "Enable database error logging (not display)",
    ],
    "xss": [
        "Encode output: htmlspecialchars() / DOMPurify",
        "Add Content-Security-Policy header",
        "Validate input against whitelists",
        "Use auto-escaping template engines",
    ],
    "idor": [
        "Implement proper authorization checks for every resource access",
        "Use indirect references (random tokens instead of sequential IDs)",
        "Verify user ownership of requested resources server-side",
    ],
    "open-redirect": [
        "Validate all redirect URLs against a strict whitelist",
        "Use relative URLs instead of absolute URLs",
        "Avoid passing URLs in parameters when possible",
    ],
    "command-injection": [
        "Never pass user input to system commands",
        "Use safe APIs that don't invoke a shell",
        "Implement strict input validation and sanitization",
    ],
    "path-traversal": [
        "Validate and canonicalize all file paths before use",
        "Use a whitelist of allowed files / directories",
        "Implement proper access controls at OS level",
    ],
    "csrf": [
        "Implement anti-CSRF tokens in all state-changing forms",
        "Use SameSite=Strict cookie attribute",
        "Verify Origin and Referer headers server-side",
    ],
    "crypto": [
        "Enforce HTTPS everywhere — redirect all HTTP to HTTPS",
        "Add HSTS: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
        "Set cookie flags: Secure; HttpOnly; SameSite=Strict",
        "Disable TLS 1.0/1.1 — require TLS 1.2+",
    ],
    "ssrf": [
        "Validate and whitelist all URLs before server-side fetching",
        "Block requests to private IP ranges (RFC1918, 169.254.x.x)",
        "Use a dedicated egress proxy with an allowlist",
        "In cloud environments enforce IMDSv2 (AWS metadata protection)",
    ],
    "xxe": [
        "Disable external entity processing in your XML parser",
        "Use defusedxml (Python) or equivalent safe parser",
        "Use JSON instead of XML where possible",
    ],
    "ssti": [
        "Never pass raw user input to template render functions",
        "Use sandboxed template environments",
        "Validate and sanitize all template variables",
    ],
    "header": [
        "Add Content-Security-Policy: default-src 'self'",
        "Add X-Content-Type-Options: nosniff",
        "Add X-Frame-Options: DENY",
        "Remove Server, X-Powered-By headers",
    ],
    "vulnerable-component": [
        "Maintain an inventory of all third-party dependencies",
        "Use npm audit / pip-audit / OWASP Dependency-Check regularly",
        "Automate dependency updates with Dependabot or Renovate",
        "Remove unused dependencies entirely",
    ],
}

# Per-header remediation — keyed by the finding's 'param' field (the header name).
# Falls back to the generic REMEDIATIONS["header"] if the header isn't listed.
HEADER_REMEDIATION_MAP = {
    "Access-Control-Allow-Origin": [
        "Replace the wildcard (*) with an explicit allowlist of trusted origins",
        "Example: Access-Control-Allow-Origin: https://yourdomain.com",
        "Never combine credentials: true with a wildcard origin",
        "On public APIs that intentionally serve any caller, document the decision and downgrade to Informational",
    ],
    "Content-Security-Policy": [
        "Define a strict CSP: default-src 'self'; script-src 'self'; style-src 'self'",
        "Remove 'unsafe-inline' and 'unsafe-eval' from all directives",
        "Use nonce-based or hash-based CSP for inline scripts",
        "Deploy in report-only mode first (Content-Security-Policy-Report-Only) to avoid breaking pages",
    ],
    "X-Content-Type-Options": [
        "Add the header: X-Content-Type-Options: nosniff",
        "This prevents browsers from MIME-sniffing responses away from the declared Content-Type",
    ],
    "X-Frame-Options": [
        "Add the header: X-Frame-Options: DENY (or SAMEORIGIN if iframing is needed)",
        "Alternatively use CSP frame-ancestors directive: frame-ancestors 'none'",
    ],
    "Referrer-Policy": [
        "Add the header: Referrer-Policy: strict-origin-when-cross-origin",
        "This prevents leaking full URLs in the Referer header to third parties",
    ],
    "Permissions-Policy": [
        "Add a Permissions-Policy header restricting sensitive browser features",
        "Example: Permissions-Policy: camera=(), microphone=(), geolocation=()",
    ],
    "X-XSS-Protection": [
        "Add X-XSS-Protection: 0 (modern recommendation) — rely on CSP instead",
        "Legacy browsers: X-XSS-Protection: 1; mode=block",
    ],
    "Server": [
        "Suppress version information — e.g. ServerTokens Prod (Apache), server_tokens off (nginx)",
        "On cloud platforms (Vercel, Cloudflare) the provider name alone is low risk",
    ],
    "X-Powered-By": [
        "Remove the X-Powered-By header entirely in your framework config",
        "Express.js: app.disable('x-powered-by')  |  PHP: expose_php = Off",
    ],
    "X-AspNet-Version": [
        "Remove the X-AspNet-Version header via web.config: <httpRuntime enableVersionHeader=\"false\" />",
    ],
    "X-Generator": [
        "Remove the X-Generator header — it discloses the CMS/framework in use",
    ],
}

OWASP_MAPPING = {
    "sqli": "A03:2021 – Injection",
    "xss": "A03:2021 – Injection",
    "idor": "A01:2021 – Broken Access Control",
    "open-redirect": "A01:2021 – Broken Access Control",
    "command-injection": "A03:2021 – Injection",
    "path-traversal": "A01:2021 – Broken Access Control",
    "csrf": "A01:2021 – Broken Access Control",
    "ssrf": "A10:2021 – Server-Side Request Forgery",
    "xxe": "A03:2021 – Injection",
    "ssti": "A03:2021 – Injection",
    "header-missing": "A05:2021 – Security Misconfiguration",
    "vulnerable-component": "A06:2021 – Vulnerable and Outdated Components",
}

CWE_MAPPING = {
    "sqli": "CWE-89: SQL Injection",
    "xss": "CWE-79: Cross-Site Scripting",
    "idor": "CWE-639: Insecure Direct Object Reference",
    "open-redirect": "CWE-601: Open Redirect",
    "command-injection": "CWE-78: OS Command Injection",
    "path-traversal": "CWE-22: Path Traversal",
    "csrf": "CWE-352: Cross-Site Request Forgery",
    "ssrf": "CWE-918: Server-Side Request Forgery",
    "xxe": "CWE-611: Improper Restriction of XML External Entity Reference",
    "ssti": "CWE-94: Improper Control of Code Generation",
    "header-info-disclosure-versioned": "CWE-200: Exposure of Sensitive Information",
    "header-info-disclosure-generic": "CWE-200: Exposure of Sensitive Information",
    "header-weak-csp": "CWE-693: Protection Mechanism Failure",
    "header-cors-wildcard": "CWE-942: CORS Misconfiguration",
    "header-cors-wildcard-public": "CWE-942: CORS Misconfiguration",
    "header-cors-reflect-origin": "CWE-942: CORS Misconfiguration",
    "vulnerable-component": "CWE-1035: Using Components with Known Vulnerabilities",
}

SEVERITY_COLORS = {
    "critical":      colors.HexColor("#CC0000"),
    "high":          colors.HexColor("#FF8C00"),
    "medium":        colors.HexColor("#FFD700"),
    "low":           colors.HexColor("#8FB339"),
    "informational": colors.HexColor("#6CB4EE"),
    "not_assessed":  colors.HexColor("#808080"),
}

OWASP_CHECK_MODULES = {
    "A01": ("IDORScanner", "CSRFScanner", "OpenRedirectScanner", "PathTraversalScanner"),
    "A02": ("CryptoScanner",),
    "A03": ("SQLiScanner", "XSSScanner", "CommandInjectionScanner", "XXEScanner", "SSTIScanner"),
    "A05": ("HeaderScanner", "CORSScanner"),
    "A06": ("ComponentScanner",),
    "A10": ("SSRFScanner",),
}

SCANNER_VERSION = "Sentinal X Security Scanner"


def _logo_path() -> str:
    logo = Path(__file__).resolve().parent / "assets" / "sentinal-mark.png"
    return str(logo) if logo.is_file() else ""


def _brand_logo(width: float = 0.62 * inch):
    path = _logo_path()
    if not path:
        return None
    logo = RLImage(path, width=width, height=width)
    logo.hAlign = "LEFT"
    return logo


def _is_sast_finding(f: Dict[str, Any]) -> bool:
    """
    Detect whether a finding came from SAST (Semgrep or SASTScanner).

    FIX: Old code checked f.get('scan_type') == 'SAST' but neither Semgrep
    nor SASTScanner set that field. Now checks 'source' or 'category' instead.
    """
    # Semgrep findings set source="semgrep"
    if f.get('source') == 'semgrep':
        return True
    # SASTScanner findings have category in (secret, code, dependency, config)
    if f.get('category') in ('secret', 'code', 'dependency', 'config'):
        return True
    # Legacy fallback just in case
    if f.get('scan_type') == 'SAST':
        return True
    return False


def _page_footer(canvas, doc, target_url):
    canvas.saveState()
    canvas.setTitle("Sentinal X Security Assessment Report")
    canvas.setAuthor("Sentinal X Security Team")
    canvas.setCreator("Sentinal X")
    canvas.setSubject("Sentinal X vulnerability assessment")
    w, h = letter
    page_num = canvas.getPageNumber()
    canvas.setFont("Helvetica", 9)
    canvas.drawString(inch, 0.5 * inch, f"Generated by {SCANNER_VERSION}")
    canvas.drawRightString(w - inch, 0.5 * inch, f"Page {page_num}")
    if page_num > 1:
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.grey)
        canvas.drawString(inch, h - 0.5 * inch, f"Sentinal X Security Report: {target_url}")
    canvas.restoreState()


def _severity_from_cvss(cvss_score: Any) -> str:
    return severity_from_cvss(cvss_score)


def _overall_risk(findings: List[Dict[str, Any]]) -> str:
    confirmed_severities = [
        _finding_cvss_data(finding)["severity"]
        for finding in findings
        if normalize_finding_status(finding) == "confirmed"
    ]
    requires_review = any(
        normalize_finding_status(finding) in ("suspected", "requires_review")
        and _finding_cvss_data(finding)["severity"]
        in ("critical", "high", "medium")
        for finding in findings
    )
    if "critical" in confirmed_severities:
        return "Critical"
    if "high" in confirmed_severities:
        return "High"
    if requires_review:
        return "Review Required"
    for severity in ("medium", "low", "informational"):
        if severity in confirmed_severities:
            return severity.replace("_", " ").title()
    if any(
        normalize_finding_status(finding) == "observation"
        for finding in findings
    ):
        return "Informational"
    return "Not Assessed"


def _highest_technical_severity(findings: List[Dict[str, Any]]) -> str:
    for severity in ("critical", "high", "medium", "low", "informational"):
        if any(
            normalize_severity(finding.get("severity")) == severity
            for finding in findings
        ):
            return severity.upper()
    return "NOT ASSESSED"


def _owasp_coverage_status(
    category: str,
    findings: List[Dict[str, Any]],
    module_metrics: Dict[str, Any],
    vuln_types: Optional[tuple[str, ...]] = None,
) -> str:
    expected_types = vuln_types or ()
    review_detected = False
    for finding in findings:
        finding_type = str(finding.get("type") or "").lower()
        mapping = str(finding.get("owasp_category") or "").upper()
        if (
            (expected_types and any(value in finding_type for value in expected_types))
            or mapping.startswith(category)
        ):
            status = normalize_finding_status(finding)
            if status == "confirmed":
                return "Findings Detected"
            if status in ("suspected", "requires_review"):
                review_detected = True
    if review_detected:
        return "Requires Review"

    required_modules = OWASP_CHECK_MODULES.get(category, ())
    if not required_modules:
        return "Not Tested"
    metrics_by_name = {
        str(name).casefold(): metrics
        for name, metrics in (module_metrics or {}).items()
        if isinstance(metrics, dict)
    }
    executed = [
        metrics_by_name.get(name.casefold())
        for name in required_modules
    ]
    executed = [
        metric for metric in executed
        if metric and int(metric.get("execution_count", 0) or 0) > 0
    ]
    if not executed:
        return "Not Tested"
    if (
        len(executed) == len(required_modules)
        and all(
            not metric.get("errors")
            and not metric.get("timeouts")
            and not metric.get("timed_out")
            for metric in executed
        )
    ):
        return "Tested — No Findings Detected"
    return "Partial"


def _module_status(metrics: Dict[str, Any]) -> str:
    exec_count = int(metrics.get("execution_count", 0) or 0)
    timed_out = metrics.get("timed_out") or int(metrics.get("timeouts", 0) or 0) > 0
    errors = int(metrics.get("errors", 0) or 0)
    findings = int(metrics.get("findings_generated", 0) or 0)
    status_str = str(metrics.get("status") or "").strip().lower()

    if status_str in ("disabled", "not_configured"):
        return "Disabled"
    if timed_out or status_str in ("timed_out", "timeout"):
        return "Timed out"
    if exec_count > 0:
        if errors and findings:
            return "Partially completed" if status_str == "partially_completed" else "Completed with findings"
        if errors:
            return "Failed"
        if findings > 0:
            return "Completed with findings"
        return "Completed"

    if status_str in ("completed_with_findings", "completed_no_findings", "completed"):
        return "Completed with findings" if findings > 0 else "Completed"
    if status_str == "not_configured":
        return "Not configured"
    if status_str == "not_applicable":
        return "Not applicable"
    if status_str == "partially_completed":
        return "Partially completed"
    if status_str == "failed":
        return "Failed"
    if metrics.get("skipped_reason") or status_str == "skipped":
        return "Skipped"
    return "Not applicable"


def _clean_evidence(evidence: str) -> str:
    if not evidence:
        return "N/A"
    clean = ' '.join(redact_text(
        str(evidence),
        redact_emails=True,
        redact_pii=True,
    ).split())
    clean = clean.replace("Credit card number detected", "Potential payment-card number pattern observed")
    return clean[:200] + "..." if len(clean) > 200 else clean


def _esc(text) -> str:
    """Escape text for safe insertion into ReportLab Paragraph XML."""
    return html_mod.escape("N/A" if text is None or text == "" else str(text), quote=False)


def _display_cvss_score(score: Any) -> str:
    return "Not assessed" if score is None or score == "" else str(score)


def _safe_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value or default)
    except (TypeError, ValueError):
        return default


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _normalize_report_finding(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Accept canonical or legacy finding dictionaries for report rendering."""
    data = redact(
        dict(finding or {}),
        redact_emails=True,
        redact_pii=True,
    )
    data.setdefault("type", data.get("vuln_type") or data.get("category") or "")
    data.setdefault("url", data.get("target_url") or data.get("action") or "")
    data.setdefault("param", data.get("parameter_name") or data.get("parameter") or data.get("sink") or "")
    data.setdefault("evidence", data.get("discovery_evidence") or data.get("message") or "")
    data.setdefault("source", data.get("discovery_method") or "")
    data.setdefault("method", data.get("method") or "GET")
    data.setdefault("payload", data.get("payload_used") or "")
    data.setdefault("title", data.get("title") or data.get("type") or "Finding")
    data.setdefault("metadata", data.get("metadata") or {})
    references = data.get("references") or []
    if isinstance(references, str):
        references = [references]
    data["references"] = list(references)
    confidence = data.get("confidence")
    data["confidence"] = (
        max(0, min(100, int(_safe_float(confidence))))
        if confidence is not None
        else None
    )
    data["severity"] = normalize_severity(data.get("severity"))
    cvss_data = _finding_cvss_data(data)
    data["cvss_score"] = cvss_data["score"]
    data["cvss_vector"] = cvss_data["vector"]
    return data


def _finding_cvss_data(finding: Dict[str, Any]) -> Dict[str, Any]:
    raw_score = finding.get("cvss_score", finding.get("cvss"))
    raw_vector = finding.get("cvss_vector")
    score, vector = normalize_cvss(raw_score, raw_vector)
    raw_sev = finding.get("severity")
    if (not raw_sev or str(raw_sev).lower() in ("unknown", "not_assessed")) and score is not None:
        from scanner.utils.severity import severity_from_cvss
        raw_sev = severity_from_cvss(score)
    severity = classify_severity(raw_sev, score)
    explicit_status = str(finding.get("cvss_assessment_status") or "").strip().lower()
    if explicit_status in ("not_applicable", "unavailable", "not_assessed", "assessed", "score_only"):
        status = explicit_status
    else:
        status = (
            "assessed" if vector
            else "score_only" if score is not None
            else "not_assessed"
        )
    return {
        "score": score,
        "severity": severity,
        "vector": vector,
        "cvss_version": "3.1" if vector else None,
        "status": status,
    }


def _cve_records(finding: Dict[str, Any]) -> List[Dict[str, Any]]:
    metadata = finding.get("metadata") or {}
    if not isinstance(metadata, dict):
        metadata = {}
    records = metadata.get("cve_intelligence") or []
    if isinstance(records, dict):
        records = [records]
    normalized = [dict(record) for record in records if isinstance(record, dict)] if isinstance(records, list) else []
    identifiers = {
        str(record.get("cve_id") or "").upper()
        for record in normalized
        if record.get("cve_id")
    }
    candidates = [
        finding.get("cve_id"),
        metadata.get("cve_id"),
        finding.get("cve"),
        metadata.get("cve"),
    ]
    references = finding.get("references") or []
    candidates.extend([references] if isinstance(references, str) else references)
    for candidate in candidates:
        for cve_id in re.findall(r"CVE-\d{4}-\d{4,}", str(candidate or ""), re.IGNORECASE):
            normalized_id = cve_id.upper()
            if normalized_id not in identifiers:
                identifiers.add(normalized_id)
                normalized.append({"cve_id": normalized_id})
    return normalized


def _is_nuclei_finding(finding: Dict[str, Any]) -> bool:
    return str(finding.get("source") or finding.get("discovery_method") or "").lower() == "nuclei"


def _append_nuclei_cve_summary(story: List[Any], findings: List[Dict[str, Any]], normal, subheading) -> None:
    nuclei_findings = [finding for finding in findings if _is_nuclei_finding(finding)]
    records = {
        str(record.get("cve_id") or "").upper(): record
        for finding in findings
        for record in _cve_records(finding)
        if record.get("cve_id")
    }
    cve_ids = sorted(records)
    if not nuclei_findings and not cve_ids:
        return

    kev_count = sum(1 for record in records.values() if record.get("cisa_kev"))
    epss_hot = sum(1 for record in records.values() if _safe_float(record.get("epss_score")) >= 0.5)
    story.append(Paragraph("<b>Nuclei and CVE Intelligence</b>", subheading))
    story.append(Spacer(1, 4))
    story.append(Paragraph(
        "Nuclei counts include only findings explicitly attributed to that engine. CVE identifiers are linked "
        "from finding metadata or references; enrichment fields are shown only when recorded.",
        normal,
    ))
    story.append(Spacer(1, 6))

    summary_table = Table(
        [
            ["Signal", "Count"],
            ["Nuclei findings", str(len(nuclei_findings))],
            ["Enriched CVEs", str(len(cve_ids))],
            ["CISA KEV matches", str(kev_count)],
            ["EPSS >= 0.500", str(epss_hot)],
        ],
        colWidths=[2.4 * inch, 1.4 * inch],
    )
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.black),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
    ]))
    story.append(summary_table)
    story.append(Spacer(1, 8))

    if cve_ids:
        cve_rows = [["CVE", "CVSS", "EPSS", "KEV", "Priority"]]
        for cve_id in cve_ids[:18]:
            record = records[cve_id]
            cve_rows.append([
                Paragraph(_esc(cve_id), normal),
                Paragraph(
                    _esc("—" if record.get("cvss_score") in (None, "") else _display_cvss_score(record.get("cvss_score"))),
                    normal,
                ),
                Paragraph(
                    f"{_safe_float(record.get('epss_score')):.3f}"
                    if record.get("epss_score") is not None else "—",
                    normal,
                ),
                Paragraph(
                    "yes" if record.get("cisa_kev") is True
                    else "no" if record.get("cisa_kev") is False
                    else "—",
                    normal,
                ),
                Paragraph(
                    _esc(record.get("priority_score") if record.get("priority_score") is not None else "—"),
                    normal,
                ),
            ])
        if len(cve_ids) > 18:
            cve_rows.append([f"+{len(cve_ids) - 18} more", "", "", "", ""])
        cve_table = Table(cve_rows, colWidths=[1.4 * inch, 0.7 * inch, 0.8 * inch, 0.6 * inch, 0.8 * inch])
        cve_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2c3e50")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.black),
            ("FONTSIZE", (0, 0), (-1, -1), 7),
        ]))
        story.append(cve_table)
        story.append(Spacer(1, 12))


def _append_cve_intel_detail(story: List[Any], finding: Dict[str, Any], normal, subheading) -> None:
    records = _cve_records(finding)
    cve_ids = ", ".join(sorted({
        str(record.get("cve_id") or "").upper()
        for record in records
        if record.get("cve_id")
    })) or "No associated CVE identified"
    story.append(Paragraph(f"<b>CVE IDs:</b> {_esc(cve_ids)}", normal))
    if not records:
        return
    story.append(Paragraph("<b>CVE Intelligence:</b>", normal))
    rows = [["CVE", "NVD Severity", "CVSS", "EPSS", "CISA KEV", "Priority"]]
    for record in records[:8]:
        rows.append([
            _esc(record.get("cve_id")),
            _esc(record.get("nvd_severity") or "unknown"),
            _esc("—" if record.get("cvss_score") in (None, "") else _display_cvss_score(record.get("cvss_score"))),
            f"{_safe_float(record.get('epss_score')):.3f}" if record.get("epss_score") is not None else "—",
            "yes" if record.get("cisa_kev") is True else "no" if record.get("cisa_kev") is False else "—",
            _esc(record.get("priority_score") if record.get("priority_score") is not None else "—"),
        ])
    table = Table(rows, colWidths=[1.1 * inch, 1.0 * inch, 0.6 * inch, 0.7 * inch, 0.8 * inch, 0.7 * inch])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2c3e50")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.black),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(table)
    story.append(Spacer(1, 8))
    for record in records[:3]:
        detail = record.get("description") or record.get("cisa_required_action") or ""
        if detail:
            story.append(Paragraph(f"<b>{_esc(record.get('cve_id'))}:</b> {_esc(detail[:700])}", normal))
            story.append(Spacer(1, 4))


def _is_passive_finding(vuln_type: str) -> bool:
    """Return True for findings discovered by inspecting responses, not injecting payloads."""
    passive_prefixes = (
        'header-', 'crypto-missing', 'crypto-weak', 'crypto-insecure',
        'crypto-no-https', 'crypto-invalid', 'vulnerable-component',
    )
    return any(vuln_type.startswith(p) for p in passive_prefixes)


def _get_http_evidence_block(finding: Dict[str, Any]) -> str:
    request = finding.get("http_request") or finding.get("request")
    response = finding.get("http_response") or finding.get("response")

    def format_record(record: Any) -> str:
        if isinstance(record, dict):
            return "\n".join(f"{key}: {value}" for key, value in record.items())
        if isinstance(record, (list, tuple)):
            return "\n".join(str(value) for value in record)
        return str(record or "")

    blocks = []
    if request:
        blocks.append("RECORDED REQUEST:\n" + format_record(request))
    if response:
        blocks.append("RECORDED RESPONSE:\n" + format_record(response))
    evidence = finding.get("evidence")
    if evidence:
        ev_text = str(evidence).replace("Credit card number detected", "Potential payment-card number pattern observed")
        blocks.append("RECORDED EVIDENCE:\n" + ev_text)
    return "\n\n".join(blocks) if blocks else "Evidence: Not available"


def _get_reproduction_steps(vuln_type: str, url: str, param: str, payload: str) -> list:
    if 'sqli' in vuln_type.lower() or 'sql' in vuln_type.lower():
        return [
            "1. Navigate to the vulnerable endpoint",
            f"2. In parameter '{param}', inject: {payload}",
            "3. Observe SQL error message in response",
            "4. Confirm database query manipulation",
        ]
    elif 'xss' in vuln_type.lower():
        return [
            "1. Open the vulnerable page in a browser",
            f"2. Submit the payload in '{param}' field: {payload}",
            "3. Check page source for reflected payload",
            "4. Verify script execution in browser console",
        ]
    elif 'csrf' in vuln_type.lower():
        return [
            "1. Inspect the form submission",
            "2. Verify no anti-CSRF token present",
            "3. Create malicious page with same request",
            "4. Test cross-origin submission",
        ]
    elif 'command' in vuln_type.lower():
        return [
            "1. Access the vulnerable endpoint",
            f"2. Inject command payload in '{param}': {payload}",
            "3. Measure response time (expect delay)",
            "4. Confirm command execution via timing",
        ]
    elif 'header' in vuln_type.lower() or 'cors' in vuln_type.lower():
        return [
            "1. Send a request to the endpoint using: curl -I " + url,
            "2. Inspect the HTTP response headers returned by the server",
            f"3. Verify the presence/value of the '{param}' header",
            "4. Compare against OWASP Secure Headers recommendations",
        ]
    elif 'crypto' in vuln_type.lower():
        return [
            "1. Open the URL in a browser and inspect the connection security (lock icon)",
            f"2. Check for: {param}",
            "3. Use an SSL/TLS analyser (e.g. ssllabs.com) for detailed protocol checks",
            "4. Verify HSTS and cookie Secure flags in browser developer tools",
        ]
    elif 'component' in vuln_type.lower():
        return [
            "1. Inspect HTTP response headers or page source for version banners",
            f"2. Identified component/version: {param}",
            "3. Cross-reference the version against CVE databases (NVD, Snyk, OSV)",
            "4. Upgrade to the latest patched version",
        ]
    else:
        return [
            "1. Navigate to vulnerable endpoint",
            f"2. Manipulate parameter '{param}'",
            "3. Submit malicious payload",
            "4. Observe vulnerability behavior",
        ]


def _finding_reproduction_steps(finding: Dict[str, Any]) -> List[str]:
    steps = (
        finding.get("reproduction_steps")
        or finding.get("steps_to_reproduce")
        or finding.get("steps")
    )
    if isinstance(steps, str):
        steps = [line.strip() for line in steps.splitlines() if line.strip()]
    if isinstance(steps, (list, tuple)):
        return [str(step) for step in steps if step]
    return [
        "Finding-specific reproduction steps were not recorded.",
        "Validate the recorded evidence and status in an authorized environment.",
    ]


def _generate_attack_scenarios(findings: List[Dict[str, Any]]) -> List[dict]:
    scenarios = []

    sqli_findings = [f for f in findings if 'sqli' in f.get('type', '').lower()]
    if sqli_findings:
        scenarios.append({
            'title': 'Database Compromise via SQL Injection',
            'description': (
                'An attacker can exploit the SQL injection vulnerability to extract sensitive data, '
                'including user credentials, payment information, and business-critical records.'
            ),
            'steps': [
                '1. Attacker injects SQL payload to bypass authentication',
                '2. Enumerates database schema using UNION queries',
                '3. Extracts sensitive data (passwords, PII, financial records)',
                '4. Potentially gains administrative access to backend systems',
            ],
            'business_impact': 'Data breach, regulatory fines (GDPR/CCPA), reputational damage',
        })

    xss_findings  = [f for f in findings if 'xss'  in f.get('type', '').lower()]
    csrf_findings = [f for f in findings if 'csrf' in f.get('type', '').lower()]
    if xss_findings and csrf_findings:
        scenarios.append({
            'title': 'Account Takeover via XSS + CSRF Chain',
            'description': (
                'Combining XSS and CSRF vulnerabilities allows an attacker to perform unauthorized '
                'actions on behalf of authenticated users.'
            ),
            'steps': [
                '1. Attacker crafts malicious link with XSS payload',
                '2. Victim clicks link while authenticated',
                '3. XSS payload executes in victim\'s browser',
                '4. CSRF vulnerability allows state-changing requests',
                '5. Attacker gains full control of victim\'s account',
            ],
            'business_impact': 'User account compromise, unauthorized transactions, fraud',
        })

    idor_findings = [f for f in findings if 'idor' in f.get('type', '').lower()]
    if idor_findings:
        scenarios.append({
            'title': 'Unauthorized Data Access via IDOR',
            'description': (
                'Insecure Direct Object Reference vulnerabilities allow attackers to access data '
                'belonging to other users by manipulating object identifiers in requests.'
            ),
            'steps': [
                '1. Attacker identifies sequential/predictable object IDs',
                '2. Enumerates valid IDs to discover other users\' data',
                '3. Accesses sensitive information without authorization',
                '4. Potentially exports entire user database',
            ],
            'business_impact': 'Privacy violations, data leakage, compliance failures',
        })

    return scenarios or [{
        'title': 'Individual Exploitation',
        'description': 'Vulnerabilities can be exploited independently to compromise application security.',
        'steps': ['1. See individual vulnerability details for exploitation steps'],
        'business_impact': 'Varies by vulnerability severity',
    }]


def generate_pdf_report(
    target: str,
    urls: List[str],
    forms: List[Dict[str, Any]],
    findings: List[Dict[str, Any]],
    output_path: str,
    scan_duration: float = 0.0,
    *,
    scan_id: str = "",
    scan_timestamp: Any = None,
    scan_status: str = "",
    profile: str = "",
    scan_type: str = "",
    module_metrics: Dict[str, Any] | None = None,
    repository_metadata: Dict[str, Any] | None = None,
    tech_stack: Dict[str, Any] | None = None,
    scanner_engines: List[str] | None = None,
    risk_assessment: Dict[str, Any] | None = None,
    ai_analysis: Dict[str, Any] | None = None,
    attack_paths: List[Dict[str, Any]] | None = None,
    scan_performance: Dict[str, Any] | None = None,
    api_imports: Dict[str, Any] | None = None,
    api_operation_count: int | None = None,
    api_operation_source: str = "",
    compliance_report: Dict[str, Any] | None = None,
    scan_context: Dict[str, Any] | None = None,
    nuclei_summary: Dict[str, Any] | None = None,
    executive_summary_only: bool = False,
) -> None:
    """Generate a multi-page PDF vulnerability report."""
    findings = [_normalize_report_finding(finding) for finding in (findings or [])]
    if not compliance_report and findings:
        compliance_report = ComplianceEngine().generate_compliance_report(
            findings,
            target=target,
        )

    doc    = SimpleDocTemplate(output_path, pagesize=letter,
                               rightMargin=72, leftMargin=72,
                               topMargin=72, bottomMargin=72)
    styles = getSampleStyleSheet()
    normal     = styles["Normal"]
    heading    = ParagraphStyle("Heading",    parent=styles["Heading1"], alignment=0, fontSize=14)
    subheading = ParagraphStyle("SubHeading", parent=styles["Heading2"], fontSize=12)
    metadata_style = ParagraphStyle(
        "ScanMetadata",
        parent=normal,
        fontSize=8,
        leading=10,
        spaceAfter=0,
    )
    code_style = ParagraphStyle("Code",       parent=styles["Normal"], fontName="Courier",
                                fontSize=8, leftIndent=20)

    story: List[Any] = []
    supplemental_story: List[Any] = []

    # ── Page 1: Executive Summary ──────────────────────────────────────────
    brand_title = ParagraphStyle(
        "SentinalBrandTitle",
        parent=styles["Heading1"],
        fontSize=22,
        leading=24,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=0,
    )
    brand_subtitle = ParagraphStyle(
        "SentinalBrandSubtitle",
        parent=styles["Normal"],
        fontSize=9,
        leading=12,
        textColor=colors.HexColor("#0E7490"),
    )
    logo = _brand_logo(width=0.5 * inch)
    brand_copy = [
        Paragraph("SENTINAL X", brand_title),
        Paragraph("SECURITY SCANNER", brand_subtitle),
    ]
    if logo:
        brand_table = Table([[logo, brand_copy]], colWidths=[0.78 * inch, 5.2 * inch], hAlign="LEFT")
        brand_table.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(brand_table)
    else:
        story.extend(brand_copy)
    story.append(Paragraph("Sentinal X Security Assessment Report", heading))
    story.append(Spacer(1, 6))

    def _fmt_ts(value: Any) -> str:
        if isinstance(value, datetime.datetime):
            return value.isoformat()
        text = str(value or "").strip()
        return text

    scan_ctx = scan_context if isinstance(scan_context, dict) else {}
    scan_details = scan_ctx.get("scan") if isinstance(scan_ctx.get("scan"), dict) else {}
    scan_started_at = _fmt_ts(
        scan_details.get("started_at")
        or scan_details.get("created_at")
        or scan_ctx.get("started_at")
        or scan_ctx.get("created_at")
    )
    scan_completed_at = _fmt_ts(
        scan_details.get("completed_at")
        or scan_ctx.get("completed_at")
    )
    scan_date = _fmt_ts(scan_timestamp) or scan_completed_at or scan_started_at or "Not recorded"
    report_generated_at = _fmt_ts(scan_ctx.get("generated_at")) or datetime.datetime.now(
        datetime.timezone.utc
    ).strftime("%Y-%m-%d %H:%M:%SZ")
    if not scan_duration and scan_details.get("duration_seconds") is not None:
        scan_duration = _safe_float(scan_details.get("duration_seconds"), scan_duration)
    duration_str = ""
    if scan_duration:
        mins, secs = divmod(int(scan_duration), 60)
        duration_str = f"{mins}m {secs}s" if mins else f"{secs}s"
    story.append(Paragraph(f"<b>Target:</b> {_esc(target)}", metadata_style))
    if scan_started_at or scan_completed_at:
        ts_line = (
            f"<b>Scan Started:</b> {_esc(scan_started_at or 'Not recorded')}"
            f"&nbsp;&nbsp;<b>Scan Finished:</b> {_esc(scan_completed_at or 'Not recorded')}"
        )
        story.append(Paragraph(ts_line, metadata_style))
        gen_line = f"<b>Report Generated:</b> {_esc(report_generated_at)}"
        if duration_str:
            gen_line += f"&nbsp;&nbsp;<b>Scan Duration:</b> {_esc(duration_str)}"
        story.append(Paragraph(gen_line, metadata_style))
    else:
        scan_date_line = f"<b>Scan Date:</b> {_esc(scan_date)}&nbsp;&nbsp;<b>Report Generated:</b> {_esc(report_generated_at)}"
        if duration_str:
            scan_date_line += f"&nbsp;&nbsp;<b>Scan Duration:</b> {_esc(duration_str)}"
        story.append(Paragraph(scan_date_line, metadata_style))
    scanner_version = _esc(SCANNER_VERSION)
    if scanner_engines:
        engine_names = list(dict.fromkeys(
            report_engine_label(engine) for engine in scanner_engines if engine
        ))
        if engine_names:
            scanner_version += f" · <b>Engine:</b> {_esc(' + '.join(engine_names))}"
    story.append(Paragraph(f"<b>Scanner Version:</b> {scanner_version}", metadata_style))
    scan_details = []
    if scan_id:
        scan_details.append(f"<b>Scan ID:</b> {_esc(scan_id)}")
    if scan_status:
        scan_details.append(f"<b>Scan Status:</b> {_esc(scan_status)}")
    if profile:
        scan_details.append(f"<b>Profile:</b> {_esc(profile)}")
    if scan_type:
        scan_details.append(f"<b>Scan Type:</b> {_esc(scan_type)}")
    if scan_details:
        story.append(Paragraph("&nbsp;&nbsp;".join(scan_details), metadata_style))
    if tech_stack:
        languages = tech_stack.get("languages") or []
        if not languages and tech_stack.get("primary_language"):
            languages = [tech_stack["primary_language"]]
        frameworks = tech_stack.get("frameworks") or []
        stack_summary = ", ".join(str(item) for item in [*languages, *frameworks])
        if stack_summary:
            story.append(Paragraph(f"<b>Tech Stack:</b> {_esc(stack_summary)}", metadata_style))
    if repository_metadata:
        repository_fields = (
            ("Source", "source_type"),
            ("Branch", "branch"),
            ("Commit", "commit"),
            ("Files scanned", "files_scanned"),
        )
        for label, key in repository_fields:
            value = repository_metadata.get(key)
            if value:
                story.append(Paragraph(f"<b>{label}:</b> {_esc(value)}", metadata_style))
    story.append(Spacer(1, 6))

    total_urls  = len(urls)
    total_forms = len(forms)
    total_vulns = len(findings)
    validation_counts = summarize_finding_statuses(findings)
    total_occurrences = sum(
        max(1, _safe_int(finding.get("occurrence_count"), 1))
        for finding in findings
    )
    story.append(Paragraph("<b>Summary Statistics</b>", subheading))
    telemetry_summary = (scan_performance or {}).get("url_telemetry") or {}
    discovered_url_total = telemetry_summary.get("discovered_url_count")
    stat_rows = [
        ["Metric", "Count"],
        ["Unique Findings", str(total_vulns)],
        ["Total Occurrences", str(total_occurrences)],
        ["Confirmed Vulnerabilities", str(validation_counts["confirmed"])],
        ["Findings Requiring Review", str(validation_counts["review_required"])],
        ["Security Observations", str(validation_counts["observation"])],
        ["Crawled / Retained URLs", str(total_urls)],
    ]
    if discovered_url_total is not None:
        stat_rows.append(["Discovered URLs (Normalized)", str(discovered_url_total)])
    stat_rows.append(["Total Forms", str(total_forms)])
    stat_table = Table(
        stat_rows,
        colWidths=[2.5 * inch, 2.5 * inch],
    )
    stat_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F2942")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("BOX",        (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
        ("GRID",       (0, 0), (-1, -1), 0.35, colors.HexColor("#CBD5E1")),
        ("VALIGN",     (0, 0), (-1, -1), "MIDDLE"),
    ]))
    story.append(stat_table)
    if discovered_url_total is not None:
        story.append(Spacer(1, 4))
        story.append(Paragraph(
            "<i>Note: Crawled/retained URLs reflect targets retained in scan state; normalized discovered URLs "
            "and URL outcome categories (attempted, navigated, tested, skipped, failed) may overlap.</i>",
            ParagraphStyle("StatNote", parent=normal, fontSize=8, leading=10, textColor=colors.HexColor("#475569")),
        ))
    story.append(Spacer(1, 12))

    story.append(Paragraph("<b>Executive Summary</b>", subheading))
    counts = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "informational": 0,
        "not_assessed": 0,
    }
    for finding in findings:
        counts[_finding_cvss_data(finding)["severity"]] += 1
    assessed_count = sum(
        _finding_cvss_data(finding)["status"] == "assessed"
        for finding in findings
    )
    overall = _overall_risk(findings)
    critical_findings = [
        f for f in findings
        if _finding_cvss_data(f)["severity"] == "critical"
        and normalize_finding_status(f) == "confirmed"
    ]
    high_findings = [
        f for f in findings
        if _finding_cvss_data(f)["severity"] == "high"
        and normalize_finding_status(f) == "confirmed"
    ]
    medium_findings = [f for f in findings if _finding_cvss_data(f)["severity"] == "medium"]
    critical_review_findings = [
        f for f in findings
        if _finding_cvss_data(f)["severity"] in ("critical", "high")
        and normalize_finding_status(f) in ("suspected", "requires_review")
    ]
    coverage_clause = ""
    if discovered_url_total is not None and telemetry_summary.get("successfully_tested_url_count") is not None:
        tested_total = telemetry_summary.get("successfully_tested_url_count", 0)
        attempted_total = telemetry_summary.get("attempted_url_count", 0)
        if _safe_int(discovered_url_total) > _safe_int(tested_total):
            coverage_clause = (
                f" Assessment coverage was limited ({tested_total} of {attempted_total} attempted URLs "
                f"and {discovered_url_total} normalized discovered URLs successfully tested); "
                "untested categories and skipped URLs are not verified as secure."
            )
    status_norm = str(scan_status or "").strip().lower()
    if status_norm in {"failed", "partially_completed", "timed_out", "cancelled"}:
        coverage_clause += f" Execution ended with status <b>{_esc(status_norm.replace('_', ' '))}</b>; partial results are preserved."

    if critical_findings:
        summary = (
            f"<b>Critical Risk Identified:</b> The assessment discovered {len(critical_findings)} critical-severity "
            f"confirmed vulnerabilities that pose immediate risk to business operations. <b>Immediate executive action required.</b><br/><br/>"
            f"<b>Business Impact:</b> Potential data breaches, unauthorized access, and regulatory non-compliance.{coverage_clause}"
        )
    elif high_findings:
        summary = (
            f"<b>High-Priority Issues Detected:</b> {len(high_findings)} high-severity confirmed issues require "
            f"immediate attention. These vulnerabilities could enable unauthorized access, data manipulation, "
            f"or service disruption if left unaddressed.{coverage_clause}"
        )
    elif critical_review_findings:
        summary = (
            f"<b>Manual Review Required:</b> {len(critical_review_findings)} finding(s) "
            "have potentially high technical severity but lack confirmed validation. "
            "Review the redacted evidence before treating them as confirmed vulnerabilities "
            f"or assigning an overall Critical risk rating.{coverage_clause}"
        )
    elif medium_findings:
        summary = (
            f"<b>Security Concerns Identified:</b> The assessment identified {len(findings)} issues across "
            f"the target application, including {len(medium_findings)} medium-severity findings.{coverage_clause}"
        )
    elif findings:
        parts = []
        if counts["low"]:
            parts.append(f"{counts['low']} low-severity observation(s)")
        if counts["informational"]:
            parts.append(f"{counts['informational']} informational observation(s)")
        if counts["not_assessed"]:
            parts.append(f"{counts['not_assessed']} unassessed finding(s) requiring review")
        breakdown_text = ", ".join(parts) if parts else f"{len(findings)} finding(s)"
        exec_heading = "Assessment Completed with Observations" if status_norm == "completed" else "Assessment Summary"
        summary = (
            f"<b>{exec_heading}:</b> The assessment recorded {len(findings)} total finding(s) "
            f"({breakdown_text}), with {validation_counts['confirmed']} confirmed vulnerabilities. "
            f"Review unassessed items and apply standard hardening best practices.{coverage_clause}"
        )
    else:
        summary = f"No findings were recorded during this assessment.{coverage_clause}"

    story.append(Paragraph(summary, normal))
    story.append(Spacer(1, 12))

    risk_table_data = [
        ["Risk", "Count"],
        ["Critical", str(counts["critical"])],
        ["High",     str(counts["high"])],
        ["Medium",   str(counts["medium"])],
        ["Low",      str(counts["low"])],
        ["Informational", str(counts["informational"])],
        ["Not Assessed", str(counts["not_assessed"])],
    ]

    risk_table = Table(risk_table_data)
    risk_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
        ("TEXTCOLOR",  (0, 0), (-1, 0), colors.white),
        ("GRID",       (0, 0), (-1, -1), 0.5, colors.black),
    ]))
    story.append(Paragraph("<b>Risk Level Breakdown</b>", subheading))
    story.append(risk_table)
    story.append(Spacer(1, 12))

    story.append(CondPageBreak(2 * inch))
    story.append(Paragraph("<b>Validation Status Distribution</b>", subheading))
    validation_rows = [
        ["Validation Status", "Unique Findings"],
        ["Confirmed", str(validation_counts["confirmed"])],
        ["Suspected", str(validation_counts["suspected"])],
        ["Requires Review", str(validation_counts["requires_review"])],
        ["Observations", str(validation_counts["observation"])],
        ["Rejected", str(validation_counts["rejected"])],
    ]
    validation_table = Table(
        validation_rows,
        colWidths=[2.5 * inch, 2.5 * inch],
        repeatRows=1,
    )
    validation_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#142b45")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.lightgrey),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))
    story.append(validation_table)
    story.append(Spacer(1, 12))

    # Match the Sentinal text-bar chart cleanly using standard ASCII
    story.append(Paragraph("<b>Vulnerability Distribution</b>", subheading))
    story.append(Spacer(1, 6))
    max_count = max(counts.values()) if any(counts.values()) else 1
    severities = ["critical", "high", "medium", "low", "informational", "not_assessed"]
    distribution_rows = []
    for severity in severities:
        count = counts[severity]
        bar_length = int((count / max_count) * 30) if max_count else 0
        distribution_rows.append([
            Paragraph(f"<b>{severity.replace('_', ' ').upper()}</b>", normal),
            Paragraph("█" * bar_length if bar_length else "-", normal),
            Paragraph(str(count), normal),
        ])
    distribution_table = Table(
        distribution_rows,
        colWidths=[1.5 * inch, 3 * inch, 0.5 * inch],
    )
    distribution_table.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.lightgrey),
    ]))
    story.append(distribution_table)
    story.append(Spacer(1, 12))

    story.append(Paragraph(f"<b>Overall Risk Rating:</b> {overall}", normal))
    story.append(Spacer(1, 12))

    main_story = story
    story = supplemental_story
    breakdown = (risk_assessment or {}).get("score_breakdown") or {}
    risk_assessed_count = int(breakdown.get("assessed_finding_count", assessed_count) or 0)
    security_score = (risk_assessment or {}).get("security_score")
    cve_ids = sorted({
        str(record.get("cve_id") or "").upper()
        for finding in findings
        for record in _cve_records(finding)
        if record.get("cve_id")
    })
    nuclei_state = (nuclei_summary or {}).get("status") or "Not recorded"
    if str(nuclei_state).lower() == "not_enabled":
        nuclei_state = "Not enabled"
    effective_assessed = risk_assessed_count if breakdown else assessed_count
    risk_summary_text = (
        f"<b>Security Score:</b> {_esc(security_score if security_score is not None else 'Not assessed')}/100"
        f"&nbsp;&nbsp; <b>Overall Risk:</b> {_esc(overall.upper())}"
        f"&nbsp;&nbsp; <b>CVSS Summary:</b> {effective_assessed}/{len(findings)} findings assessed"
    )
    story.append(Paragraph(risk_summary_text, normal))
    story.append(Paragraph(
        f"<b>CVSS Assessment:</b> {effective_assessed}/{len(findings)} findings have a usable CVSS assessment; "
        f"weighted risk total {breakdown.get('weighted_risk_sum') if breakdown.get('weighted_risk_sum') is not None else 'Not assessed'}; "
        f"risk index {breakdown.get('overall_risk_index') if breakdown.get('overall_risk_index') is not None else 'Not assessed'}.",
        normal,
    ))
    _append_nuclei_cve_summary(story, findings, normal, subheading)
    story.append(Paragraph(
        f"<b>CVE and Nuclei Coverage:</b> <b>Nuclei scan:</b> {_esc(nuclei_state)}. "
        f"<b>CVE identifiers:</b> {len(cve_ids)}. "
        f"{', '.join(cve_ids) if cve_ids else 'No CVE IDs identified.'} "
        f"<b>Highest assigned finding severity:</b> "
        f"{_esc(_highest_technical_severity(findings))}.",
        normal,
    ))
    available_finding_ai = [
        finding.get("ai_analysis")
        for finding in findings
        if isinstance(finding.get("ai_analysis"), dict)
        and finding["ai_analysis"].get("status") == "available"
    ]
    if ai_analysis and ai_analysis.get("status") == "available":
        story.append(Paragraph("<b>AI SECURITY ANALYSIS</b>", subheading))
        story.append(Paragraph("<b>AI-Generated Analysis — Advisory</b>", normal))
        ai_summary = ai_analysis.get("executive_summary") or ai_analysis.get("summary")
        if not ai_summary and available_finding_ai:
            ai_summary = available_finding_ai[0].get("summary")
        story.append(Paragraph(
            f"<b>AI Summary:</b> {_esc(redact_text(str(ai_summary)) if ai_summary else 'Not provided.')}",
            normal,
        ))
        story.append(Paragraph(
            "Scanner severity, CVSS, and validation status remain authoritative; AI-generated content is advisory.",
            normal,
        ))
        for analysis in available_finding_ai:
            for label, key in (
                ("Technical Explanation", "technical_explanation"),
                ("Business Impact", "business_impact"),
                ("Exploit Scenario", "exploit_scenario"),
                ("Developer Fix", "developer_fix"),
            ):
                if analysis.get(key):
                    story.append(Paragraph(
                        f"<b>{label}:</b> {_esc(redact_text(str(analysis[key])))}",
                        normal,
                    ))
            validation_steps = analysis.get("validation_steps") or []
            if validation_steps:
                story.append(Paragraph("<b>Validation Steps</b>", normal))
                for step in validation_steps:
                    story.append(Paragraph(f"• {_esc(redact_text(str(step)))}", normal))
        for label, key in (("AI Key Risks", "key_risks"), ("AI Priority Actions", "priority_actions")):
            values = ai_analysis.get(key) or []
            if values:
                story.append(Paragraph(f"<b>{label}</b>", normal))
                for value in values:
                    story.append(Paragraph(f"• {_esc(redact_text(str(value)))}", normal))
    if attack_paths:
        story.append(Paragraph(
            f"<b>Attack-path analysis:</b> {len(attack_paths)} recorded path(s); "
            "review the linked findings and evidence before treating paths as validated.",
            normal,
        ))
    story = main_story

    # ── OWASP Top 10 Coverage Matrix ──────────────────────────────────────
    story.append(Paragraph("<b>OWASP Top 10 — 2021 Coverage</b>", subheading))
    story.append(Spacer(1, 4))
    _OWASP_CATEGORIES = [
        ("A01", "Broken Access Control",               ["idor", "open-redirect", "csrf", "path-traversal"]),
        ("A02", "Cryptographic Failures",              ["crypto"]),
        ("A03", "Injection",                            ["sqli", "xss", "command-injection", "cmdi", "xxe", "ssti"]),
        ("A04", "Insecure Design",                     []),
        ("A05", "Security Misconfiguration",           ["header"]),
        ("A06", "Vulnerable Components",               ["vulnerable-component"]),
        ("A07", "Auth Failures",                       []),
        ("A08", "Software & Data Integrity",           []),
        ("A09", "Logging & Monitoring Failures",       []),
        ("A10", "SSRF",                                ["ssrf"]),
    ]
    owasp_rows = [["Category", "Status", "Findings"]]
    for code, name, vuln_types in _OWASP_CATEGORIES:
        matched = [f for f in findings
                   if any(vt in f.get('type', '').lower() for vt in vuln_types)] if vuln_types else []
        status = _owasp_coverage_status(code, findings, module_metrics or {}, tuple(vuln_types))
        owasp_rows.append([
            Paragraph(_esc(f"{code}: {name}"), normal),
            Paragraph(status, normal),
            Paragraph(str(len(matched)), normal),
        ])
    owasp_table = Table(
        owasp_rows,
        colWidths=[2.8*inch, 1.5*inch, 0.8*inch],
        repeatRows=1,
    )
    owasp_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
        ("TEXTCOLOR",  (0, 0), (-1, 0), colors.white),
        ("GRID",       (0, 0), (-1, -1), 0.5, colors.black),
        ("FONTSIZE",   (0, 0), (-1, -1), 8),
        ("VALIGN",     (0, 0), (-1, -1), "MIDDLE"),
    ]))
    story.append(owasp_table)
    story.append(Spacer(1, 12))

    # ── Findings Summary Table ────────────────────────────────────────────
    if findings:
        story.append(CondPageBreak(3 * inch))
        story.append(Paragraph("<b>Findings Summary</b>", subheading))
        story.append(Spacer(1, 4))
        summary_style = ParagraphStyle(
            "FindingSummaryCell",
            parent=normal,
            fontSize=8,
            leading=10,
            wordWrap="CJK",
        )
        summary_header_style = ParagraphStyle(
            "FindingSummaryHeader",
            parent=summary_style,
            fontName="Helvetica-Bold",
        )
        summary_rows = [[
            Paragraph("#", summary_header_style),
            Paragraph("Type", summary_header_style),
            Paragraph("Severity", summary_header_style),
            Paragraph("CVSS", summary_header_style),
            Paragraph("Parameter", summary_header_style),
            Paragraph("URL", summary_header_style),
        ]]
        for idx, f in enumerate(findings, 1):
            cvss_data = _finding_cvss_data(f)
            finding_type = str(f.get("type") or "Finding")
            finding_url = urlparse(str(f.get("url") or f.get("action") or "")).path or "/"
            param = str(f.get("param") or f.get("parameter_name") or "Not recorded")
            summary_rows.append([
                Paragraph(str(idx), summary_style),
                Paragraph(_esc(finding_type), summary_style),
                Paragraph(_esc(cvss_data["severity"].replace("_", " ").title()), summary_style),
                Paragraph(_esc(_display_cvss_score(cvss_data["score"])), summary_style),
                Paragraph(_esc(param), summary_style),
                Paragraph(_esc(finding_url), summary_style),
            ])
        summary_table = Table(
            summary_rows,
            colWidths=[0.3 * inch, 1.35 * inch, 0.9 * inch, 0.9 * inch, 1.25 * inch, 1.8 * inch],
            repeatRows=1,
            splitInRow=1,
        )
        summary_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F2942")),
            ("TEXTCOLOR",  (0, 0), (-1, 0), colors.white),
            ("GRID",       (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ("FONTSIZE",   (0, 0), (-1, -1), 8),
            ("VALIGN",     (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(summary_table)
        story.append(Spacer(1, 12))
        main_story = story
        story = supplemental_story
        risk_profile = (
            f"{security_score} ({risk_assessed_count}/{len(findings)} risk-assessed)"
            if security_score is not None
            else f"Not assessed ({risk_assessed_count}/{len(findings)} risk-assessed)"
        )
        overview = Table(
            [[
                Paragraph("<b>Risk Overview</b>", normal),
                Paragraph(_esc(risk_profile), normal),
                Paragraph(f"<b>Overall:</b> {_esc(overall.upper())}", normal),
            ]],
            colWidths=[1.75 * inch, 1.55 * inch, 3.2 * inch],
        )
        overview.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.5, colors.lightgrey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(overview)
        distribution_rows = [["Risk Distribution", "Count"]]
        distribution_rows.extend([
            [severity.replace("_", " ").title(), str(counts[severity])]
            for severity in ("critical", "high", "medium", "low", "informational", "not_assessed")
        ])
        distribution_summary = Table(
            distribution_rows,
            colWidths=[1.10 * inch, 0.45 * inch],
        )
        distribution_summary.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.lightgrey),
        ]))
        story.append(distribution_summary)
        top_risks_rows = [[
            Paragraph("<b>Top Risks</b>", normal),
            Paragraph("<b>Count</b>", normal),
        ]]
        top_risks_rows.extend([
            [Paragraph(severity.replace("_", " ").title(), normal), Paragraph(str(counts[severity]), normal)]
            for severity in ("critical", "high", "medium", "low", "informational", "not_assessed")
            if counts[severity]
        ])
        top_risks = Table(top_risks_rows, colWidths=[2.25 * inch, 0.95 * inch])
        top_risks.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.lightgrey),
        ]))
        story.append(top_risks)
        finding_risk_rows = [[
            "Finding", "Severity", "CVSS", "Risk", "Level", "Pri.", "Occ.",
        ]]
        risk_cell_style = ParagraphStyle(
            "FindingRiskCell",
            parent=normal,
            fontSize=8,
            leading=9,
        )
        for finding in findings:
            cvss_data = _finding_cvss_data(finding)
            severity = cvss_data["severity"].replace("_", " ").title()
            risk_value = _display_cvss_score(cvss_data["score"])
            risk_level = str(finding.get("risk_level") or "Not assessed").replace("_", " ").title()
            priority = str(finding.get("priority") or "—").replace("_", " ").title()
            finding_risk_rows.append([
                Paragraph(_esc(finding.get("title") or finding.get("type") or "Finding"), risk_cell_style),
                Paragraph(_esc(severity), risk_cell_style),
                Paragraph(_esc(_display_cvss_score(cvss_data["score"])), risk_cell_style),
                Paragraph(_esc(risk_value), risk_cell_style),
                Paragraph(_esc(risk_level), risk_cell_style),
                Paragraph(_esc(priority), risk_cell_style),
                Paragraph(_esc(finding.get("occurrence_count") or 1), risk_cell_style),
            ])
        finding_risk_table = Table(
            finding_risk_rows,
            colWidths=[1.95 * inch, 0.7 * inch, 0.9 * inch, 0.85 * inch, 0.85 * inch, 0.75 * inch, 0.5 * inch],
            repeatRows=1,
            splitInRow=1,
        )
        finding_risk_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.lightgrey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
        ]))
        story.append(finding_risk_table)
        story = main_story

    if not findings:
        main_story = story
        story = supplemental_story
        overview = Table(
            [[
                Paragraph("<b>Risk Overview</b>", normal),
                Paragraph("Not assessed (0/0 risk-assessed)", normal),
                Paragraph(f"<b>Overall:</b> {_esc(overall.upper())}", normal),
            ]],
            colWidths=[1.75 * inch, 1.55 * inch, 3.2 * inch],
        )
        overview.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.5, colors.lightgrey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(overview)
        distribution_summary = Table(
            [["Risk Distribution", "Count"]]
            + [[severity.replace("_", " ").title(), str(count)] for severity, count in counts.items()],
            colWidths=[1.10 * inch, 0.45 * inch],
        )
        distribution_summary.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.lightgrey),
        ]))
        story.append(distribution_summary)
        top_risks_header_style = ParagraphStyle("TopRisksHeader", parent=normal, fontName="Helvetica-Bold", textColor=colors.white, fontSize=9, leading=11)
        top_risks = Table(
            [[Paragraph("<b>Top Risks</b>", top_risks_header_style), Paragraph("<b>Count</b>", top_risks_header_style)]]
            + [
                [Paragraph(severity.replace("_", " ").title(), normal), Paragraph(str(count), normal)]
                for severity, count in counts.items()
                if count
            ],
            colWidths=[2.25 * inch, 0.95 * inch],
        )
        top_risks.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F2942")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
        ]))
        story.append(top_risks)
        story = main_story

    # Methodology & Scope
    story.append(PageBreak())
    story.append(Paragraph("Methodology &amp; Scope", heading))
    story.append(Spacer(1, 6))
    story.append(Paragraph(
        "<b>Testing Approach:</b> This assessment was conducted using automated Dynamic Application "
        "Security Testing (DAST). The scanner employs the headless Omen browser engine to "
        "crawl the target, including full JavaScript rendering for Single Page Applications (SPAs). "
        "Network-level interception captures all fetch/XHR API endpoints, which are then tested "
        "alongside traditional HTML forms.",
        normal,
    ))
    story.append(Spacer(1, 6))
    story.append(Paragraph(
        "<b>Standards:</b> Findings are mapped to the OWASP Top 10 (2021), CWE, and scored using "
        "CVSS v3.1. The assessment covers injection flaws (SQL, XSS, Command, SSTI, XXE), "
        "access control (IDOR, CSRF, Open Redirect, Path Traversal), cryptographic failures, "
        "security misconfigurations (HTTP headers, CORS), server-side request forgery (SSRF), "
        "and vulnerable third-party components.",
        normal,
    ))
    story.append(Spacer(1, 6))
    story.append(Paragraph(
        "<b>Limitations:</b> This automated scan does not replace manual penetration testing. "
        "Business logic flaws, authentication bypass, and privilege escalation vulnerabilities "
        "typically require human analysis. Rate limiting, WAF rules, or CAPTCHAs may reduce coverage.",
        normal,
    ))
    story.append(Spacer(1, 8))

    story.append(Paragraph("<b>Scoring Models and Thresholds:</b>", normal))
    story.append(Spacer(1, 4))
    scoring_explanation = (
        "Sentinal X maintains a strict distinction between <b>Technical Severity</b> (intrinsic exploitability) "
        "and <b>Business Risk</b> (contextualized organizational impact):<br/>"
        "• <b>Official FIRST CVSS v3.1 Scale:</b> Critical (9.0–10.0), High (7.0–8.9), Medium (4.0–6.9), "
        "Low (0.1–3.9), None (0.0). Scored strictly using validated vectors without artificial inflation.<br/>"
        "• <b>Organizational Business Risk Scale (0–100):</b> Critical (≥90), High (≥70), Medium (≥40), "
        "Low (≥1), Info (0 / observations). Incorporates verified exposure factor and occurrence density "
        "(formula: <i>round(min(100, CVSS × 10 × (1 + min(occurrences - 1, 4) × 0.05)))</i>). "
        "Observations lacking verified exploitability are never assigned fabricated CVSS base scores and "
        "default to informational business risk."
    )
    story.append(Paragraph(scoring_explanation, normal))
    story.append(Spacer(1, 12))

    main_story = story
    story = supplemental_story
    if module_metrics:
        story.append(Paragraph("<b>Scanner / Module Coverage</b>", subheading))
        module_rows = [["Module", "Status", "Executions", "Findings", "Errors", "Timeouts", "Duration"]]
        for module_name, metrics in sorted(module_metrics.items()):
            if not isinstance(metrics, dict):
                continue
            module_rows.append([
                Paragraph(_esc(module_name), normal),
                Paragraph(_esc(_module_status(metrics)), normal),
                Paragraph(_esc(metrics.get("execution_count", 0)), normal),
                Paragraph(_esc(metrics.get("findings_generated", 0)), normal),
                Paragraph(_esc(metrics.get("errors", 0)), normal),
                Paragraph(_esc(metrics.get("timeouts", 0)), normal),
                Paragraph(_esc(metrics.get("duration_seconds", "—")), normal),
            ])
        if len(module_rows) > 1:
            module_table = Table(
                module_rows,
                colWidths=[1.85 * inch, 1.0 * inch, 0.55 * inch, 0.5 * inch, 0.45 * inch, 0.55 * inch, 0.6 * inch],
                repeatRows=1,
            )
            module_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F2942")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("FONTSIZE", (0, 0), (-1, -1), 7),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]))
            story.append(module_table)
            story.append(Spacer(1, 12))
    story = main_story

    # Compliance Reference
    story.append(Paragraph("<b>Compliance Reference</b>", subheading))
    compliance_rows = [
        ["Standard", "Relevant Controls"],
        ["PCI DSS 4.0", "Req 6.2 (Secure Development), Req 6.4 (Public-Facing App Protection)"],
        ["SOC 2", "CC6.1 (Logical Access), CC7.1 (System Monitoring)"],
        ["ISO 27001:2022", "A.8.26 (Application Security), A.8.28 (Secure Coding)"],
        ["NIST 800-53", "SA-11 (Developer Security Testing), SI-10 (Input Validation)"],
        ["GDPR", "Art. 32 (Security of Processing), Art. 25 (Data Protection by Design)"],
    ]
    compliance_table = Table(compliance_rows, colWidths=[1.5*inch, 4*inch])
    compliance_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
        ("TEXTCOLOR",  (0, 0), (-1, 0), colors.white),
        ("GRID",       (0, 0), (-1, -1), 0.5, colors.black),
        ("FONTSIZE",   (0, 0), (-1, -1), 8),
    ]))
    story.append(compliance_table)
    story.append(Spacer(1, 12))

    main_story = story
    story = supplemental_story
    if scan_performance:
        telemetry = scan_performance.get("url_telemetry") or {}
        definitions = telemetry.get("definitions") or {}
        telemetry_rows = [["Outcome", "Count", "Definition"]]
        outcome_labels = (
            ("Discovered", "discovered_url_count"),
            ("Attempted", "attempted_url_count"),
            ("Navigated", "navigated_url_count"),
            ("Successfully Tested", "successfully_tested_url_count"),
            ("Skipped", "skipped_url_count"),
            ("Failed", "failed_url_count"),
            ("Partial Failure", "partial_failure_url_count"),
        )
        for label, key in outcome_labels:
            if key in telemetry:
                telemetry_rows.append([
                    Paragraph(_esc(label), normal),
                    Paragraph(_esc(telemetry.get(key, 0)), normal),
                    Paragraph(_esc(definitions.get(key, "")), normal),
                ])
        for label, key in (("Skip Reasons", "skip_reasons"), ("Failure Reasons", "failure_reasons")):
            reasons = telemetry.get(key) or {}
            for reason, count in sorted(reasons.items()):
                telemetry_rows.append([
                    Paragraph(_esc(f"{label}: {reason}"), normal),
                    Paragraph(_esc(count), normal),
                    Paragraph(_esc(definitions.get(key, "")), normal),
                ])
        if len(telemetry_rows) > 1:
            story.append(Paragraph("<b>URL Outcome Telemetry</b>", subheading))
            telemetry_table = Table(telemetry_rows, colWidths=[1.45 * inch, 0.55 * inch, 4.0 * inch], repeatRows=1)
            telemetry_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.black),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]))
            story.append(telemetry_table)
        stages = scan_performance.get("stage_seconds") or {}
        performance_metrics = {
            str(stage): f"{_safe_float(seconds):.3f}s"
            for stage, seconds in stages.items()
        }
        for key, label in (
            ("api_request_count", "Api Request Count"),
            ("browser_request_count", "Browser Request Count"),
            ("browser_policy_validation_count", "Browser Policy Validation Count"),
        ):
            if scan_performance.get(key) is not None:
                performance_metrics[label] = str(scan_performance[key])
        if performance_metrics:
            story.append(Paragraph("<b>Scan Performance by Stage</b>", subheading))
            story.append(Paragraph(
                "<i>Note: Individual stage durations may overlap or run concurrently (e.g., crawler and Omen browser engine) "
                "and should not be summed to compute total wall-clock scan duration.</i>",
                ParagraphStyle("PerfNote", parent=normal, fontSize=8, leading=10, textColor=colors.HexColor("#475569")),
            ))
            story.append(Spacer(1, 4))
            performance_rows = [["Metric", "Value"]]
            performance_rows.extend([
                [Paragraph(_esc(metric), normal), Paragraph(_esc(value), normal)]
                for metric, value in sorted(performance_metrics.items())
            ])
            performance_table = Table(performance_rows, colWidths=[3.0 * inch, 2.0 * inch], repeatRows=1)
            performance_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.black),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]))
            story.append(performance_table)

    if api_operation_count is not None or api_imports:
        story.append(Paragraph("<b>API Security Coverage</b>", subheading))
        api_val = f"{api_operation_count if api_operation_count is not None else 0}" + (f" ({api_operation_source})" if api_operation_source else "")
        api_table = Table([
            ["Metric", "Value"],
            ["Authorized API operations", api_val],
        ])
        api_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.black),
        ]))
        story.append(api_table)

    if compliance_report:
        frameworks = compliance_report.get("frameworks") or []
        comp_header_style = ParagraphStyle("CompHeader", parent=normal, fontName="Helvetica-Bold", textColor=colors.white, fontSize=8, leading=10)
        compliance_rows = [[
            Paragraph("<b>Framework / Control</b>", comp_header_style),
            Paragraph("<b>Status</b>", comp_header_style),
            Paragraph("<b>Linked Findings &amp; Evidence Reference</b>", comp_header_style),
        ]]
        for framework in frameworks:
            framework_name = str(framework.get("name") or "Framework")
            controls = framework.get("controls") or []
            if not controls:
                compliance_rows.append([
                    Paragraph(_esc(framework_name), normal),
                    Paragraph(
                        _esc(str(framework.get("overall_status") or "NOT_ASSESSED").replace("_", " ").title()),
                        normal,
                    ),
                    Paragraph(_esc(framework.get("coverage_note") or ""), normal),
                ])
            for control in controls:
                related = []
                for item in control.get("affected_findings") or []:
                    ev_short = _clean_evidence(item.get("evidence") or "") if item.get("evidence") else "Not recorded"
                    if len(ev_short) > 100:
                        ev_short = ev_short[:97] + "..."
                    fid = str(item.get("finding_id") or "").strip()
                    prefix = f"[{_esc(fid)}] " if fid else ""
                    related.append(
                        f"{prefix}{_esc(item.get('title') or 'Finding')} "
                        f"({_esc(item.get('severity') or 'Not assessed')}) — "
                        f"{_esc(ev_short)}"
                    )
                compliance_rows.append([
                    Paragraph(
                        f"{_esc(framework_name)} — {_esc(control.get('control_id') or control.get('control') or '')}",
                        normal,
                    ),
                    Paragraph(
                        _esc(str(control.get("status") or "NOT_ASSESSED").replace("_", " ").title()),
                        normal,
                    ),
                    Paragraph("<br/>".join(related) if related else "No linked findings in this scan.", normal),
                ])
        if len(compliance_rows) > 1:
            story.append(Paragraph("<b>Finding-backed Compliance Mapping Status</b>", subheading))
            story.append(Paragraph(
                "These are scan finding mappings, not a compliance certification. See Detailed Findings for full remediation steps.",
                normal,
            ))
            compliance_mapping_table = Table(
                compliance_rows,
                colWidths=[1.9 * inch, 1.15 * inch, 3.45 * inch],
                repeatRows=1,
                splitInRow=1,
            )
            compliance_mapping_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F2942")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]))
            story.append(compliance_mapping_table)
    story = main_story

    # Keep the Sentinal section in the core report without inventing attack paths.
    story.append(Spacer(1, 8))
    story.append(Paragraph("Potential Attack Scenarios", heading))
    story.append(Spacer(1, 6))
    if attack_paths:
        story.append(Paragraph(
            "Each path is derived from recorded finding evidence; speculative paths are not treated as confirmed.",
            normal,
        ))
        story.append(Spacer(1, 12))
    else:
        story.append(Paragraph(
            "No evidence-backed attack paths were recorded for this scan.",
            normal,
        ))

    if attack_paths:
        for idx, path in enumerate(attack_paths, 1):
            if not isinstance(path, dict):
                continue
            entry = path.get("entry_point") or {}
            story.append(Paragraph(
                f"<b>Scenario {idx}: {_esc(path.get('title') or 'Evidence-backed attack path')}</b>",
                subheading,
            ))
            story.append(Spacer(1, 6))
            story.append(Paragraph(
                f"<b>Status:</b> {_esc(path.get('status') or 'Not recorded')} "
                f"&nbsp; <b>Confidence:</b> {_esc(path.get('confidence') if path.get('confidence') is not None else 'Not assessed')}%",
                normal,
            ))
            story.append(Spacer(1, 6))
            story.append(Paragraph(f"<b>Description:</b> {_esc(path.get('description') or 'Not recorded')}", normal))
            story.append(Paragraph(
                f"<b>Entry point:</b> {_esc(entry.get('method') or 'Not recorded')} "
                f"{_esc(entry.get('url') or 'Not recorded')} "
                f"{_esc(entry.get('parameter') or '')}",
                normal,
            ))
            for node in path.get("nodes") or []:
                if isinstance(node, dict) and node.get("label"):
                    story.append(Paragraph(f"• {_esc(node['label'])}", normal))
            for evidence in path.get("evidence") or []:
                if isinstance(evidence, dict) and evidence.get("excerpt"):
                    story.append(Paragraph(
                        f"<b>Evidence:</b> {_esc(redact_text(str(evidence['excerpt'])))}",
                        normal,
                    ))
            story.append(Spacer(1, 6))
            if path.get("impact"):
                story.append(Paragraph(f"<b>Potential Impact:</b> {_esc(path['impact'])}", normal))
            if path.get("remediation_summary"):
                story.append(Paragraph(
                    f"<b>Remediation:</b> {_esc(path['remediation_summary'])}",
                    normal,
                ))
            story.append(Spacer(1, 12))

    # Confidence methodology
    story.append(Spacer(1, 8))
    story.append(Paragraph("Confidence Calculation Methodology", heading))
    story.append(Spacer(1, 6))
    confidence_table = Table([
        ["Criteria",                                    "Confidence"],
        ["Payload Reflected in Response",               "+40%"],
        ["Error-Based Confirmation (SQL, etc.)",        "+40%"],
        ["Reproducible Across Multiple Tests",          "+20%"],
        ["Time-Based Detection (Command Injection)",    "+30%"],
        ["Missing Security Control (CSRF)",             "Base 80%"],
    ], colWidths=[3.5*inch, 2*inch], repeatRows=1)
    confidence_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
        ("TEXTCOLOR",  (0, 0), (-1, 0), colors.white),
        ("GRID",       (0, 0), (-1, -1), 0.5, colors.black),
        ("VALIGN",     (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(confidence_table)
    story.append(Spacer(1, 12))
    story.append(Paragraph(
        "<b>Confidence Ranges:</b><br/>"
        "• 95-100%: High confidence — strong evidence; validation status is reported separately<br/>"
        "• 80-94%:  Medium-high — Strong indicators present<br/>"
        "• 60-79%:  Medium — Circumstantial evidence<br/>"
        "• Below 60%: Low — Requires manual validation",
        normal
    ))
    story.append(Spacer(1, 12))

    if not executive_summary_only:
        # Table of Contents
        story.append(Spacer(1, 8))
        story.append(Paragraph("<b>Table of Contents</b>", subheading))
        if findings:
            for idx, f in enumerate(findings, 1):
                title = f.get("title") or f"{f.get('type', '').upper()} - {f.get('param', '')}"
                story.append(Paragraph(f"{idx}. {_esc(title)}", normal))
        else:
            story.append(Paragraph("No findings to report.", normal))

        story.append(PageBreak())

    # ── Detailed findings ──────────────────────────────────────────────────
    for idx, f in enumerate([] if executive_summary_only else findings, 1):
        if idx > 1:
            story.append(CondPageBreak(3.25 * inch))

        # ── SAST findings (Semgrep or SASTScanner) ─────────────────────────
        # FIX: was checking f.get('scan_type') == 'SAST' which was never set.
        #      Now uses _is_sast_finding() which checks source + category.
        if _is_sast_finding(f):
            story += _render_sast_finding(f, styles, normal, heading, code_style)
            continue

        # ── DAST findings ──────────────────────────────────────────────────
        vtype = f.get("type", "").lower()
        kind  = "Other"
        owasp = ""
        cwe   = ""
        desc  = ""
        rems: List[str] = []

        if "sqli" in vtype or "error-based" in vtype or "boolean-blind" in vtype or "time-based" in vtype:
            kind  = "SQL Injection"
            owasp = "A03:2021 – Injection"
            cwe   = "CWE-89: SQL Injection"
            desc  = VULN_DESCRIPTIONS["sqli"][1]
            rems  = REMEDIATIONS["sqli"]
        elif "xss" in vtype:
            kind  = "Cross-Site Scripting"
            owasp = "A03:2021 – Injection"
            cwe   = "CWE-79: Cross-Site Scripting"
            desc  = VULN_DESCRIPTIONS["xss"][1]
            rems  = REMEDIATIONS["xss"]
        elif "idor" in vtype:
            kind  = "Insecure Direct Object Reference"
            owasp = "A01:2021 – Broken Access Control"
            cwe   = "CWE-639: IDOR"
            desc  = VULN_DESCRIPTIONS["idor"][1]
            rems  = REMEDIATIONS["idor"]
        elif "command" in vtype or "cmdi" in vtype:
            kind  = "Command Injection"
            owasp = "A03:2021 – Injection"
            cwe   = "CWE-78: OS Command Injection"
            desc  = VULN_DESCRIPTIONS.get("command-injection", ("", ""))[1]
            rems  = REMEDIATIONS.get("command-injection", [])
        elif "redirect" in vtype:
            kind  = "Open Redirect"
            owasp = "A01:2021 – Broken Access Control"
            cwe   = "CWE-601: Open Redirect"
            desc  = VULN_DESCRIPTIONS["open-redirect"][1]
            rems  = REMEDIATIONS["open-redirect"]
        elif "csrf" in vtype:
            kind  = "Cross-Site Request Forgery"
            owasp = "A01:2021 – Broken Access Control"
            cwe   = "CWE-352: CSRF"
            desc  = VULN_DESCRIPTIONS.get("csrf", ("", ""))[1]
            rems  = REMEDIATIONS.get("csrf", [])
        elif "crypto" in vtype:
            kind  = "Cryptographic Failure"
            owasp = OWASP_MAPPING.get(vtype, "A02:2021 – Cryptographic Failures")
            cwe   = CWE_MAPPING.get(vtype, "CWE-319: Cleartext Transmission")
            desc  = VULN_DESCRIPTIONS["crypto"][1]
            rems  = REMEDIATIONS["crypto"]
        elif "ssrf" in vtype:
            kind  = "Server-Side Request Forgery (SSRF)"
            owasp = "A10:2021 – Server-Side Request Forgery"
            cwe   = "CWE-918: Server-Side Request Forgery"
            desc  = VULN_DESCRIPTIONS["ssrf"][1]
            rems  = REMEDIATIONS["ssrf"]
        elif "xxe" in vtype:
            kind  = "XML External Entity Injection (XXE)"
            owasp = "A03:2021 – Injection"
            cwe   = "CWE-611: XML External Entity"
            desc  = VULN_DESCRIPTIONS["xxe"][1]
            rems  = REMEDIATIONS["xxe"]
        elif "ssti" in vtype:
            kind  = "Server-Side Template Injection (SSTI)"
            owasp = "A03:2021 – Injection"
            cwe   = "CWE-94: Code Injection"
            desc  = VULN_DESCRIPTIONS["ssti"][1]
            rems  = REMEDIATIONS["ssti"]
        elif "header" in vtype:
            if 'wildcard-public' in vtype or 'cors' in vtype:
                kind = "CORS Observation" if 'wildcard-public' in vtype else "CORS Misconfiguration"
                desc = (
                    "The endpoint returned a wildcard Access-Control-Allow-Origin: * header. "
                    "This permits non-credentialed cross-origin reads; sensitive data exposure was not established."
                    if 'wildcard-public' in vtype
                    else "Cross-Origin Resource Sharing (CORS) headers may permit unintended cross-origin access."
                )
            elif 'generic' in vtype:
                kind = "Informational — HTTP Header"
                desc = "The response includes a technology-identifying header without version details; version-specific exposure was not established."
            elif 'csp' in vtype:
                kind = "Weak Content Security Policy"
                desc = VULN_DESCRIPTIONS["header"][1]
            elif 'versioned' in vtype:
                kind = "Server Version Disclosure"
                desc = "The response header discloses specific software version information that can aid attacker reconnaissance."
            else:
                kind = "Security Misconfiguration — Missing HTTP Header"
                desc = VULN_DESCRIPTIONS["header"][1]
            owasp = OWASP_MAPPING.get(vtype, "A05:2021 – Security Misconfiguration")
            cwe   = CWE_MAPPING.get(vtype, "CWE-693: Protection Mechanism Failure")
            # Dynamic per-header remediation instead of generic block
            header_param = f.get('param', '')
            rems  = HEADER_REMEDIATION_MAP.get(header_param, REMEDIATIONS["header"])
        elif "vulnerable-component" in vtype:
            kind  = "Vulnerable and Outdated Component"
            owasp = "A06:2021 – Vulnerable and Outdated Components"
            cwe   = "CWE-1035: Using Components with Known Vulnerabilities"
            desc  = VULN_DESCRIPTIONS["vulnerable-component"][1]
            rems  = REMEDIATIONS["vulnerable-component"]

        if _is_nuclei_finding(f) and kind == "Other":
            kind = f.get("title") or "Nuclei Template Match"
            desc = "A ProjectDiscovery Nuclei template matched this target and was imported into Sentinal X as evidence-backed coverage."
        if f.get("owasp_category"):
            owasp = f.get("owasp_category")
        if f.get("cwe"):
            cwe = f.get("cwe")
        stored_rem = str(f.get("remediation") or "").strip()
        _generic_fallback_rem = "Validate the finding manually, then apply input validation, output encoding, and least privilege as appropriate."
        if stored_rem and not (stored_rem == _generic_fallback_rem and ("hsts" in vtype or "cors" in vtype or "header" in vtype)):
            rems = [stored_rem]
        elif "hsts" in vtype:
            rems = ["Enforce HTTPS and configure Strict-Transport-Security (e.g., max-age=31536000; includeSubDomains) on HTTPS responses."]
        if f.get("description"):
            stored_desc = str(f["description"])
            if not ("Missing or misconfigured HTTP security headers" in stored_desc and ("cors" in vtype or "generic" in vtype)):
                desc = stored_desc
        if not desc:
            desc = "Finding description was not recorded; review the evidence and validation status."
        if not rems:
            rems = ["No finding-specific remediation was recorded."]

        param       = f.get('param', 'unknown') or 'unknown'
        raw_params  = param
        param_list  = [p.strip() for p in raw_params.split(',')]
        display_params = ', '.join(param_list[:4])
        if len(param_list) > 4:
            display_params += f' (+{len(param_list)-4} more)'

        url_path    = urlparse(f.get('url', '')).path or 'unknown'
        short_param = param_list[0] if param_list else param
        if len(param_list) > 1:
            short_param += f' +{len(param_list)-1}'
        finding_title = f.get("title")
        title = (
            f"{_esc(finding_title)} ({_esc(url_path[:40])})"
            if finding_title
            else f"{kind} — {_esc(short_param)} ({_esc(url_path[:40])})"
        )
        cvss_data = _finding_cvss_data(f)

        story.append(Paragraph(title, heading))
        story.append(Spacer(1, 4))

        cell_style  = ParagraphStyle("CellStyle", parent=normal, fontSize=9, leading=12, wordWrap='CJK')
        affected_urls = f.get('affected_urls', [])
        if not isinstance(affected_urls, list):
            affected_urls = []
        is_consolidated = len(affected_urls) > 1

        auth_role = str(f.get("auth_role") or "").strip()
        authentication = (
            "Not Required"
            if not auth_role or auth_role.lower() in {"anonymous", "none", "unauthenticated"}
            else auth_role
        )

        severity_key = cvss_data["severity"]
        badge_color  = SEVERITY_COLORS.get(severity_key, colors.grey)
        sev_table    = Table([[severity_key.replace("_", " ").upper()]], colWidths=[1.8 * inch])
        sev_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, 0), badge_color),
            ("TEXTCOLOR",  (0, 0), (-1, -1), colors.white),
            ("ALIGN",      (0, 0), (-1, -1), "CENTER"),
            ("FONTSIZE",   (0, 0), (-1, -1), 8),
        ]))
        story.append(sev_table)
        story.append(Spacer(1, 6))

        story.append(Paragraph(f"<b>Description:</b> {_esc(desc)}", normal))
        story.append(Spacer(1, 4))

        impact_text = f.get("impact")
        if not impact_text or "Impact has not been established" in impact_text:
            vtype_lower = str(f.get("type") or "").lower()
            if "sql" in vtype_lower:
                impact_text = "An attacker could extract, modify, or delete sensitive database contents, or execute administrative database commands."
            elif "xss" in vtype_lower:
                impact_text = "An attacker could execute arbitrary scripts in victim browsers, hijack user sessions, or steal sensitive session tokens."
            elif "crypto" in vtype_lower:
                impact_text = "Unencrypted or weakly protected transmission allows network eavesdroppers to intercept credentials and sensitive data."
            elif "header" in vtype_lower:
                impact_text = "Missing security headers reduce defense-in-depth protection against clickjacking, MIME-sniffing, and injection attacks."
            elif "traversal" in vtype_lower:
                impact_text = "An attacker could read arbitrary local files from the server, potentially exposing source code and secrets."
            elif "ssrf" in vtype_lower:
                impact_text = "An attacker could force the server to issue requests to internal network services or cloud metadata endpoints."
            elif "parameter" in vtype_lower or "hpp" in vtype_lower:
                impact_text = "Parameter pollution can bypass input validation or manipulate backend application logic and authorization controls."
            else:
                impact_text = "An attacker exploiting this vulnerability could impact confidentiality, integrity, or availability." 
        story.append(Paragraph(f"<b>Impact:</b> {_esc(impact_text)}", normal))
        story.append(Spacer(1, 6))

        def wrap(text, style=normal):
            return Paragraph(_esc(text), style)

        param_display = ', '.join(param_list[:6])
        if len(param_list) > 6:
            param_display += f' (+{len(param_list)-6} more)'

        # Build URL display — consolidated passive findings list all affected URLs
        if is_consolidated:
            urls_display = '<br/>'.join(_esc(str(u)[:80]) for u in affected_urls[:8])
            if len(affected_urls) > 8:
                urls_display += f'<br/>(+{len(affected_urls) - 8} more)'
            url_row = [Paragraph("<b>Affected URLs</b>", normal), Paragraph(urls_display, normal)]
        else:
            url_row = [
                Paragraph("<b>Vulnerable URL</b>", normal),
                wrap(f.get("url", f.get("action", ""))),
            ]

        tech_rows = [
            [wrap("<b>Affected Parameters</b>"), wrap(param_display)],
            url_row,
            [wrap("<b>Payload Used</b>"),        wrap(f.get("payload") or "Not recorded")],
            [wrap("<b>Evidence Context</b>"),    wrap(_clean_evidence(f.get("evidence", "")))],
            [wrap("<b>Authentication</b>"),      wrap(authentication)],
            [wrap("<b>Confidence</b>"),          wrap(f"{f.get('confidence')}%" if f.get("confidence") is not None else "Not assessed")],
            [wrap("<b>Validation Status</b>"),   wrap(f.get("validation_status") or "Not recorded")],
            [wrap("<b>CVSS Score</b>"),          wrap(f"{_display_cvss_score(cvss_data['score'])} ({cvss_data['severity'].replace('_', ' ').upper()})")],
            [wrap("<b>CVSS Vector</b>"),         wrap(cvss_data["vector"] or "Not assessed")],
            [wrap("<b>CVSS Status</b>"),         wrap(f.get("cvss_assessment_status") or cvss_data["status"])],
        ]

        original_tech_rows = tech_rows
        cve_ids = ", ".join(sorted({
            str(record.get("cve_id") or "").upper()
            for record in _cve_records(f)
            if record.get("cve_id")
        })) or "No associated CVE identified"
        detail_labels = (
            "Affected Parameters",
            "HTTP Method",
            "Payload Used",
            "Vulnerable URL",
            "Evidence Context",
            "Authentication",
            "Confidence",
            "Validation Status",
            "CVSS Score",
            "CVSS Vector",
            "CVSS Status",
            "CWE",
            "OWASP Mapping",
            "CVE IDs",
        )
        original_values = [
            original_tech_rows[0][1],
            wrap(f.get("method") or "Not recorded"),
            original_tech_rows[2][1],
            original_tech_rows[1][1],
            *[row[1] for row in original_tech_rows[3:]],
            wrap(cwe),
            wrap(owasp),
            wrap(cve_ids),
        ]
        tech_rows = [
            [Paragraph(f"<b>{label}</b>", normal), value]
            for label, value in zip(detail_labels, original_values)
        ]
        if f.get("risk_score") is not None:
            tech_rows.append([Paragraph("<b>Risk Score</b>", normal), wrap(str(f.get("risk_score")))])
        if f.get("risk_level"):
            tech_rows.append([Paragraph("<b>Risk Level</b>", normal), wrap(str(f.get("risk_level")))])
        if f.get("priority"):
            tech_rows.append([Paragraph("<b>Priority</b>", normal), wrap(str(f.get("priority")))])
        tech_table = Table(tech_rows, colWidths=[2*inch, 4*inch], repeatRows=0, splitInRow=1)
        tech_table.setStyle(TableStyle([
            ("GRID",          (0, 0), (-1, -1), 0.5, colors.black),
            ("BACKGROUND",    (0, 0), (0, -1), colors.HexColor("#f0f0f0")),
            ("VALIGN",        (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING",    (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(tech_table)
        story.append(Spacer(1, 6))
        story.append(Paragraph(
            f"<b>CVSS Score:</b> {_display_cvss_score(cvss_data['score'])} "
            f"({cvss_data['severity'].replace('_', ' ').upper()}) — "
            "A CVSS score alone does not establish exploitability or validation.",
            normal,
        ))
        _append_cve_intel_detail(story, f, normal, subheading)
        if f.get("cvss_assessment_reason"):
            story.append(Paragraph(
                f"<b>CVSS Assessment Reason:</b> {_esc(f['cvss_assessment_reason'])}",
                normal,
            ))

        story.append(Spacer(1, 12))
        story.append(Paragraph("<b>HTTP Evidence:</b>", normal))
        story.append(Spacer(1, 6))
        evidence_block = _get_http_evidence_block(f)
        evidence_style = ParagraphStyle(
            "EvidenceBlock", parent=normal,
            fontName="Courier", fontSize=8, leftIndent=15,
            leading=10, textColor=colors.black,
            backColor=colors.HexColor("#f5f5f5"), borderPadding=5,
        )
        story.append(Preformatted(evidence_block, evidence_style, maxLineLength=90))
        story.append(Spacer(1, 12))

        story.append(Paragraph("<b>Steps to Reproduce:</b>", normal))
        for step in _finding_reproduction_steps(f):
            story.append(Paragraph(f"  {_esc(step)}", normal))
        story.append(Spacer(1, 6))

        story.append(Paragraph("<b>Remediation:</b>", normal))
        for r in rems:
            story.append(Paragraph(f"- {_esc(r)}", normal))
        story.append(Spacer(1, 6))

        story.append(Paragraph("<b>References:</b>", normal))
        report_refs = list(dict.fromkeys(["https://owasp.org/", "https://cwe.mitre.org/"] + list(f.get("references") or [])))
        for r in report_refs[:12]:
            story.append(Paragraph(_esc(redact_text(str(r))), normal))

    if not executive_summary_only and supplemental_story:
        if findings:
            story.append(PageBreak())
        story.append(Paragraph("Sentinal Scan Data Appendix", heading))
        story.append(Spacer(1, 6))
        story.append(Paragraph(
            "Additional risk assessment, scanner coverage, and scan telemetry recorded by Sentinal X.",
            normal,
        ))
        story.append(Spacer(1, 6))
        story.extend(supplemental_story)
        story.append(PageBreak())

    # Disclaimer
    story.append(Paragraph("Disclaimer", heading))
    story.append(Spacer(1, 6))
    story.append(Paragraph(
        "This report is provided for informational purposes only. While reasonable efforts were made "
        "to identify vulnerabilities, the absence of a finding does not imply the absence of "
        "vulnerabilities. Use this report to prioritize remediation and follow up with additional "
        "testing as needed. This assessment does not constitute a guarantee of security.",
        normal
    ))

    try:
        footer_with_target = partial(_page_footer, target_url=target)
        doc.build(story, onFirstPage=footer_with_target, onLaterPages=footer_with_target)
    except Exception as exc:
        raise RuntimeError(f"Failed to generate PDF report: {exc}")
