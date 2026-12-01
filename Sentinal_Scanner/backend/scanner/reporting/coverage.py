"""Shared outcome labels for scanner execution telemetry."""
from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any, Iterable, Mapping

from scanner.utils.redaction import redact
from scanner.utils.finding_status import normalize_finding_status


OWASP_CHECKS: dict[str, tuple[str, ...]] = {
    "A01": ("IDORScanner", "RedirectScanner", "CSRFScanner", "PathTraversalScanner"),
    "A02": ("CryptoScanner",),
    "A03": (
        "SQLiScanner", "TimingSQLiScanner", "XSSScanner", "StoredXSSCheck",
        "CMDIScanner", "XXEScanner", "SSTIScanner", "MassAssignmentScanner",
        "HPPScanner",
    ),
    "A04": (),
    "A05": ("HeaderScanner",),
    "A06": ("ComponentScanner", "DependencyScanner"),
    "A07": ("JWTScanner",),
    "A08": (),
    "A09": (),
    "A10": ("SSRFScanner", "SSRFOOBCollection"),
}

OWASP_NAMES = {
    "A01": "Broken Access Control",
    "A02": "Cryptographic Failures",
    "A03": "Injection",
    "A04": "Insecure Design",
    "A05": "Security Misconfiguration",
    "A06": "Vulnerable and Outdated Components",
    "A07": "Identification and Authentication Failures",
    "A08": "Software and Data Integrity Failures",
    "A09": "Security Logging and Monitoring Failures",
    "A10": "Server-Side Request Forgery",
}

KNOWN_MODULES = (
    "CMDIScanner", "CloudExposureScanner", "ComponentScanner", "CryptoScanner",
    "GRPCScanner", "GraphQLScanner", "HPPScanner", "HeaderScanner",
    "IDORScanner", "JWTScanner", "PathTraversalScanner", "RedirectScanner",
    "SQLiScanner", "SSRFOOBCollection", "SSRFScanner", "SSTIScanner",
    "StoredXSSCheck", "TimingSQLiScanner", "WebSocketScanner",
    "WordPressScanner", "XSSScanner", "XXEScanner", "DependencyScanner",
)


def initialize_module_metrics(metrics: dict[str, Any]) -> dict[str, Any]:
    """Expose registered modules even when prerequisites cause a skip."""
    for module_name in KNOWN_MODULES:
        metrics.setdefault(module_name, {
            "registered": True,
            "applicable": False,
            "execution_count": 0,
            "duration_seconds": 0.0,
            "findings_generated": 0,
            "checks_executed": 0,
            "checks_skipped": 0,
            "errors": 0,
            "timeouts": 0,
            "timed_out": False,
            "status": "not_applicable",
            "started_at": "",
            "completed_at": "",
            "skipped_reason": "Module was registered but not applicable or not invoked.",
            "skip_reasons": ["Module was registered but not applicable or not invoked."],
            "failure_reasons": [],
            "execution_id": "",
        })
    return metrics


def _finding_category(finding: Mapping[str, Any]) -> str:
    value = str(
        finding.get("owasp_category")
        or finding.get("owasp")
        or ""
    ).upper()
    match = re.search(r"\bA(0[1-9]|10)\b", value)
    if match:
        return f"A{match.group(1)}"
    vuln_type = str(
        finding.get("vuln_type") or finding.get("type") or ""
    ).strip().lower().replace("_", "-")
    fallback = {
        "crypto-plaintext-http": "A02",
        "crypto-missing-hsts": "A02",
        "crypto-weak-hsts": "A02",
        "crypto-insecure-cookie": "A02",
        "crypto-sensitive-data-exposure": "A02",
        "crypto-weak-tls-version": "A02",
        "crypto-weak-cipher": "A02",
        "crypto-invalid-certificate": "A02",
        "crypto-no-https-redirect": "A02",
        "crypto-http-form-submission": "A02",
        "crypto-potential-mixed-content": "A02",
    }
    if vuln_type in fallback:
        return fallback[vuln_type]
    return ""


def build_owasp_coverage(
    module_metrics: Mapping[str, Any] | None,
    findings: Iterable[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build OWASP status from executed module telemetry, never from absence."""
    metrics = module_metrics if isinstance(module_metrics, Mapping) else {}
    findings_by_category: dict[str, int] = {f"A{i:02d}": 0 for i in range(1, 11)}
    review_by_category: dict[str, int] = {f"A{i:02d}": 0 for i in range(1, 11)}
    for finding in findings or ():
        if not isinstance(finding, Mapping):
            continue
        category = _finding_category(finding)
        finding_status = normalize_finding_status(finding)
        if category in findings_by_category and finding_status == "confirmed":
            findings_by_category[category] += 1
        elif category in review_by_category and finding_status in {
            "suspected", "requires_review",
        }:
            review_by_category[category] += 1

    categories: dict[str, Any] = {}
    for category, check_names in OWASP_CHECKS.items():
        checks = []
        executed = failed = skipped = 0
        for check_name in check_names:
            metric = metrics.get(check_name)
            status = module_coverage_status(metric) if isinstance(metric, Mapping) else "not_tested"
            if status in {"tested_clean", "findings_detected"}:
                executed += 1
            elif status in {"failed", "timed_out"}:
                failed += 1
            elif status in {"skipped", "not_applicable", "not_tested"}:
                skipped += 1
            checks.append({
                "name": check_name,
                "status": status,
                "findings": int((metric or {}).get("findings_generated") or 0) if isinstance(metric, Mapping) else 0,
                "skipped_reason": str((metric or {}).get("skipped_reason") or "") if isinstance(metric, Mapping) else "not executed",
                "errors": int((metric or {}).get("errors") or 0) if isinstance(metric, Mapping) else 0,
                "started_at": str((metric or {}).get("started_at") or "") if isinstance(metric, Mapping) else "",
                "completed_at": str((metric or {}).get("completed_at") or "") if isinstance(metric, Mapping) else "",
            })

        applicable = len(check_names)
        coverage_percent = round((executed / applicable) * 100, 2) if applicable else 0.0
        if findings_by_category[category]:
            status = "Findings Detected"
        elif review_by_category[category]:
            status = "Requires Review"
        elif failed:
            status = "Partial"
        elif not applicable or not executed:
            status = "Not Tested"
        elif failed or skipped or executed < applicable:
            status = "Partial"
        else:
            status = "Tested - No Findings Detected"
        categories[category] = {
            "category": category,
            "name": OWASP_NAMES[category],
            "status": status,
            "applicable_checks": applicable,
            "executed_checks": executed,
            "failed_checks": failed,
            "skipped_checks": skipped,
            "coverage_percent": coverage_percent,
            "finding_count": findings_by_category[category],
            "review_finding_count": review_by_category[category],
            "checks": checks,
            "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }

    applicable_total = sum(item["applicable_checks"] for item in categories.values())
    executed_total = sum(item["executed_checks"] for item in categories.values())
    return {
        "categories": categories,
        "applicable_checks": applicable_total,
        "executed_checks": executed_total,
        "coverage_percent": round((executed_total / applicable_total) * 100, 2) if applicable_total else 0.0,
        "note": "Coverage is based on executed checks; unexecuted categories are not treated as clean.",
    }


def redact_module_metrics(metrics: Any) -> dict[str, Any]:
    """Redact metric values without treating module identifiers as secret keys."""
    if not isinstance(metrics, Mapping):
        return {}
    return {
        str(name): redact(metric)
        for name, metric in metrics.items()
    }


def module_coverage_status(metric: Mapping[str, Any]) -> str:
    """Classify only the outcome represented by the supplied execution record."""
    if not isinstance(metric, Mapping):
        return "failed"
    explicit_status = str(metric.get("status") or "").strip().lower()
    try:
        timeouts = int(metric.get("timeouts") or 0)
        executions = int(metric.get("execution_count") or 0)
        findings = int(metric.get("findings_generated") or 0)
        errors = int(metric.get("errors") or 0)
    except (TypeError, ValueError, OverflowError):
        return "failed"

    if metric.get("timed_out") or timeouts > 0 or explicit_status in ("timed_out", "timeout"):
        return "timed_out"

    # Module execution takes precedence: an executed module was not completely skipped
    if executions > 0:
        if errors and findings:
            return "partially_completed" if explicit_status == "partially_completed" else "findings_detected"
        if errors:
            return "failed"
        if findings:
            return "findings_detected"
        return "tested_clean"

    if metric.get("not_applicable") or explicit_status == "not_applicable":
        return "not_applicable"
    if explicit_status == "not_configured":
        return "not_configured"
    if metric.get("skipped_reason") or explicit_status == "skipped":
        return "skipped"
    return "not_tested"
