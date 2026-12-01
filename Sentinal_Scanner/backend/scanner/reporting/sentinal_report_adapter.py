"""Adapt Sentinal scan records for the migrated Sentinal PDF renderer."""
from __future__ import annotations

from typing import Any, Mapping

from scanner.reporting.pdf_generator import generate_pdf_report
from scanner.utils.cvss_calculator import normalize_cvss
from scanner.utils.redaction import redact, redact_text
from scanner.utils.severity import classify_severity


def _first_value(source: Mapping[str, Any], *keys: str, default: Any = None) -> Any:
    for key in keys:
        value = source.get(key)
        if value is not None and value != "":
            return value
    return default


def _safe_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list, tuple)):
        value = str(value)
    return str(redact_text(str(value), redact_emails=True, redact_pii=True))


def adapt_finding(finding: Mapping[str, Any]) -> dict[str, Any]:
    """Translate a canonical or legacy finding without manufacturing evidence."""
    data = redact(dict(finding), redact_emails=True, redact_pii=True)
    metadata = data.get("metadata")
    metadata = metadata if isinstance(metadata, dict) else {}
    occurrences = data.get("occurrences")
    affected_urls = data.get("affected_urls")
    if not isinstance(affected_urls, list) or not affected_urls:
        affected_urls = [
            occurrence.get("url")
            or occurrence.get("action")
            or occurrence.get("target_url")
            for occurrence in occurrences or []
            if isinstance(occurrence, dict)
            and (
                occurrence.get("url")
                or occurrence.get("action")
                or occurrence.get("target_url")
            )
        ]
    first_occurrence = (
        occurrences[0]
        if isinstance(occurrences, list)
        and occurrences
        and isinstance(occurrences[0], dict)
        else {}
    )
    raw_score = _first_value(data, "cvss_score", "cvss")
    raw_vector = data.get("cvss_vector")
    vtype = str(_first_value(data, "type", "vuln_type", "category", default="")).strip()
    key = vtype.lower().replace("_", "-")
    finding_status = str(_first_value(data, "finding_status", "proof_status", "validation_status", default="")).lower()
    is_observation = finding_status in ("observation", "false_positive", "informational") or not data.get("vulnerable", True)
    is_passive_header = "header" in key or "cors" in key or key.startswith("crypto-missing-hsts") or key.startswith("crypto-weak-hsts")

    score, vector = normalize_cvss(raw_score, raw_vector)
    raw_sev = data.get("severity")
    if (not raw_sev or str(raw_sev).lower() in ("unknown", "not_assessed")) and score is not None:
        from scanner.utils.severity import severity_from_cvss
        raw_sev = severity_from_cvss(score)
    severity = classify_severity(raw_sev, score)

    from scanner.utils.cvss_calculator import cvss_assessment
    cvss_status, cvss_reason = cvss_assessment(
        score,
        vector,
        vtype,
        supplied_score=raw_score,
        supplied_vector=raw_vector,
        validation_status=finding_status,
    )
    if data.get("cvss_assessment_status"):
        cvss_status = str(data["cvss_assessment_status"])
    if data.get("cvss_assessment_reason"):
        cvss_reason = str(data["cvss_assessment_reason"])

    val_status_raw = _first_value(
        data,
        "validation_status",
        "proof_status",
        "finding_status",
        default="OBSERVATION" if is_observation else "NOT_VALIDATED",
    )
    val_status = str(val_status_raw).upper()
    if val_status not in ("OBSERVATION", "POTENTIAL", "CONFIRMED", "FALSE_POSITIVE", "NOT_VALIDATED"):
        val_status = "OBSERVATION" if is_observation else "NOT_VALIDATED"

    b_risk = str(data.get("risk_level") or data.get("business_risk") or "").upper()
    if not b_risk or b_risk == "NOT RECORDED":
        b_risk = (
            "INFO" if severity == "informational" or is_observation
            else "NOT_ASSESSED" if severity == "not_assessed"
            else severity.upper()
        )

    references = data.get("references") or []
    if isinstance(references, str):
        references = [references]
    steps = _first_value(
        data,
        "reproduction_steps",
        "steps_to_reproduce",
        "steps",
        default=[],
    )
    if isinstance(steps, str):
        steps = [line.strip() for line in steps.splitlines() if line.strip()]

    return {
        **data,
        "type": _safe_text(_first_value(data, "type", "vuln_type", "category", default="finding")),
        "title": _safe_text(_first_value(data, "title", "name", "type", "vuln_type", default="Finding")),
        "severity": severity,
        "cvss_score": score,
        "cvss_vector": vector,
        "cvss_version": "3.1" if vector else None,
        "cvss_assessment_status": cvss_status,
        "cvss_assessment_reason": cvss_reason,
        "business_risk": b_risk,
        "risk_level": b_risk,
        "priority": data.get("priority") or ("P5" if is_observation else "P4"),
        "validation_status": val_status,
        "url": _safe_text(_first_value(data, "target_url", "url", "affected_url", "action", default="")),
        "affected_urls": [_safe_text(url) for url in affected_urls if url],
        "param": _safe_text(_first_value(
            data,
            "parameter_name",
            "parameter",
            "param",
            "sink",
            default="",
        )),
        "method": _safe_text(_first_value(data, "method", default="GET")),
        "payload": _safe_text(_first_value(data, "payload", "payload_used", default="")),
        "evidence": _safe_text(_first_value(
            data,
            "discovery_evidence",
            "evidence",
            "message",
            default="",
        )),
        "description": _safe_text(_first_value(data, "description", default="")),
        "impact": _safe_text(_first_value(data, "impact", "business_impact", default="")),
        "remediation": _safe_text(_first_value(data, "remediation", "fix", default="")),
        "references": [_safe_text(reference) for reference in references if reference],
        "owasp_category": _safe_text(_first_value(
            data,
            "owasp_category",
            "owasp",
            "owasp_mapping",
            default="",
        )),
        "cwe": _safe_text(_first_value(data, "cwe", "cwe_id", default="")),
        "confidence": data.get("confidence"),
        "validation_status": val_status,
        "reproduction_steps": [_safe_text(step) for step in steps] if isinstance(steps, (list, tuple)) else [],
        "http_request": _first_value(
            data,
            "http_request",
            "request",
            "request_data",
            default=_first_value(metadata, "http_request", "request", default=first_occurrence.get("request")),
        ),
        "http_response": _first_value(
            data,
            "http_response",
            "response",
            "response_data",
            default=_first_value(metadata, "http_response", "response", default=first_occurrence.get("response")),
        ),
        "auth_role": _safe_text(_first_value(data, "auth_role", "authentication", default="")),
    }


def generate_sentinal_pdf_report(
    target: str,
    urls: list,
    forms: list,
    findings: list[Mapping[str, Any]],
    output_path: str,
    scan_duration: float = 0.0,
    *,
    scan_metadata: Mapping[str, Any] | None = None,
) -> None:
    """Create one Sentinal-branded report through the migrated renderer."""
    metadata = dict(scan_metadata or {})
    adapted_findings = [
        adapt_finding(finding)
        for finding in findings or []
        if isinstance(finding, Mapping)
    ]
    duration = scan_duration
    if not duration:
        duration = metadata.get("duration_seconds") or metadata.get("scan_duration_seconds") or 0.0
    scan_timestamp = _first_value(
        metadata,
        "completed_at",
        "started_at",
        "created_at",
        "scan_timestamp",
        "scan_date",
    )
    scanner_engines = metadata.get("scanner_engines") or []
    if isinstance(scanner_engines, str):
        scanner_engines = [scanner_engines]
    scan_performance = dict(metadata.get("scan_performance") or {})
    if "stage_seconds" not in scan_performance and isinstance(metadata.get("stage_seconds"), dict):
        scan_performance["stage_seconds"] = metadata["stage_seconds"]
    if "url_telemetry" not in scan_performance and metadata.get("url_telemetry"):
        scan_performance["url_telemetry"] = metadata["url_telemetry"]
    scan_context = dict(metadata.get("scan_context") or {})
    scan_details = dict(scan_context.get("scan") or {})
    for key in (
        "started_at",
        "created_at",
        "completed_at",
        "status",
        "duration_seconds",
        "scan_duration_seconds",
    ):
        if key not in scan_details and metadata.get(key) not in (None, ""):
            scan_details[key] = metadata[key]
    if scan_details:
        scan_context["scan"] = scan_details
    if "generated_at" not in scan_context and metadata.get("generated_at") not in (None, ""):
        scan_context["generated_at"] = metadata["generated_at"]
    generate_pdf_report(
        _safe_text(target),
        list(urls or []),
        list(forms or []),
        adapted_findings,
        output_path,
        scan_duration=float(duration or 0.0),
        scan_id=_safe_text(metadata.get("scan_id") or ""),
        scan_timestamp=scan_timestamp,
        scan_status=_safe_text(metadata.get("status") or ""),
        profile=_safe_text(metadata.get("profile") or ""),
        scan_type=_safe_text(metadata.get("scan_type") or metadata.get("mode") or ""),
        module_metrics=redact(
            metadata.get("module_metrics") or {},
            redact_emails=True,
            redact_pii=True,
        ),
        repository_metadata=redact(
            metadata.get("repository_metadata") or {},
            redact_emails=True,
            redact_pii=True,
        ),
        tech_stack=redact(
            metadata.get("tech_stack") or {},
            redact_emails=True,
            redact_pii=True,
        ),
        scanner_engines=scanner_engines,
        risk_assessment=redact(
            metadata.get("risk_assessment") or {},
            redact_emails=True,
            redact_pii=True,
        ),
        ai_analysis=redact(
            metadata.get("ai_analysis") or {},
            redact_emails=True,
            redact_pii=True,
        ),
        attack_paths=redact(
            metadata.get("attack_paths") or [],
            redact_emails=True,
            redact_pii=True,
        ),
        scan_performance=redact(
            scan_performance,
            redact_emails=True,
            redact_pii=True,
        ),
        api_imports=redact(
            metadata.get("api_imports") or {},
            redact_emails=True,
            redact_pii=True,
        ),
        api_operation_count=metadata.get("api_operation_count"),
        api_operation_source=_safe_text(metadata.get("api_operation_source") or ""),
        compliance_report=redact(
            metadata.get("compliance_report") or metadata.get("compliance") or {},
            redact_emails=True,
            redact_pii=True,
        ),
        scan_context=redact(
            scan_context,
            redact_emails=True,
            redact_pii=True,
        ),
        nuclei_summary=redact(
            metadata.get("nuclei_summary") or {},
            redact_emails=True,
            redact_pii=True,
        ),
    )
