"""Canonical JSON export helpers."""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from scanner.core.models import Finding, ScanConfig, findings_from_legacy, utc_now
from scanner.reporting.compliance_engine import ComplianceEngine
from scanner.security.ai_security_analyst import default_ai_analysis_status
from scanner.security.risk_engine import (
    assessment_matches_findings,
    security_risk_engine,
)
from scanner.utils.redaction import redact
from scanner.core.product_identity import (
    PRODUCT_ID,
    PRODUCT_NAME,
    PRODUCT_VERSION,
)
from scanner.reporting.file_output import atomic_write_text


def report_engine_label(engine: Any) -> str:
    value = str(engine or "").strip()
    if value.lower() in {"secprobe", "secprobe a", PRODUCT_NAME.lower(), PRODUCT_ID}:
        return PRODUCT_NAME
    return value.title()


def report_finding_sources(finding: Dict[str, Any]) -> Dict[str, Any]:
    rendered = dict(finding)
    if rendered.get("source_engine"):
        rendered["source_engine"] = report_engine_label(rendered["source_engine"])
    if rendered.get("discovery_method"):
        rendered["discovery_method"] = report_engine_label(rendered["discovery_method"])
    if isinstance(rendered.get("source_engines"), list):
        rendered["source_engines"] = [
            report_engine_label(engine) for engine in rendered["source_engines"]
        ]
    if isinstance(rendered.get("occurrences"), list):
        rendered["occurrences"] = [
            report_finding_sources(item) if isinstance(item, dict) else item
            for item in rendered["occurrences"]
        ]
    return rendered


def build_scan_json(
    *,
    scan_config: ScanConfig,
    urls: Optional[List[str]] = None,
    forms: Optional[List[Dict[str, Any]]] = None,
    findings: Optional[List[Finding]] = None,
    legacy_findings: Optional[List[Dict[str, Any]]] = None,
    metadata: Optional[Dict[str, Any]] = None,
    risk_assessment: Optional[Dict[str, Any]] = None,
    ai_analysis: Optional[Dict[str, Any]] = None,
    attack_paths: Optional[List[Dict[str, Any]]] = None,
    scan_context: Optional[Dict[str, Any]] = None,
    url_telemetry: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    canonical_findings = findings
    if canonical_findings is None:
        canonical_findings = findings_from_legacy(
            legacy_findings or [],
            target_url=scan_config.target_base_url,
            scan_id=scan_config.scan_id,
        )
    canonical_findings = list(canonical_findings)

    report_metadata = dict(metadata or {})
    if isinstance(report_metadata.get("scanner_engines"), list):
        report_metadata["scanner_engines"] = [
            report_engine_label(engine)
            for engine in report_metadata["scanner_engines"]
        ]

    if assessment_matches_findings(risk_assessment, canonical_findings):
        normalized_findings = [
            finding.to_dict() if isinstance(finding, Finding) else dict(finding)
            for finding in canonical_findings
        ]
        canonical_assessment = dict(risk_assessment or {})
    else:
        risk_result = security_risk_engine.assess(canonical_findings)
        normalized_findings = [
            finding.to_dict() if isinstance(finding, Finding) else dict(finding)
            for finding in risk_result.findings
        ]
        canonical_assessment = risk_result.assessment.to_dict()
    legacy_by_fingerprint = {
        str(finding.get("fingerprint")): finding
        for finding in legacy_findings or []
        if isinstance(finding, dict) and finding.get("fingerprint")
    }
    for finding in normalized_findings:
        legacy = legacy_by_fingerprint.get(str(finding.get("fingerprint") or ""))
        affected_urls = legacy.get("affected_urls") if legacy else None
        if isinstance(affected_urls, list):
            finding["affected_urls"] = list(affected_urls)
    compliance = ComplianceEngine().generate_compliance_report(
        normalized_findings,
        scan_id=scan_config.scan_id,
        target=scan_config.target_base_url,
    )

    context = dict(scan_context or {})
    scan_payload = scan_config.to_dict()
    scan_payload.update(context.get("scan") or {})
    coverage_payload = {
        "urls": urls or [],
        "forms": forms or [],
        "url_count": len(urls or []),
        "form_count": len(forms or []),
    }
    if url_telemetry is not None:
        coverage_payload["url_telemetry"] = dict(url_telemetry)
    coverage_payload.update(context.get("coverage") or {})

    return redact(
        {
            "schema_version": "SecProbe A.scan.v1",
            "product": {
                "name": PRODUCT_NAME,
                "id": PRODUCT_ID,
                "version": PRODUCT_VERSION,
            },
            "generated_at": utc_now(),
            "scan": scan_payload,
            "coverage": coverage_payload,
            "findings": [
                report_finding_sources(finding)
                for finding in normalized_findings
            ],
            "compliance": compliance,
            "risk_assessment": canonical_assessment,
            "attack_paths": list(attack_paths or []),
            "ai_analysis": dict(
                ai_analysis
                if ai_analysis is not None
                else default_ai_analysis_status()
            ),
            "metadata": report_metadata,
            "assessment_context": context,
        }
    )


def write_scan_json(
    path: str,
    *,
    scan_config: ScanConfig,
    urls: Optional[List[str]] = None,
    forms: Optional[List[Dict[str, Any]]] = None,
    findings: Optional[List[Finding]] = None,
    legacy_findings: Optional[List[Dict[str, Any]]] = None,
    metadata: Optional[Dict[str, Any]] = None,
    risk_assessment: Optional[Dict[str, Any]] = None,
    ai_analysis: Optional[Dict[str, Any]] = None,
    attack_paths: Optional[List[Dict[str, Any]]] = None,
    scan_context: Optional[Dict[str, Any]] = None,
    url_telemetry: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    payload = build_scan_json(
        scan_config=scan_config,
        urls=urls,
        forms=forms,
        findings=findings,
        legacy_findings=legacy_findings,
        metadata=metadata,
        risk_assessment=risk_assessment,
        ai_analysis=ai_analysis,
        attack_paths=attack_paths,
        scan_context=scan_context,
        url_telemetry=url_telemetry,
    )
    atomic_write_text(path, json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    return payload
