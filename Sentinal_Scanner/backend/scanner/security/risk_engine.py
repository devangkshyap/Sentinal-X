"""Deterministic risk scoring for deduplicated logical findings."""
from __future__ import annotations

import math
import hashlib
import json
from dataclasses import dataclass, replace
from typing import Any, Dict, Iterable, Mapping

from scanner.core.models import Finding
from scanner.utils.deduplication import is_obsolete_finding
from scanner.utils.cvss_calculator import (
    cvss_assessment,
    normalize_cvss,
)
from scanner.utils.finding_status import (
    normalize_finding_status,
    summarize_finding_statuses,
)
from scanner.utils.severity import (
    SEVERITY_RANK,
    classify_severity,
    normalize_severity,
)


RISK_FORMULA = (
    "round(min(100, CVSS_score * 10 * "
    "(1 + min(occurrence_count - 1, 4) * 0.05)))"
)
SECURITY_SCORE_FORMULA = (
    "100 - round(sum(finding_risk_score * occurrence_count) / "
    "sum(assessed_occurrence_count))"
)
RISK_ENGINE_VERSION = "2.4.0"

RISK_LEVEL_THRESHOLDS = {
    "CRITICAL": 90,
    "HIGH": 70,
    "MEDIUM": 40,
    "LOW": 1,
    "INFO": 0,
}
PRIORITY_THRESHOLDS = {
    "P1": 85,
    "P2": 65,
    "P3": 40,
    "P4": 1,
    "P5": 0,
}
RISK_DISTRIBUTION_LEVELS = (
    "critical", "high", "medium", "low", "info", "not_assessed",
)
SEVERITY_DISTRIBUTION_LEVELS = RISK_DISTRIBUTION_LEVELS
PRIORITY_DISTRIBUTION_LEVELS = ("P1", "P2", "P3", "P4", "P5")
_PRIORITY_ORDER = {priority: index for index, priority in enumerate(PRIORITY_DISTRIBUTION_LEVELS)}


def _round_score(value: float) -> int:
    return int(math.floor(value + 0.5))


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _priority(score: int) -> str:
    for priority, threshold in PRIORITY_THRESHOLDS.items():
        if score >= threshold:
            return priority
    return "P5"


def _finding_dict(finding: Finding | Mapping[str, Any]) -> Dict[str, Any]:
    if isinstance(finding, Finding):
        return finding.to_dict(redact_output=False)
    return dict(finding)


def _finding_set_hash(findings: Iterable[Finding | Mapping[str, Any]]) -> str:
    identities = []
    for finding in findings:
        row = _finding_dict(finding)
        identity = (
            row.get("fingerprint")
            or row.get("finding_id")
            or row.get("id")
            or "|".join((
                str(row.get("type") or row.get("vuln_type") or ""),
                str(row.get("title") or ""),
                str(row.get("url") or row.get("target_url") or ""),
            ))
        )
        identities.append(json.dumps(
            [
                str(identity),
                normalize_severity(row.get("severity")),
                row.get("cvss_score", row.get("cvss")),
                str(row.get("cvss_vector") or ""),
                str(row.get("cvss_version") or ""),
            ],
            ensure_ascii=True,
            separators=(",", ":"),
        ))
    encoded = json.dumps(sorted(identities), ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def assessment_matches_findings(
    assessment: Any,
    findings: Iterable[Finding | Mapping[str, Any]],
) -> bool:
    """Reject stale assessment objects unless they identify this exact finding set."""
    if not isinstance(assessment, dict):
        return False
    breakdown = assessment.get("score_breakdown")
    if not isinstance(breakdown, dict):
        return False
    if breakdown.get("risk_engine_version") != RISK_ENGINE_VERSION:
        return False
    active_findings = [
        finding for finding in findings
        if not is_obsolete_finding(_finding_dict(finding))
    ]
    if breakdown.get("logical_finding_count") != len(active_findings):
        return False
    if breakdown.get("finding_set_hash") != _finding_set_hash(active_findings):
        return False
    return all(
        "risk_score" in _finding_dict(finding)
        and _finding_dict(finding).get("risk_level")
        and _finding_dict(finding).get("priority")
        for finding in active_findings
    )


def _finding_risk(finding: Mapping[str, Any]) -> Dict[str, Any]:
    cvss_value = finding.get("cvss_score")
    if cvss_value is None:
        cvss_value = finding.get("cvss")
    cvss_score, _ = normalize_cvss(
        cvss_value,
        finding.get("cvss_vector"),
    )
    if (
        cvss_score is None
        or not math.isfinite(cvss_score)
        or not 0.0 <= cvss_score <= 10.0
    ):
        cvss_score = None
    confidence = min(100, max(0, _int(finding.get("confidence"))))
    severity = classify_severity(finding.get("severity"), cvss_score)
    occurrence_count = max(
        1,
        _int(finding.get("occurrence_count"), 1),
        len(finding.get("occurrences") or [])
        if isinstance(finding.get("occurrences"), list)
        else 0,
    )
    occurrence_factor = 1 + min(occurrence_count - 1, 4) * 0.05
    risk_score = (
        min(100, _round_score(cvss_score * 10 * occurrence_factor))
        if cvss_score is not None
        else None
    )
    if risk_score is not None:
        for level, threshold in RISK_LEVEL_THRESHOLDS.items():
            if risk_score >= threshold:
                risk_level = level
                break
        else:
            risk_level = "INFO"
    elif severity == "informational":
        risk_level = "INFO"
    elif severity == "not_assessed":
        risk_level = "NOT_ASSESSED"
    else:
        validation = normalize_finding_status(finding)
        if validation in ("observation", "rejected"):
            risk_level = "INFO"
        elif validation != "confirmed" and severity in ("critical", "high", "medium"):
            risk_level = "REVIEW_REQUIRED"
        else:
            risk_level = severity.upper()

    priority = (
        _priority(risk_score)
        if risk_score is not None
        else {
            "critical": "P1",
            "high": "P2",
            "medium": "P3",
            "low": "P4",
            "informational": "P5",
        }.get(severity, "NOT_ASSESSED")
    )
    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "business_risk": risk_level,
        "priority": priority,
        "risk_factors": {
            "cvss_score": cvss_score,
            "cvss_component": (
                _round_score(cvss_score * 10) if cvss_score is not None else None
            ),
            "confidence_percent": confidence,
            "occurrence_count": occurrence_count,
            "occurrence_factor": occurrence_factor,
            "formula": RISK_FORMULA if risk_score is not None else None,
        },
    }


@dataclass(frozen=True)
class ScanRiskAssessment:
    security_score: int | None
    overall_risk: str
    risk_distribution: Dict[str, int]
    severity_distribution: Dict[str, int]
    priority_distribution: Dict[str, int]
    top_risks: list[Dict[str, Any]]
    score_breakdown: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "security_score": self.security_score,
            "overall_risk": self.overall_risk,
            "assessment_status": self.score_breakdown.get(
                "risk_assessment_status", "not_assessed"
            ),
            "risk_distribution": dict(self.risk_distribution),
            "severity_distribution": dict(self.severity_distribution),
            "priority_distribution": dict(self.priority_distribution),
            "top_risks": [dict(risk) for risk in self.top_risks],
            "score_breakdown": dict(self.score_breakdown),
        }


@dataclass(frozen=True)
class RiskEngineResult:
    findings: list[Finding | Dict[str, Any]]
    assessment: ScanRiskAssessment


class SecurityRiskEngine:
    """Scores deduplicated findings without changing their vulnerability facts."""

    def assess(self, findings: Iterable[Finding | Mapping[str, Any]]) -> RiskEngineResult:
        input_findings = list(findings)
        enriched_findings: list[Finding | Dict[str, Any]] = []
        risk_rows: list[Dict[str, Any]] = []

        for finding in input_findings:
            original = _finding_dict(finding)
            if is_obsolete_finding(original):
                continue
            cvss_value = original.get("cvss_score")
            if cvss_value is None:
                cvss_value = original.get("cvss")
            cvss_score, cvss_vector = normalize_cvss(
                cvss_value,
                original.get("cvss_vector"),
            )
            cvss_status, default_cvss_reason = cvss_assessment(
                cvss_score,
                cvss_vector,
                str(original.get("type") or original.get("vuln_type") or ""),
                supplied_score=cvss_value,
                supplied_vector=original.get("cvss_vector"),
            )
            cvss_reason = (
                str(original.get("cvss_assessment_reason") or "").strip()
                or default_cvss_reason
            )
            severity = classify_severity(original.get("severity"), cvss_score)
            cvss_version = (
                "3.1"
                if cvss_vector.startswith("CVSS:3.1/")
                else str(original.get("cvss_version") or "")
            )
            original["cvss_score"] = cvss_score
            original["cvss_vector"] = cvss_vector
            original["cvss_version"] = cvss_version
            original["cvss_assessment_status"] = cvss_status
            original["cvss_assessment_reason"] = cvss_reason
            original["severity"] = severity
            risk = _finding_risk(original)
            if isinstance(finding, Finding):
                enriched_findings.append(
                    replace(
                        finding,
                        severity=severity,
                        cvss_score=cvss_score,
                        cvss_vector=cvss_vector,
                        cvss_version=cvss_version,
                        cvss_assessment_status=cvss_status,
                        cvss_assessment_reason=cvss_reason,
                        **risk,
                    )
                )
            else:
                enriched = dict(finding)
                enriched["severity"] = severity
                enriched["cvss_score"] = cvss_score
                enriched["cvss_vector"] = cvss_vector
                enriched["cvss_version"] = cvss_version
                enriched["cvss_assessment_status"] = cvss_status
                enriched["cvss_assessment_reason"] = cvss_reason
                enriched.update(risk)
                enriched_findings.append(enriched)

            risk_rows.append({
                "finding_id": str(original.get("finding_id") or original.get("id") or ""),
                "finding_name": str(
                    original.get("title")
                    or original.get("vuln_type")
                    or original.get("type")
                    or original.get("name")
                    or "Finding"
                ),
                "severity": str(original.get("severity") or ""),
                "cvss_score": risk["risk_factors"]["cvss_score"],
                "occurrence_count": risk["risk_factors"]["occurrence_count"],
                **risk,
            })

        risk_distribution = {level: 0 for level in RISK_DISTRIBUTION_LEVELS}
        severity_distribution = {level: 0 for level in SEVERITY_DISTRIBUTION_LEVELS}
        priority_distribution = {
            **{priority: 0 for priority in PRIORITY_DISTRIBUTION_LEVELS},
            "not_assessed": 0,
        }
        weighted_risk_sum = 0
        assessed_occurrences = 0
        for risk in risk_rows:
            severity = normalize_severity(risk.get("severity"))
            severity_key = "info" if severity == "informational" else severity
            severity_distribution[severity_key] += 1

            r_level = str(risk.get("risk_level") or "").lower()
            risk_key = "info" if r_level in ("info", "informational") else ("not_assessed" if r_level in ("not_assessed", "none", "") else r_level)
            if risk_key in risk_distribution:
                risk_distribution[risk_key] += 1
            else:
                risk_distribution[severity_key] += 1
            priority_key = (
                "not_assessed"
                if risk["priority"] == "NOT_ASSESSED"
                else risk["priority"]
            )
            priority_distribution[priority_key] += 1
            count = risk["occurrence_count"]
            if risk["risk_score"] is not None:
                weighted_risk_sum += risk["risk_score"] * count
                assessed_occurrences += count

        weighted_mean = (
            weighted_risk_sum / assessed_occurrences
            if assessed_occurrences
            else None
        )
        security_score = (
            max(0, min(100, 100 - _round_score(weighted_mean)))
            if weighted_mean is not None
            else None
        )
        assessed_rows = [row for row in risk_rows if row["risk_score"] is not None]
        severity_assessed_count = sum(
            normalize_severity(row.get("severity")) != "not_assessed"
            for row in risk_rows
        )
        assessment_status = (
            "not_applicable" if not risk_rows
            else "not_assessed" if not assessed_rows
            else "assessed" if len(assessed_rows) == len(risk_rows)
            else "partial"
        )
        overall_risk_index = max(
            (row["risk_score"] for row in assessed_rows),
            default=None,
        )
        confirmed_severities = [
            normalize_severity(_finding_dict(finding).get("severity"))
            for finding in enriched_findings
            if normalize_finding_status(_finding_dict(finding)) == "confirmed"
        ]
        review_required = any(
            normalize_finding_status(_finding_dict(finding))
            in ("suspected", "requires_review")
            and normalize_severity(_finding_dict(finding).get("severity"))
            in ("critical", "high", "medium")
            for finding in enriched_findings
        )
        highest_confirmed_severity = max(
            (
                severity for severity in confirmed_severities
            ),
            key=lambda severity: SEVERITY_RANK[severity],
            default=None,
        )
        if highest_confirmed_severity in ("critical", "high"):
            overall_risk = (
                "INFO"
                if highest_confirmed_severity == "informational"
                else highest_confirmed_severity.upper()
            )
        elif review_required:
            overall_risk = "REVIEW_REQUIRED"
        elif highest_confirmed_severity is not None:
            overall_risk = (
                "INFO"
                if highest_confirmed_severity == "informational"
                else highest_confirmed_severity.upper()
            )
        elif any(
            normalize_finding_status(_finding_dict(finding)) == "observation"
            for finding in enriched_findings
        ):
            overall_risk = "INFO"
        else:
            overall_risk = "NOT_ASSESSED"
        top_risks = sorted(
            [
                row for row in risk_rows
                if normalize_severity(row.get("severity")) != "not_assessed"
            ],
            key=lambda row: (
                _PRIORITY_ORDER.get(row["priority"], len(_PRIORITY_ORDER)),
                -(row["risk_score"] or 0),
                row["finding_id"],
            ),
        )[:5]
        assessment = ScanRiskAssessment(
            security_score=security_score,
            overall_risk=overall_risk,
            risk_distribution=risk_distribution,
            severity_distribution=severity_distribution,
            priority_distribution=priority_distribution,
            top_risks=top_risks,
            score_breakdown={
                "finding_risk_formula": RISK_FORMULA,
                "security_score_formula": SECURITY_SCORE_FORMULA,
                "risk_engine_version": RISK_ENGINE_VERSION,
                "finding_set_hash": _finding_set_hash(enriched_findings),
                "risk_assessment_status": assessment_status,
                "logical_finding_count": len(risk_rows),
                "validation_status_counts": summarize_finding_statuses(
                    _finding_dict(finding) for finding in enriched_findings
                ),
                "total_occurrences": sum(row["occurrence_count"] for row in risk_rows),
                "assessed_finding_count": len(assessed_rows),
                "not_assessed_finding_count": len(risk_rows) - len(assessed_rows),
                "severity_assessed_finding_count": severity_assessed_count,
                "severity_not_assessed_finding_count": len(risk_rows) - severity_assessed_count,
                "assessed_occurrences": assessed_occurrences,
                "weighted_risk_sum": weighted_risk_sum,
                "occurrence_weighted_mean_risk": (
                    round(weighted_mean, 2) if weighted_mean is not None else None
                ),
                "overall_risk_index": overall_risk_index,
                "risk_level_thresholds": dict(RISK_LEVEL_THRESHOLDS),
                "priority_thresholds": dict(PRIORITY_THRESHOLDS),
            },
        )
        return RiskEngineResult(enriched_findings, assessment)


security_risk_engine = SecurityRiskEngine()
