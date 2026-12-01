"""Canonical finding-severity normalization and CVSS classification."""
from __future__ import annotations

import math
from typing import Any


SEVERITY_ORDER = (
    "critical",
    "high",
    "medium",
    "low",
    "informational",
    "not_assessed",
)
SEVERITY_RANK = {severity: len(SEVERITY_ORDER) - index for index, severity in enumerate(SEVERITY_ORDER)}


def normalize_severity(value: Any) -> str:
    """Normalize external labels without treating missing data as informational."""
    normalized = str(value or "").strip().lower().replace("-", "_").replace(" ", "_")
    aliases = {
        "info": "informational",
        "information": "informational",
        "informational": "informational",
        "moderate": "medium",
        "warning": "medium",
        "error": "high",
        "urgent": "critical",
        "unknown": "not_assessed",
        "notassessed": "not_assessed",
        "not_assessed": "not_assessed",
        "unassessed": "not_assessed",
    }
    normalized = aliases.get(normalized, normalized)
    if normalized in SEVERITY_RANK:
        return normalized
    return "not_assessed"


def severity_from_cvss(score: Any) -> str:
    """Classify a finite CVSS base score using CVSS v3.1 severity bands."""
    try:
        normalized = float(score)
    except (TypeError, ValueError, OverflowError):
        return "not_assessed"
    if not math.isfinite(normalized) or not 0.0 <= normalized <= 10.0:
        return "not_assessed"
    if normalized >= 9.0:
        return "critical"
    if normalized >= 7.0:
        return "high"
    if normalized >= 4.0:
        return "medium"
    if normalized > 0.0:
        return "low"
    return "informational"


def classify_severity(value: Any, cvss_score: Any = None) -> str:
    """Use a valid CVSS score when available; otherwise preserve explicit severity."""
    score_severity = severity_from_cvss(cvss_score)
    if score_severity != "not_assessed":
        return score_severity
    return normalize_severity(value)
