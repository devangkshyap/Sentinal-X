"""Canonical finding-validation labels shared by reports and risk summaries."""
from __future__ import annotations

from typing import Any, Iterable, Mapping


_STATUS_ALIASES = {
    "confirmed": "confirmed",
    "validated": "confirmed",
    "verified": "confirmed",
    "reproduced": "confirmed",
    "exploitable": "confirmed",
    "succeeded": "confirmed",
    "proof_succeeded": "confirmed",
    "observation": "observation",
    "informational": "observation",
    "info": "observation",
    "potential": "suspected",
    "suspected": "suspected",
    "unverified": "suspected",
    "not_validated": "suspected",
    "not_verified": "suspected",
    "manual_review": "requires_review",
    "needs_review": "requires_review",
    "requires_review": "requires_review",
    "false_positive": "rejected",
    "false-positive": "rejected",
    "rejected": "rejected",
    "invalid": "rejected",
}

FINDING_STATUS_COUNTS = (
    "confirmed",
    "suspected",
    "observation",
    "rejected",
    "requires_review",
    "review_required",
)


def normalize_finding_status(finding: Mapping[str, Any]) -> str:
    """Map legacy scanner labels to a conservative, report-safe status."""
    for key in ("finding_status", "validation_status", "proof_status"):
        raw_status = str(finding.get(key) or "").strip().lower().replace(" ", "_")
        status = _STATUS_ALIASES.get(raw_status)
        if status:
            return status
    return "requires_review"


def summarize_finding_statuses(
    findings: Iterable[Mapping[str, Any]],
) -> dict[str, int]:
    """Count each logical finding once by its normalized validation state."""
    counts = {status: 0 for status in FINDING_STATUS_COUNTS}
    for finding in findings:
        if not isinstance(finding, Mapping):
            continue
        status = normalize_finding_status(finding)
        if status == "suspected":
            counts["suspected"] += 1
            counts["review_required"] += 1
        elif status == "requires_review":
            counts["requires_review"] += 1
            counts["review_required"] += 1
        else:
            counts[status] += 1
    return counts
