"""CVSS v3.1 base-vector validation and scoring."""
from __future__ import annotations

import math
from typing import Any

from scanner.utils.severity import severity_from_cvss


def score_cvss_v31(vector: str) -> float | None:
    """Return the CVSS v3.1 base score for a complete, valid base vector."""
    parts = str(vector or "").split("/")
    if not parts or parts[0] != "CVSS:3.1" or any(not part for part in parts[1:]):
        return None
    metrics: dict[str, str] = {}
    for metric in parts[1:]:
        if ":" not in metric:
            return None
        name, value = metric.split(":", 1)
        if name in metrics:
            return None
        metrics[name] = value
    required = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
    if set(metrics) != required:
        return None

    values = {
        "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
        "AC": {"L": 0.77, "H": 0.44},
        "PR": {"N": 0.85, "L": 0.62, "H": 0.27},
        "UI": {"N": 0.85, "R": 0.62},
        "CIA": {"N": 0.0, "L": 0.22, "H": 0.56},
    }
    if (
        metrics["AV"] not in values["AV"]
        or metrics["AC"] not in values["AC"]
        or metrics["UI"] not in values["UI"]
        or metrics["S"] not in {"U", "C"}
        or any(metrics[key] not in values["CIA"] for key in ("C", "I", "A"))
        or metrics["PR"] not in values["PR"]
    ):
        return None

    privilege_weight = values["PR"][metrics["PR"]]
    if metrics["S"] == "C":
        privilege_weight = {"N": 0.85, "L": 0.68, "H": 0.5}[metrics["PR"]]
    impact_subscore = 1 - math.prod(
        1 - values["CIA"][metrics[key]] for key in ("C", "I", "A")
    )
    if impact_subscore <= 0:
        return 0.0

    if metrics["S"] == "U":
        impact = 6.42 * impact_subscore
    else:
        impact = (
            7.52 * (impact_subscore - 0.029)
            - 3.25 * (impact_subscore - 0.02) ** 15
        )
    exploitability = (
        8.22
        * values["AV"][metrics["AV"]]
        * values["AC"][metrics["AC"]]
        * privilege_weight
        * values["UI"][metrics["UI"]]
    )
    base_score = impact + exploitability
    if metrics["S"] == "C":
        base_score = min(10.0, base_score * 1.08)
    return math.ceil((base_score - 1e-10) * 10) / 10


def normalize_cvss(score: Any, vector: Any) -> tuple[float | None, str]:
    """Validate a score/vector pair and reject inconsistent CVSS data."""
    try:
        normalized_score = float(score)
    except (TypeError, ValueError, OverflowError):
        normalized_score = None
    if (
        normalized_score is not None
        and (not math.isfinite(normalized_score) or not 0.0 <= normalized_score <= 10.0)
    ):
        normalized_score = None

    normalized_vector = str(vector or "").strip()
    if normalized_vector:
        vector_score = score_cvss_v31(normalized_vector)
        if vector_score is None:
            return None, ""
        if normalized_score is not None and abs(normalized_score - vector_score) > 0.05:
            return None, ""
        return vector_score, normalized_vector
    return normalized_score, ""


def cvss_assessment(
    score: float | None,
    vector: str,
    vuln_type: str,
    *,
    supplied_score: Any = None,
    supplied_vector: Any = None,
    validation_status: str = "",
) -> tuple[str, str]:
    """Describe scoring provenance without inferring impact from a finding label."""
    if score is not None:
        if vector:
            return "assessed", "CVSS v3.1 base score is supported by a validated vector."
        if supplied_score is not None:
            return (
                "score_only",
                "A valid numeric score is retained without a validated CVSS vector.",
            )
        return "not_assessed", "No validated CVSS vector was supplied."

    if supplied_score is not None or supplied_vector:
        return (
            "not_assessed",
            "Supplied CVSS data was invalid, incomplete, or inconsistent; no "
            "defensible base score could be retained.",
        )

    normalized_type = str(vuln_type or "").strip().lower().replace("_", "-")
    if "header-missing" in normalized_type or normalized_type == "header-missing":
        return (
            "not_assessed",
            "A missing header alone does not establish vulnerability-specific "
            "impact or the CVSS attack and impact metrics.",
        )

    val_status = str(validation_status or "").strip().lower()
    if (
        "header" in normalized_type
        or "cors" in normalized_type
        or val_status in ("observation", "false_positive")
        or normalized_type in ("unmapped-observation", "security-observation")
    ):
        return (
            "not_applicable" if val_status == "not_applicable" else "not_assessed",
            "A missing header alone or security observation does not establish "
            "vulnerability-specific impact or the CVSS attack and impact metrics.",
        )

    return (
        "not_assessed",
        "No validated CVSS base score or complete vector was supplied, so the "
        "required attack and impact metrics cannot be established.",
    )


DEFAULT_CVSS_VECTORS = {
    "sqli": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "sqli-boolean-blind": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "sqli-time-blind": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "sqli-error": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "sqli-oob": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "sqli-waf-bypass": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "timing-sqli": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "error-based": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "xss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "reflected-xss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "dom-xss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "command-injection": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "cmdi": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "csrf": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
    "csrf-unauth": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
    "idor": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    "path-traversal": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "crypto-plaintext-http": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "crypto-http-form-submission": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "crypto-insecure-cookie": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
    "crypto-sensitive-data-exposure": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "crypto-mixed-content": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "crypto-weak-tls-version": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "crypto-weak-cipher": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "crypto-invalid-certificate": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "crypto-no-https-redirect": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
    "ssrf": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
    "ssrf-metadata": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
    "ssrf-internal": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N",
    "ssrf-oob": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N",
    "ssrf-rce": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    "xxe": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "xxe-file-read": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "xxe-ssrf": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
    "xxe-error": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "xxe-oob": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N",
    "jwt-none-algorithm": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "jwt-none-algorithm-accepted": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "jwt-weak-hmac-secret": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "jwt-weak-hmac-secret-accepted": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "ssti": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "open-redirect": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "vulnerable-component": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "mass-assignment": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N",
    "http-parameter-pollution": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
    "hpp": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
}


def calculate_cvss(
    vuln_type: str,
    confidence: int = 100,
    auth_required: bool = False,
    *,
    vector: str = "",
) -> dict[str, Any]:
    """Calculate CVSS v3.1 score and vector for a vulnerability type or explicit vector."""
    normalized_vector = str(vector or "").strip()
    key = str(vuln_type).strip().lower().replace("_", "-") if vuln_type else ""

    # Never fabricate CVSS for missing headers or passive observations
    if not normalized_vector and (
        "header" in key
        or "cors" in key
        or key in ("unmapped-observation", "security-observation")
        or key.startswith("crypto-missing-hsts")
        or key.startswith("crypto-weak-hsts")
    ):
        return {
            "score": None,
            "severity": "NOT_ASSESSED",
            "vector": "",
            "cvss_version": None,
            "status": "not_applicable",
            "rationale": (
                "Missing security headers and passive observations do not establish "
                "vulnerability-specific impact or CVSS attack metrics without verified exploitation."
            ),
        }

    if not normalized_vector and vuln_type:
        if key in DEFAULT_CVSS_VECTORS:
            normalized_vector = DEFAULT_CVSS_VECTORS[key]
        elif "csrf" in key:
            normalized_vector = (
                DEFAULT_CVSS_VECTORS["csrf"]
                if auth_required
                else DEFAULT_CVSS_VECTORS["csrf-unauth"]
            )
        elif "sql" in key or "error-based" in key:
            normalized_vector = DEFAULT_CVSS_VECTORS["sqli"]
        elif "xss" in key:
            normalized_vector = DEFAULT_CVSS_VECTORS["xss"]
        elif "command" in key or "cmdi" in key:
            normalized_vector = DEFAULT_CVSS_VECTORS["command-injection"]
        elif "redirect" in key:
            normalized_vector = DEFAULT_CVSS_VECTORS["open-redirect"]
        elif "traversal" in key:
            normalized_vector = DEFAULT_CVSS_VECTORS["path-traversal"]
        elif "ssrf" in key:
            if "rce" in key:
                normalized_vector = DEFAULT_CVSS_VECTORS["ssrf-rce"]
            elif "oob" in key:
                normalized_vector = DEFAULT_CVSS_VECTORS["ssrf-oob"]
            elif "internal" in key or "lan" in key or "local" in key:
                normalized_vector = DEFAULT_CVSS_VECTORS["ssrf-internal"]
            else:
                normalized_vector = DEFAULT_CVSS_VECTORS["ssrf-metadata"]
        elif "xxe" in key:
            if "ssrf" in key:
                normalized_vector = DEFAULT_CVSS_VECTORS["xxe-ssrf"]
            elif "error" in key:
                normalized_vector = DEFAULT_CVSS_VECTORS["xxe-error"]
            elif "oob" in key:
                normalized_vector = DEFAULT_CVSS_VECTORS["xxe-oob"]
            else:
                normalized_vector = DEFAULT_CVSS_VECTORS["xxe-file-read"]
        elif "ssti" in key:
            normalized_vector = DEFAULT_CVSS_VECTORS["ssti"]
        elif "crypto" in key and not ("hsts" in key):
            normalized_vector = DEFAULT_CVSS_VECTORS["crypto-plaintext-http"]
        elif "parameter" in key or "pollution" in key:
            normalized_vector = DEFAULT_CVSS_VECTORS["http-parameter-pollution"]

    score, valid_vector = normalize_cvss(None, normalized_vector)
    status = "assessed" if valid_vector else "not_assessed"
    return {
        "score": score,
        "severity": (
            severity_from_cvss(score).upper()
            if score is not None
            else "NOT_ASSESSED"
        ),
        "vector": valid_vector,
        "cvss_version": "3.1" if valid_vector else None,
        "status": status,
        "rationale": "CVSS v3.1 base score supported by validated vector." if valid_vector else "No validated CVSS vector available.",
    }


def deterministic_rule_assessment(vuln_type: str) -> dict[str, Any] | None:
    """Return standard CVSS assessment for recognized rule types."""
    res = calculate_cvss(vuln_type)
    if res.get("score") is not None:
        return res
    return None
