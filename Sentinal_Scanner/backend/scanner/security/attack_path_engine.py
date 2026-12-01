"""Evidence-gated, deterministic attack-path summaries for scan findings."""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

from scanner.core.models import Finding, stable_hash
from scanner.utils.redaction import redact


_RULES: dict[str, dict[str, Any]] = {
    "ssrf": {
        "label": "Server-side request forgery",
        "bridge": (
            ("internal resource access", re.compile(
                r"169\.254\.169\.254|metadata(?: endpoint| service)?|internal (?:host|service|resource|network)|"
                r"localhost|127\.0\.0\.1|private (?:host|address|network)", re.I
            )),
            ("credential or token exposure", re.compile(
                r"credential|access token|bearer token|secret key|password|access key", re.I
            )),
            ("privileged resource access", re.compile(
                r"\badmin(?:istrator)?\b|privileged|management console|control plane", re.I
            )),
        ),
        "impact": "Internal resource access may expose credentials or privileged services when confirmed by evidence.",
        "remediation": "Restrict outbound destinations, block private and metadata ranges, and validate resolved addresses.",
    },
    "idor": {
        "label": "Insecure direct object reference",
        "bridge": (
            ("cross-user object access", re.compile(
                r"another user|other user|different user|cross[- ]user|unauthorized object|"
                r"object(?: id| identifier)?|record belonging to", re.I
            )),
            ("sensitive data exposure", re.compile(
                r"sensitive|personal data|email address|account data|private record|customer data|"
                r"unauthorized (?:read|access)|data exposure", re.I
            )),
        ),
        "impact": "Cross-user object access may expose sensitive records.",
        "remediation": "Enforce object-level authorization on every read and write using the authenticated principal.",
    },
    "sqli": {
        "label": "SQL injection",
        "bridge": (
            ("database query influence", re.compile(
                r"sql syntax|database error|query result|union select|database response|"
                r"table(?: name| contents)?|database access|sql execution", re.I
            )),
            ("sensitive database data", re.compile(
                r"credential|password|email|personal data|customer data|sensitive record|"
                r"database contents|user record", re.I
            )),
        ),
        "impact": "Database query influence may expose or modify sensitive records.",
        "remediation": "Use parameterized queries and least-privilege database accounts.",
    },
    "xss": {
        "label": "Cross-site scripting",
        "bridge": (
            ("client-side script execution", re.compile(
                r"payload executed|script executed|javascript executed|alert\(|dom sink|"
                r"reflected marker|stored marker|execution confirmed", re.I
            )),
            ("session or account impact", re.compile(
                r"session|cookie|bearer token|access token|account|authenticated user", re.I
            )),
        ),
        "impact": "Script execution can affect users; session or account impact requires separate evidence.",
        "remediation": "Apply context-aware output encoding and a restrictive Content Security Policy.",
    },
    "jwt": {
        "label": "JWT authentication weakness",
        "bridge": (
            ("token validation weakness", re.compile(
                r"unsigned token|alg(?:orithm)?\s*(?:none|disabled)|signature (?:not|was not) verified|"
                r"forged token|tampered token accepted|invalid token accepted", re.I
            )),
            ("privileged claim accepted", re.compile(
                r"admin(?:istrator)? claim|privileged role|role escalation|admin access|"
                r"elevated permission", re.I
            )),
        ),
        "impact": "Weak token validation may permit unauthorized or privileged access.",
        "remediation": "Pin allowed signing algorithms and validate signature, issuer, audience, and claims.",
    },
    "path-traversal": {
        "label": "Path traversal",
        "bridge": (
            ("local file access", re.compile(
                r"/etc/passwd|/etc/shadow|windows\\win\.ini|file contents|local file read|"
                r"traversal (?:read|returned)|sensitive file", re.I
            )),
            ("credential or configuration exposure", re.compile(
                r"credential|password|secret|token|config(?:uration)? file|private key|environment file", re.I
            )),
        ),
        "impact": "Arbitrary local file reads may expose credentials or configuration.",
        "remediation": "Canonicalize requested paths and restrict file access to an explicit allowed directory.",
    },
    "xxe": {
        "label": "XML external entity injection",
        "bridge": (
            ("external entity resolution", re.compile(
                r"external entity|entity expansion|xxe|doctype|xml entity", re.I
            )),
            ("local file or internal resource access", re.compile(
                r"/etc/passwd|file contents|local file read|internal (?:host|service|resource)|"
                r"metadata endpoint|169\.254\.169\.254", re.I
            )),
        ),
        "impact": "External entity resolution may expose local files or reach internal resources.",
        "remediation": "Disable external entity resolution and DTD processing in XML parsers.",
    },
    "command-injection": {
        "label": "Command injection",
        "bridge": (
            ("operating-system command execution", re.compile(
                r"command (?:output|executed)|shell output|uid=\d+|whoami output|"
                r"execution marker|command injection confirmed", re.I
            )),
            ("system compromise indicator", re.compile(
                r"root\b|administrator|system file|host compromise|command output", re.I
            )),
        ),
        "impact": "Command execution may compromise the affected host.",
        "remediation": "Avoid shell execution and pass validated arguments to safe APIs.",
    },
}

_TYPE_ALIASES = {
    "blind-ssrf": "ssrf",
    "ssrf-blind": "ssrf",
    "xss-dom": "xss",
    "xss-reflected": "xss",
    "reflected-xss": "xss",
    "xss-stored": "xss",
    "stored-xss": "xss",
    "sqli-error": "sqli",
    "error-based-sqli": "sqli",
    "sqli-boolean-blind": "sqli",
    "sqli-time-blind": "sqli",
    "sqli-oob": "sqli",
    "jwt-none-algorithm": "jwt",
    "jwt-weak-signature": "jwt",
    "directory-traversal": "path-traversal",
    "xxe-injection": "xxe",
    "cmdi": "command-injection",
}
_CONFIRMED_TERMS = re.compile(
    r"\b(?:read|retrieved|returned|disclosed|exposed|accessed|executed|accepted|"
    r"extracted|exfiltrated|matched)\b.{0,100}\b(?:file|data|record|credential|token|"
    r"resource|command|claim|response|content|marker|output|admin|database|entity)\b|"
    r"\b(?:file|data|record|credential|token|resource|command|claim|response|content|"
    r"marker|output|admin|database|entity)\b.{0,100}\b(?:read|retrieved|returned|"
    r"disclosed|exposed|accessed|executed|accepted|extracted|exfiltrated|matched)\b",
    re.I,
)
_HYPOTHESIS_TERMS = re.compile(r"\b(?:may|might|could|potential(?:ly)?|theoretically)\b", re.I)


def _as_dict(value: Finding | Mapping[str, Any]) -> dict[str, Any]:
    if isinstance(value, Finding):
        return value.to_dict()
    return dict(value)


def _text(value: Any, *, limit: int = 4000) -> str:
    parts: list[str] = []
    if isinstance(value, Mapping):
        for key, item in value.items():
            if str(key).lower() in {"evidence", "description", "message", "response", "excerpt", "proof"}:
                parts.append(_text(item, limit=limit))
    elif isinstance(value, (list, tuple)):
        for item in value:
            parts.append(_text(item, limit=limit))
    elif value is not None:
        parts.append(str(value))
    return " ".join(parts)[:limit]


def _evidence_text(finding: Mapping[str, Any]) -> str:
    chunks = [
        _text(finding.get("discovery_evidence")),
        _text(finding.get("evidence")),
        _text(finding.get("description")),
        _text(finding.get("proof")),
        _text(finding.get("metadata")),
    ]
    occurrences = finding.get("occurrences")
    if isinstance(occurrences, list):
        chunks.extend(_text(item) for item in occurrences[:20])
    return " ".join(chunk for chunk in chunks if chunk).strip()[:12000]


def _priority(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


class AttackPathEngine:
    """Build impact paths only from finding evidence; never recalculate finding risk."""

    def analyze(
        self,
        findings: Iterable[Finding | Mapping[str, Any]],
        risk_assessment: Mapping[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        risk_rows = {
            str(row.get("finding_id")): row
            for row in ((risk_assessment or {}).get("top_risks") or [])
            if isinstance(row, Mapping) and row.get("finding_id")
        }
        paths: list[dict[str, Any]] = []
        seen: set[str] = set()
        for item in findings:
            finding = _as_dict(item)
            evidence = _evidence_text(finding)
            if not evidence:
                continue
            raw_type = re.sub(r"[-_\s]+", "-", str(
                finding.get("vuln_type") or finding.get("type") or finding.get("category") or ""
            ).strip().lower())
            family = _TYPE_ALIASES.get(raw_type, raw_type)
            rule = _RULES.get(family)
            if rule is None:
                continue

            supported_stages = [
                label for label, pattern in rule["bridge"] if pattern.search(evidence)
            ]
            if not supported_stages:
                continue

            finding_id = str(finding.get("finding_id") or finding.get("id") or "")
            if not finding_id:
                continue
            endpoint = str(
                finding.get("normalized_endpoint")
                or finding.get("url")
                or finding.get("target_url")
                or ""
            )
            path_id = "path_" + stable_hash(finding_id, family, supported_stages, length=24)
            if path_id in seen:
                continue
            seen.add(path_id)

            risk_row = risk_rows.get(finding_id, {})
            risk_score = finding.get("risk_score", risk_row.get("risk_score"))
            risk_level = finding.get("risk_level", risk_row.get("risk_level", ""))
            priority = finding.get("priority", risk_row.get("priority", ""))
            proof_status = str(finding.get("proof_status") or "").lower()
            confirmed = (
                proof_status == "succeeded"
                and len(supported_stages) == len(rule["bridge"])
                and bool(_CONFIRMED_TERMS.search(evidence))
                and not _HYPOTHESIS_TERMS.search(evidence)
            )
            speculative = bool(_HYPOTHESIS_TERMS.search(evidence))
            status = "CONFIRMED" if confirmed else "SPECULATIVE" if speculative else "POTENTIAL"
            confidence = max(0, min(100, _priority(finding.get("confidence"))))
            safe_evidence = redact(evidence[:1200])
            stages = ["Observed endpoint", rule["label"], *supported_stages]
            nodes = [
                {"node_id": f"{path_id}_n{index}", "type": "endpoint" if index == 0 else "impact", "label": stage}
                for index, stage in enumerate(stages)
            ]
            edges = [
                {"from": nodes[index]["node_id"], "to": nodes[index + 1]["node_id"], "evidence_supported": True}
                for index in range(len(nodes) - 1)
            ]
            title = f"{rule['label']} impact path"
            paths.append({
                "path_id": path_id,
                "title": title,
                "description": (
                    "A deterministic relationship derived from the finding's recorded evidence. "
                    "Impact stages are limited to evidence-matched observations."
                ),
                "entry_point": {
                    "url": endpoint,
                    "method": str(finding.get("method") or "GET").upper(),
                    "parameter": str(finding.get("parameter_name") or finding.get("param") or ""),
                },
                "nodes": nodes,
                "edges": edges,
                "finding_ids": [finding_id],
                "evidence": [{
                    "finding_id": finding_id,
                    "excerpt": safe_evidence,
                    "source_engine": finding.get("source_engine") or "",
                }],
                "status": status,
                "confidence": confidence,
                "risk_score": risk_score,
                "risk_level": risk_level,
                "priority": priority,
                "impact": rule["impact"],
                "remediation_summary": str(finding.get("remediation") or rule["remediation"]),
                "finding_metadata": {
                    "type": finding.get("vuln_type") or finding.get("type") or "",
                    "severity": finding.get("severity") or "",
                    "cvss_score": finding.get("cvss_score"),
                    "cwe": finding.get("cwe") or "",
                    "owasp": finding.get("owasp_category") or finding.get("owasp") or "",
                    "occurrence_count": finding.get("occurrence_count", 1),
                    "source_engine": finding.get("source_engine") or "",
                    "source_engines": list(finding.get("source_engines") or []),
                },
            })
        return paths


attack_path_engine = AttackPathEngine()
