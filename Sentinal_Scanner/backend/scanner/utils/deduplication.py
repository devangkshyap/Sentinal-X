"""Normalize and deduplicate scanner findings without discarding evidence."""
from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
from typing import Any, Dict, Iterable, List
from urllib.parse import parse_qsl, urljoin, urlsplit

from scanner.core.models import infer_parameter_location, normalize_endpoint
from scanner.core.product_identity import PRODUCT_ID
from scanner.utils.cvss_calculator import (
    normalize_cvss,
)
from scanner.utils.severity import SEVERITY_RANK, classify_severity, normalize_severity

_TRACKING_PARAMETERS = {
    "dclid",
    "fbclid",
    "gclid",
    "mc_cid",
    "mc_eid",
    "msclkid",
    "yclid",
    "_ga",
}
_UNSTABLE_OCCURRENCE_FIELDS = {
    "created_at",
    "finding_id",
    "id",
    "occurrence_id",
    "request_id",
    "scan_id",
    "timestamp",
    "updated_at",
}


def normalize_vulnerability_type(value: Any) -> str:
    """Normalize separators and casing without merging distinct vulnerability classes."""
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", str(value or "unknown"))
    normalized = re.sub(r"[-_\s]+", "-", text.strip().lower())
    if normalized in {
        "header-hsts-missing",
        "hsts-missing",
        "missing-hsts",
        "missing-strict-transport-security",
    }:
        return "crypto-missing-hsts"
    return normalized


def is_obsolete_finding(finding: Dict[str, Any]) -> bool:
    """Identify legacy observations that are not meaningful security findings."""
    vuln_type = normalize_vulnerability_type(
        finding.get("type") or finding.get("vuln_type") or finding.get("category")
    )
    parameter = str(
        finding.get("param")
        or finding.get("parameter")
        or finding.get("parameter_name")
        or ""
    ).strip().lower()
    return vuln_type == "header-missing" and parameter == "x-xss-protection"


def _url_identity(
    url: str,
    target_url: str = "",
    *,
    normalize_dynamic_segments: bool = True,
) -> str:
    candidate = str(url or "").strip()
    if not candidate:
        candidate = str(target_url or "").strip()
    elif target_url:
        candidate = urljoin(target_url.rstrip("/") + "/", candidate)

    parsed = urlsplit(candidate)
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower()
    try:
        port = parsed.port
    except ValueError:
        port = None
    if port and not (
        (scheme == "http" and port == 80)
        or (scheme == "https" and port == 443)
    ):
        host = f"{hostname}:{port}"
    else:
        host = hostname
    if ":" in hostname and not hostname.startswith("["):
        host = f"[{host}]"
    origin = f"{scheme}://{host}" if scheme and host else ""

    path = parsed.path or "/"
    path = re.sub(r"/{2,}", "/", path)
    path = posixpath.normpath(path)
    if not path.startswith("/"):
        path = "/" + path
    if normalize_dynamic_segments:
        path = normalize_endpoint(path) or "/"

    query_keys = sorted({
        key
        for key, _value in parse_qsl(parsed.query, keep_blank_values=True)
        if key.lower() not in _TRACKING_PARAMETERS
        and not key.lower().startswith("utm_")
    })
    query_suffix = "?" + "&".join(query_keys) if query_keys else ""
    return f"{origin}{path}{query_suffix}"


def _finding_url(
    finding: Dict[str, Any],
    *,
    target_url: str,
    source_root: str = "",
) -> str:
    direct_url = finding.get("url") or finding.get("action") or finding.get("target_url")
    if direct_url:
        return str(direct_url)
    file_path = finding.get("file") or finding.get("file_path") or finding.get("filename")
    if file_path:
        file_text = str(file_path)
        if source_root and (os.path.isabs(file_text) or re.match(r"^[a-zA-Z]:[\\/]", file_text)):
            try:
                relative = os.path.relpath(file_text, source_root)
                if relative != os.pardir and not relative.startswith(os.pardir + os.sep):
                    file_text = relative
            except ValueError:
                pass
        file_text = file_text.replace("\\", "/")
        if re.match(r"^[a-zA-Z]:/", file_text):
            file_text = file_text[3:]
        file_text = file_text.lstrip("/")
        return urljoin(target_url.rstrip("/") + "/", f"_source/{file_text}")
    return str(target_url or "")


def finding_fingerprint(
    finding: Dict[str, Any],
    *,
    target_url: str = "",
    source_root: str = "",
) -> str:
    """Return a stable identity independent of scan, request, and evidence metadata."""
    raw = finding or {}
    vuln_type = normalize_vulnerability_type(
        raw.get("type") or raw.get("vuln_type") or raw.get("category")
    )
    url = _finding_url(raw, target_url=target_url, source_root=source_root)
    endpoint = _url_identity(str(url or ""), target_url)
    if vuln_type == "crypto-missing-hsts":
        parsed_url = urlsplit(str(url or target_url or ""))
        hostname = (parsed_url.hostname or "").lower()
        try:
            port = parsed_url.port
        except ValueError:
            port = None
        if hostname:
            host = f"[{hostname}]" if ":" in hostname else hostname
            if port and not (
                (parsed_url.scheme.lower() == "http" and port == 80)
                or (parsed_url.scheme.lower() == "https" and port == 443)
            ):
                host = f"{host}:{port}"
            endpoint = f"{parsed_url.scheme.lower()}://{host}"
    method = str(raw.get("method") or raw.get("http_method") or "GET").strip().upper()
    parameter = str(
        raw.get("param")
        or raw.get("parameter")
        or raw.get("parameter_name")
        or raw.get("sink")
        or ""
    ).strip()
    location = infer_parameter_location(raw, method=method, vuln_type=vuln_type)
    cve = str(raw.get("cve_id") or raw.get("cve") or "").strip().upper()
    sast_line = ""
    if raw.get("file") or raw.get("file_path") or raw.get("filename"):
        sast_line = str(raw.get("line") or raw.get("start_line") or "")
    issue_identifier = (
        raw.get("package_name")
        or raw.get("package")
        or raw.get("dependency")
        or raw.get("component")
        or ""
    )
    if not issue_identifier and str(raw.get("category") or "").lower() == "dependency":
        issue_identifier = raw.get("message") or ""
    identity = json.dumps(
        [vuln_type, endpoint, method, parameter, location, cve, sast_line, issue_identifier],
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def _source_engine(finding: Dict[str, Any], default: str) -> str:
    explicit = finding.get("source_engine") or finding.get("engine")
    if explicit:
        engine = normalize_vulnerability_type(explicit)
        if engine in {"semgrep", "taint-analyzer", "sast-scanner"}:
            return "sast"
        return engine

    source = normalize_vulnerability_type(
        finding.get("scanner") or finding.get("source") or ""
    )
    if source == "nuclei":
        return "nuclei"
    if source in {"sast", "semgrep", "taint-analyzer", "sast-scanner"}:
        return "sast"
    return "sast" if default.lower() == "sast" else PRODUCT_ID


def _occurrence_detector(occurrence: Dict[str, Any]) -> str:
    module = (
        occurrence.get("scanner")
        or occurrence.get("module")
        or occurrence.get("source_module")
        or occurrence.get("detector")
    )
    if module:
        return normalize_vulnerability_type(module)
    source = normalize_vulnerability_type(occurrence.get("source") or "")
    if source and source not in {
        "dast", "api", "scan", "unknown", "secprobe", "secprobe-a", "sentinal",
    }:
        return source
    return normalize_vulnerability_type(
        occurrence.get("source_engine") or occurrence.get("engine") or "unknown"
    )


def _unique_values(values: Iterable[Any]) -> List[Any]:
    result: List[Any] = []
    seen = set()
    for value in values:
        if value in (None, ""):
            continue
        marker = json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
        if marker not in seen:
            seen.add(marker)
            result.append(value)
    return result


def _severity(value: Any) -> str:
    return normalize_severity(value)


def _severity_rank(value: Any) -> int:
    return SEVERITY_RANK[_severity(value)]


def _valid_cvss(value: Any) -> float | None:
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    return score if 0.0 <= score <= 10.0 else None


def _occurrence(finding: Dict[str, Any], *, default_engine: str) -> Dict[str, Any]:
    occurrence: Dict[str, Any] = {}
    for key, value in finding.items():
        if key in _UNSTABLE_OCCURRENCE_FIELDS or key in {
            "fingerprint",
            "occurrences",
            "occurrence_count",
            "source_engines",
        }:
            continue
        if value not in (None, "", [], {}):
            occurrence[key] = value
    occurrence["source_engine"] = _source_engine(finding, default_engine)
    return occurrence


def _occurrence_key(
    occurrence: Dict[str, Any],
    *,
    target_url: str,
    host_scoped: bool = False,
    include_context: bool = True,
) -> str:
    url = (
        occurrence.get("url")
        or occurrence.get("action")
        or occurrence.get("target_url")
        or target_url
    )
    material = {
        "endpoint": _url_identity(
            str(url or ""),
            target_url,
            normalize_dynamic_segments=False,
        ),
        "method": str(occurrence.get("method") or occurrence.get("http_method") or "GET").upper(),
        "parameter": occurrence.get("param") or occurrence.get("parameter") or occurrence.get("parameter_name") or "",
    }
    if include_context and not host_scoped:
        material.update({
            "payload": occurrence.get("payload", ""),
            "evidence": occurrence.get("evidence") or occurrence.get("discovery_evidence") or occurrence.get("message") or "",
            "request": occurrence.get("request") or occurrence.get("http_request") or "",
            "response": occurrence.get("response") or occurrence.get("http_response") or "",
        })
    metadata = occurrence.get("metadata")
    if isinstance(metadata, dict) and metadata.get("resource_url"):
        material["resource_url"] = metadata["resource_url"]
        material["resource_occurrence_index"] = metadata.get("occurrence_index", 1)
    encoded = json.dumps(material, sort_keys=True, ensure_ascii=False, default=str, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def normalize_and_deduplicate_findings(
    findings: Iterable[Dict[str, Any]],
    *,
    target_url: str = "",
    source_root: str = "",
    discovery_method: str = "dast",
) -> List[Dict[str, Any]]:
    """Merge only findings with the same endpoint-level identity and retain occurrences."""
    groups: Dict[str, Dict[str, Any]] = {}
    occurrence_keys: Dict[str, set[str]] = {}
    occurrence_locations: Dict[str, Dict[str, Dict[str, int]]] = {}
    for raw in findings or []:
        if not isinstance(raw, dict):
            continue
        if is_obsolete_finding(raw):
            continue
        fingerprint = finding_fingerprint(
            raw,
            target_url=target_url,
            source_root=source_root,
        )
        vulnerability_type = normalize_vulnerability_type(
            raw.get("type") or raw.get("vuln_type") or raw.get("category")
        )
        current = groups.get(fingerprint)
        engine = _source_engine(raw, discovery_method)
        occurrences = raw.get("occurrences")
        candidates = (
            [entry for entry in occurrences if isinstance(entry, dict)]
            if isinstance(occurrences, list) and occurrences
            else [_occurrence(raw, default_engine=discovery_method)]
        )

        if current is None:
            current = dict(raw)
            current["type"] = normalize_vulnerability_type(
                raw.get("type") or raw.get("vuln_type") or raw.get("category")
            )
            current["fingerprint"] = fingerprint
            current["source_engine"] = engine
            current["source_engines"] = []
            current["occurrences"] = []
            current["references"] = []
            current["_cwe_values"] = []
            current["_owasp_values"] = []
            current["_cvss_values"] = []
            current["_severity"] = "not_assessed"
            current["_confidence"] = 0
            current["_occurrence_keys"] = set()
            current["_cvss_vectors"] = []
            groups[fingerprint] = current
            occurrence_keys[fingerprint] = current["_occurrence_keys"]
            occurrence_locations[fingerprint] = {}
        else:
            for field_name in ("title", "description", "remediation", "cvss_vector"):
                if not current.get(field_name) and raw.get(field_name):
                    current[field_name] = raw[field_name]
            metadata = raw.get("metadata")
            if isinstance(metadata, dict):
                merged_metadata = current.get("metadata")
                if not isinstance(merged_metadata, dict):
                    merged_metadata = {}
                for metadata_key, metadata_value in metadata.items():
                    if metadata_value in (None, "", [], {}):
                        continue
                    previous_value = merged_metadata.get(metadata_key)
                    if previous_value in (None, "", [], {}):
                        merged_metadata[metadata_key] = metadata_value
                    elif previous_value != metadata_value:
                        merged_metadata[metadata_key] = _unique_values(
                            [
                                *(previous_value if isinstance(previous_value, list) else [previous_value]),
                                *(metadata_value if isinstance(metadata_value, list) else [metadata_value]),
                            ]
                        )
                current["metadata"] = merged_metadata

        current["source_engines"] = _unique_values(
            [*current["source_engines"], engine]
        )
        existing_engines = raw.get("source_engines")
        if isinstance(existing_engines, list):
            current["source_engines"] = _unique_values(
                [*current["source_engines"], *existing_engines]
            )

        for item in candidates:
            normalized_occurrence = _occurrence(item, default_engine=engine)
            host_scoped = vulnerability_type == "crypto-missing-hsts"
            key = _occurrence_key(
                normalized_occurrence,
                target_url=target_url,
                host_scoped=host_scoped,
            )
            if key in occurrence_keys[fingerprint]:
                continue
            occurrence_keys[fingerprint].add(key)
            location_key = _occurrence_key(
                normalized_occurrence,
                target_url=target_url,
                host_scoped=host_scoped,
                include_context=False,
            )
            detector = _occurrence_detector(normalized_occurrence)
            detectors = occurrence_locations[fingerprint].setdefault(
                location_key, {}
            )
            if detectors and detector not in detectors:
                occurrence_index = next(iter(detectors.values()))
                existing = current["occurrences"][occurrence_index]
                evidence = (
                    normalized_occurrence.get("evidence")
                    or normalized_occurrence.get("discovery_evidence")
                    or normalized_occurrence.get("message")
                )
                if evidence:
                    existing["supporting_evidence"] = _unique_values([
                        *(existing.get("supporting_evidence") or [
                            existing.get("evidence")
                            or existing.get("discovery_evidence")
                            or existing.get("message")
                        ]),
                        evidence,
                    ])
                existing["source_engines"] = _unique_values([
                    *(existing.get("source_engines") or []),
                    existing.get("source_engine"),
                    normalized_occurrence.get("source_engine"),
                ])
                detectors[detector] = occurrence_index
            else:
                detectors[detector] = len(current["occurrences"])
                current["occurrences"].append(normalized_occurrence)

        provided_count = raw.get("occurrence_count")
        try:
            current["occurrence_count"] = max(
                int(current.get("occurrence_count") or 0),
                int(provided_count or 0),
                len(current["occurrences"]),
            )
        except (TypeError, ValueError):
            current["occurrence_count"] = max(
                len(current["occurrences"]),
                int(current.get("occurrence_count") or 0),
            )

        raw_cvss_score = raw.get("cvss_score")
        if raw_cvss_score is None:
            raw_cvss_score = raw.get("cvss")
        score, normalized_vector = normalize_cvss(
            raw_cvss_score,
            raw.get("cvss_vector"),
        )
        severity = classify_severity(raw.get("severity"), score)
        if _severity_rank(severity) > _severity_rank(current["_severity"]):
            current["_severity"] = severity
        score = _valid_cvss(score)
        if score is not None:
            current["_cvss_values"].append(score)
            current["_cvss_vectors"].append((score, normalized_vector))
        confidence = raw.get("confidence")
        try:
            current["_confidence"] = max(current["_confidence"], int(confidence or 0))
        except (TypeError, ValueError):
            pass
        current["references"] = _unique_values([
            *current["references"],
            *(raw.get("references") if isinstance(raw.get("references"), list) else []),
        ])
        for raw_key, collected_key in (
            ("cwe", "_cwe_values"),
            ("owasp_category", "_owasp_values"),
            ("owasp", "_owasp_values"),
        ):
            value = raw.get(raw_key)
            if isinstance(value, list):
                current[collected_key] = _unique_values(
                    [*current[collected_key], *value]
                )
            elif value:
                current[collected_key] = _unique_values(
                    [*current[collected_key], value]
                )
        previous_urls = current.get("affected_urls")
        if not isinstance(previous_urls, list):
            previous_urls = [previous_urls] if previous_urls else []
        current["affected_urls"] = _unique_values([
            *previous_urls,
            *[
                item.get("url") or item.get("action") or item.get("target_url")
                for item in candidates
                if item.get("url") or item.get("action") or item.get("target_url")
            ],
        ])

    result: List[Dict[str, Any]] = []
    for finding in groups.values():
        severity = finding.pop("_severity")
        finding["confidence"] = finding.pop("_confidence")
        scores = finding.pop("_cvss_values")
        if scores:
            finding["cvss_score"] = max(scores)
            vectors = finding.pop("_cvss_vectors")
            finding["cvss_vector"] = next(
                (
                    vector for score, vector in vectors
                    if score == finding["cvss_score"] and vector
                ),
                finding.get("cvss_vector", ""),
            )
            finding["cvss_version"] = (
                "3.1"
                if finding.get("cvss_vector", "").startswith("CVSS:3.1/")
                else str(finding.get("cvss_version") or "")
            )
            severity = classify_severity(severity, finding["cvss_score"])
        else:
            finding.pop("cvss_score", None)
            finding.pop("_cvss_vectors", None)
            finding["cvss_vector"] = ""
            finding["cvss_version"] = ""
        if severity == "not_assessed":
            finding.pop("severity", None)
        else:
            finding["severity"] = severity
        cwe_values = finding.pop("_cwe_values")
        if cwe_values:
            finding["cwe"] = cwe_values[0]
            if len(cwe_values) > 1:
                if not isinstance(finding.get("metadata"), dict):
                    finding["metadata"] = {}
                finding["metadata"]["cwe_values"] = cwe_values
        owasp_values = finding.pop("_owasp_values")
        if owasp_values:
            finding["owasp_category"] = owasp_values[0]
            if len(owasp_values) > 1:
                if not isinstance(finding.get("metadata"), dict):
                    finding["metadata"] = {}
                finding["metadata"]["owasp_values"] = owasp_values
        finding["occurrence_count"] = max(
            int(finding.get("occurrence_count") or 0),
            len(finding["occurrences"]),
        )
        finding.pop("_occurrence_keys", None)
        result.append(finding)
    return result


def deduplicate_and_group(findings, *, target_url: str = "", source_root: str = "", discovery_method: str = "dast"):
    """Backward-compatible entry point for the DAST scan pipeline."""
    return normalize_and_deduplicate_findings(
        findings,
        target_url=target_url,
        source_root=source_root,
        discovery_method=discovery_method,
    )


def deduplicate_findings(findings):
    """Compatibility helper that now merges duplicate evidence instead of dropping it."""
    return normalize_and_deduplicate_findings(findings)


def aggregate_by_type(findings):
    """Group findings by vulnerability type for summary."""
    aggregated: Dict[str, List[Dict[str, Any]]] = {}
    for finding in findings:
        vuln_type = normalize_vulnerability_type(
            finding.get("type") or finding.get("vuln_type") or finding.get("category")
        )
        aggregated.setdefault(vuln_type, []).append(finding)
    return aggregated
