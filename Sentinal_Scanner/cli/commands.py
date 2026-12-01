from __future__ import annotations

import argparse
import importlib
import json
import os
import re
import shutil
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cli import __version__


PROJECT_ROOT = Path(__file__).resolve().parents[1]
BACKEND_ROOT = PROJECT_ROOT / "backend"
REPORTS_ROOT = BACKEND_ROOT / "reports"
_CALLER_CWD = Path.cwd()


class CliError(Exception):
    """An expected, user-actionable CLI failure."""

    exit_code = 2


class InfrastructureError(CliError):
    """A scanner or storage failure distinct from a security gate decision."""

    exit_code = 3

def _load_backend():
    if not BACKEND_ROOT.is_dir():
        raise InfrastructureError(f"Backend directory not found: {BACKEND_ROOT}")

    backend_path = str(BACKEND_ROOT)
    if backend_path not in sys.path:
        sys.path.insert(0, backend_path)

    from scanner.core.config import get_product_env

    configured_db = get_product_env("SECPROBE_DB_PATH")
    if configured_db:
        db_path = Path(configured_db)
        if not db_path.is_absolute():
            configured_db = str((BACKEND_ROOT / db_path).resolve())
        os.environ["SECPROBE_DB_PATH"] = configured_db
    else:
        os.environ["SECPROBE_DB_PATH"] = str(REPORTS_ROOT / "secprobe.sqlite3")

    previous_cwd = Path.cwd()
    try:
        os.chdir(BACKEND_ROOT)
        backend = importlib.import_module("api_server")
    except ImportError as exc:
        raise InfrastructureError(
            f"Scanner is not available; install the project with `pip install -e .` "
            f"and check the missing dependency: {exc.name or exc}"
        ) from exc
    finally:
        os.chdir(previous_cwd)

    backend.REPORTS_DIR = str(REPORTS_ROOT)
    REPORTS_ROOT.mkdir(parents=True, exist_ok=True)
    return backend


def _repository(backend):
    repo = backend._storage_repo()
    if repo is None:
        raise InfrastructureError("Scanner storage is unavailable.")
    return repo


def _stored_scan(backend, repo, scan_id: str) -> dict[str, Any] | None:
    scan = backend._get_scan_state(scan_id)
    if scan is None and hasattr(repo, "get_scan_state"):
        scan = repo.get_scan_state(scan_id)
    if scan is None and hasattr(repo, "get_scan"):
        scan = repo.get_scan(scan_id)
    return scan


def _timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def _redact_output(value: Any) -> Any:
    backend_path = str(BACKEND_ROOT)
    if backend_path not in sys.path:
        sys.path.insert(0, backend_path)
    return importlib.import_module("scanner.utils.redaction").redact(value)


def _severity(finding: dict[str, Any]) -> str:
    severity = str(
        finding.get("severity")
        or finding.get("risk")
        or finding.get("level")
        or "info"
    ).strip().lower()
    return "info" if severity in {"informational", "information"} else severity


def _env_enabled(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def _load_auth_config(path: str | None) -> dict[str, Any] | None:
    if not path:
        return None
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise CliError("Authentication file must be readable JSON.") from exc
    if not isinstance(value, dict):
        raise CliError("Authentication file must contain a JSON object.")
    return value


def _finding_type(finding: dict[str, Any]) -> str:
    return str(
        finding.get("title")
        or finding.get("vuln_type")
        or finding.get("type")
        or finding.get("name")
        or "Finding"
    )


def _finding_url(finding: dict[str, Any]) -> str:
    return str(
        finding.get("target_url")
        or finding.get("url")
        or finding.get("normalized_endpoint")
        or "-"
    )


def _scan(
    args: argparse.Namespace,
    *,
    imports: dict[str, Any] | None = None,
    api_mode: bool = False,
) -> int:
    backend = _load_backend()
    try:
        request_schema = importlib.import_module("scanner.security.api_validation")
    except ImportError as exc:
        raise InfrastructureError(
            f"Scanner is not available; install the project with `pip install -e .` "
            f"and check the missing dependency: {exc.name or exc}"
        ) from exc

    profile = getattr(args, "profile", None)
    auth_config = _load_auth_config(getattr(args, "auth_file", None))
    safety_mode = getattr(args, "safety_mode", "safe")
    if api_mode and profile is None:
        profile = "api"
    nuclei_enabled = getattr(args, "nuclei", None)
    if (
        nuclei_enabled is None
        and profile is None
        and "NUCLEI_ENABLED" in os.environ
    ):
        nuclei_enabled = _env_enabled("NUCLEI_ENABLED")
    sequence_config = None
    sequence_file = getattr(args, "sequence_file", None)
    if sequence_file:
        sequence_runner = importlib.import_module("scanner.core.sequence_runner")
        sequence_config = sequence_runner.load_sequence_workflows(sequence_file)
        if not sequence_config:
            raise CliError("Sequence workflow file must contain at least one workflow with steps.")

    try:
        scan_request = request_schema.ScanRequestSchema(
            url=args.target,
            depth=args.depth,
            profile=profile,
            timeout=args.timeout,
            safety_mode=safety_mode,
            auth=auth_config,
            nuclei=nuclei_enabled,
            imports=imports,
        )
    except request_schema.ValidationError as exc:
        if any(error.get("loc", (None,))[0] == "url" for error in exc.errors()):
            raise CliError("Invalid target URL. Provide a valid HTTP or HTTPS URL.") from exc
        details = "; ".join(
            str(error.get("msg", "invalid value"))
            for error in exc.errors()
        )
        raise CliError(f"Invalid scan configuration: {details}") from exc

    target = str(scan_request.url)
    valid, reason = backend._validate_outbound_target(
        target,
        safety_mode=scan_request.safety_mode.value,
        allow_private_targets=scan_request.allow_private_targets,
    )
    if not valid:
        raise CliError(f"Target validation failed: {reason}")

    repo = _repository(backend)
    scan_id = str(uuid.uuid4())
    started_at = _timestamp()
    backend._set_scan_state(scan_id, {
        "status": "running",
        "target": target,
        "mode": "dast",
        "scan_type": "API" if api_mode else "DAST",
        "tenant_id": "org_secprobe_hq",
        "started_at": started_at,
        "scanner_engines": [backend.PRODUCT_ID] + (
            ["nuclei"]
            if backend._nuclei_enabled_for_profile(nuclei_enabled, profile)
            else []
        ),
    })

    print(f"SecProbe v{__version__} — {'API Security' if api_mode else 'Web Vulnerability Assessment'}")
    print(f"Target  : {_redact_output(target)}")
    if profile:
        print(f"Profile : {profile}")
    print(f"Depth   : {scan_request.depth}")
    print(f"Timeout : {scan_request.timeout}s per request")
    effective_nuclei = backend._nuclei_enabled_for_profile(nuclei_enabled, profile)
    print(f"Engines : {'SecProbe A + Nuclei' if effective_nuclei else 'SecProbe A'}")
    print(f"Scan ID : {scan_id}")
    print("[✓] Target validation passed")

    worker = threading.Thread(
        target=backend.run_scan,
        args=(
            scan_id,
            target,
            scan_request.depth,
            scan_request.timeout,
            auth_config,
            "scan",
            imports,
            sequence_config,
            nuclei_enabled,
            scan_request.safety_mode.value,
            scan_request.allow_private_targets,
            profile,
        ),
        name=f"secprobe-scan-{scan_id}",
        daemon=True,
    )
    worker.start()

    seen_events: set[tuple[str, str, str]] = set()
    terminal_statuses = {"completed", "failed"}
    while True:
        scan = _stored_scan(backend, repo, scan_id) or {}
        for event in scan.get("events") or []:
            event_key = (
                str(event.get("timestamp") or ""),
                str(event.get("type") or ""),
                str(event.get("message") or ""),
            )
            if event_key not in seen_events:
                seen_events.add(event_key)
                print(f"[{event_key[1] or 'info'}] {_redact_output(event_key[2])}")

        status = str(scan.get("status") or "running").lower()
        if status in terminal_statuses:
            break
        if not worker.is_alive():
            raise CliError(
                "Scanner worker stopped before recording a completed or failed scan state."
            )
        time.sleep(0.5)

    scan = _stored_scan(backend, repo, scan_id) or {}
    findings = scan.get("canonical_findings") or scan.get("findings") or []
    if not findings and hasattr(repo, "list_findings"):
        findings = repo.list_findings(scan_id)

    print()
    print(f"Scan {scan.get('status', 'unknown')}.")
    print(f"Findings: {len(findings)}")
    counts = {level: 0 for level in ("critical", "high", "medium", "low", "info")}
    for finding in findings:
        level = _severity(finding)
        counts[level if level in counts else "info"] += 1
    print(
        "Severity: "
        + " | ".join(f"{level.title()} {count}" for level, count in counts.items())
    )
    if scan.get("status") != "completed" and scan.get("error"):
        print(f"Scan error: {_redact_output(scan['error'])}", file=sys.stderr)
    report_paths = {}
    for label, key in (("JSON Report", "json_report_path"), ("PDF Report", "report_path")):
        report_path = _resolve_report_path(scan.get(key))
        if report_path:
            report_paths[key] = str(report_path)
            print(f"{label}: {report_path}")

    json_output = getattr(args, "json_output", None)
    if json_output:
        destination = Path(json_output)
        if not destination.is_absolute():
            destination = _CALLER_CWD / destination
        destination.parent.mkdir(parents=True, exist_ok=True)
        redacted_target = _redact_output(target)
        payload = {
            "scan_id": scan_id,
            "status": scan.get("status", "unknown"),
            "target": redacted_target,
            "profile": profile,
            "finding_count": len(findings),
            "severity": counts,
            "security_score": (scan.get("risk_assessment") or {}).get("security_score"),
            "overall_risk": (scan.get("risk_assessment") or {}).get("overall_risk"),
            "reports": report_paths,
        }
        with destination.open("w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
        print(f"Scan result JSON: {destination}")

    return 0 if scan.get("status") == "completed" else 3


def _scans() -> int:
    backend = _load_backend()
    repo = _repository(backend)
    if not hasattr(repo, "list_scan_states"):
        raise CliError("Backend storage does not support listing scans.")

    states = repo.list_scan_states(limit=100)
    scans = [
        (scan_id, state)
        for scan_id, state in states.items()
        if isinstance(state, dict)
    ]
    scans.sort(
        key=lambda item: str(
            item[1].get("updated_at")
            or item[1].get("completed_at")
            or item[1].get("started_at")
            or ""
        ),
        reverse=True,
    )

    print(f"{'Scan ID':36}  {'Target':48}  Status")
    print("-" * 96)
    for scan_id, scan in scans:
        target = str(scan.get("target") or scan.get("repo_url") or "-")
        if len(target) > 48:
            target = target[:45] + "..."
        print(f"{scan_id:36}  {target:48}  {scan.get('status', 'unknown')}")
    return 0


def _findings(args: argparse.Namespace) -> int:
    backend = _load_backend()
    repo = _repository(backend)
    if _stored_scan(backend, repo, args.scan_id) is None:
        raise CliError("Scan not found.")
    if not hasattr(repo, "list_findings"):
        raise CliError("Backend storage does not support finding retrieval.")

    findings = repo.list_findings(args.scan_id)
    if args.severity:
        findings = [finding for finding in findings if _severity(finding) == args.severity]

    print(f"{'Severity':12} {'Type':36} URL")
    print("-" * 100)
    for finding in findings:
        print(
            f"{_severity(finding).title():12} "
            f"{str(_redact_output(_finding_type(finding)))[:36]:36} "
            f"{_redact_output(_finding_url(finding))}"
        )
    if not findings:
        print("No findings for this scan and filter.")
    return 0


def _risk(args: argparse.Namespace) -> int:
    backend = _load_backend()
    repo = _repository(backend)
    scan = _stored_scan(backend, repo, args.scan_id)
    if scan is None:
        raise CliError("Scan not found.")
    if str(scan.get("status") or "").lower() != "completed":
        raise CliError("Risk assessment is available only for a completed scan.")

    scan = backend._ensure_scan_risk(args.scan_id, scan)
    assessment = scan.get("risk_assessment") or {}
    if not assessment:
        raise CliError("Risk assessment could not be calculated for this scan.")

    security_score = assessment.get("security_score")
    print(f"Security Score: {security_score if security_score is not None else 'N/A'}/100")
    print(f"Overall Risk: {assessment.get('overall_risk', 'NOT_ASSESSED')}")
    print("Risk Distribution:")
    distribution = assessment.get("risk_distribution") or {}
    for level in ("critical", "high", "medium", "low", "info"):
        print(f"  {level.upper():8} {distribution.get(level, 0)}")
    print("Top Risks:")
    top_risks = assessment.get("top_risks") or []
    if not top_risks:
        print("  None")
    for index, finding in enumerate(top_risks[:5], 1):
        print(
            f"  {index}. {_redact_output(finding.get('finding_name', 'Finding'))} — "
            f"Risk {finding.get('risk_score', 0)}, "
            f"{finding.get('risk_level', 'INFO')}, "
            f"{finding.get('priority', 'P5')}"
        )
    return 0


def _ai(args: argparse.Namespace) -> int:
    backend = _load_backend()
    repo = _repository(backend)
    scan = _stored_scan(backend, repo, args.scan_id)
    if scan is None:
        raise CliError("Scan not found.")
    if str(scan.get("status") or "").lower() != "completed":
        raise CliError("AI analysis is available only for a completed scan.")

    result, status_code = backend._run_ai_analysis(
        args.scan_id,
        getattr(args, "finding", None),
    )
    if status_code >= 400:
        raise CliError(
            (result or {}).get("error")
            or (result or {}).get("reason")
            or "AI analysis request failed."
        )

    print("AI Security Analysis")
    print(f"Status: {str((result or {}).get('status', 'unavailable')).title()}")
    if (result or {}).get("status") == "disabled":
        print("AI analysis is disabled. Set SECPROBE_AI_ENABLED=true to enable it.")
        return 0
    if (result or {}).get("status") == "unavailable":
        print(f"Reason: {(result or {}).get('reason', 'provider_error')}")
        return 0

    if getattr(args, "finding", None):
        analysis = ((result or {}).get("finding") or {}).get("ai_analysis") or {}
        print(f"Summary: {analysis.get('summary', '')}")
        print(f"Why it matters: {analysis.get('business_impact', '')}")
        print(f"Recommended action: {analysis.get('remediation', '')}")
        return 0

    for label, key in (
        ("Executive Summary", "executive_summary"),
        ("Security Posture", "security_posture"),
    ):
        if (result or {}).get(key):
            print(f"{label}: {(result or {}).get(key)}")
    for heading, key in (
        ("Key Risks", "key_risks"),
        ("Recommended Actions", "recommended_actions"),
        ("Priority Actions", "priority_actions"),
        ("Overall Observations", "overall_observations"),
    ):
        values = (result or {}).get(key) or []
        if values:
            print(f"{heading}:")
            for value in values:
                print(f"  - {value}")
    return 0


def _resolve_report_path(value: Any) -> Path | None:
    if not value:
        return None
    path = Path(str(value))
    candidate = path.resolve() if path.is_absolute() else (BACKEND_ROOT / path).resolve()
    try:
        candidate.relative_to(REPORTS_ROOT.resolve())
    except ValueError:
        return None
    if candidate.is_file():
        return candidate
    for legacy_prefix, new_prefix in (
        ("secprobebe_scan_", "secprobe_scan_"),
        ("secprobebe_sast_", "secprobe_sast_"),
        ("SecProbe_scan_", "secprobe_scan_"),
        ("SecProbe_sast_", "secprobe_sast_"),
    ):
        if candidate.name.startswith(legacy_prefix):
            migrated = candidate.with_name(
                new_prefix + candidate.name[len(legacy_prefix):]
            )
            if migrated.is_file():
                return migrated
    return None


def _report(args: argparse.Namespace) -> int:
    backend = _load_backend()
    repo = _repository(backend)
    scan = _stored_scan(backend, repo, args.scan_id)
    if scan is None:
        raise CliError("Scan not found.")

    selected_format = getattr(args, "format", None)
    if selected_format in {"sarif", "junit"}:
        findings = scan.get("canonical_findings") or []
        if not findings and hasattr(repo, "list_findings"):
            findings = repo.list_findings(args.scan_id)
        if not isinstance(findings, list):
            raise InfrastructureError("Stored findings could not be loaded.")
        extension = "sarif" if selected_format == "sarif" else "junit.xml"
        if args.output:
            destination = Path(args.output)
            if not destination.is_absolute():
                destination = _CALLER_CWD / destination
        else:
            output_extension = "xml" if selected_format == "junit" else extension
            destination = REPORTS_ROOT / backend._artifact_report_filename(
                args.scan_id,
                scan.get("target") or scan.get("repo_url"),
                output_extension,
            )
        destination.parent.mkdir(parents=True, exist_ok=True)
        if selected_format == "sarif":
            exporter = importlib.import_module(
                "scanner.reporting.sarif_exporter"
            ).SARIFExporter()
            exporter.export_to_file(findings, str(destination))
        else:
            exporter = importlib.import_module(
                "scanner.reporting.junit_exporter"
            ).JUnitExporter()
            exporter.export_to_file(
                findings,
                str(destination),
                scan_status=str(scan.get("status") or "unknown"),
                scan_id=args.scan_id,
            )
        print(f"{selected_format.upper()} : {destination}")
        return 0

    report_paths = {
        "json": _resolve_report_path(scan.get("json_report_path")),
        "pdf": _resolve_report_path(scan.get("report_path")),
    }
    available = {kind: path for kind, path in report_paths.items() if path is not None}
    if not available:
        raise CliError("Report not found for this scan.")
    if args.output and not selected_format:
        raise CliError("Choose --format json or --format pdf when using --output.")
    if selected_format and selected_format not in available:
        raise CliError(f"{selected_format.upper()} report not found for this scan.")

    print("Scan Report")
    print("-" * 40)
    print(f"Scan ID : {args.scan_id}")
    for kind in ("json", "pdf"):
        if kind in available:
            print(f"{kind.upper():5} : {available[kind].relative_to(PROJECT_ROOT)}")

    if args.output:
        source = available[selected_format]
        destination = Path(args.output)
        if not destination.is_absolute():
            destination = _CALLER_CWD / destination
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)
        print(f"Copied : {destination}")
    return 0


def _gate(args: argparse.Namespace) -> int:
    backend = _load_backend()
    repo = _repository(backend)
    scan = _stored_scan(backend, repo, args.scan_id)
    if scan is None:
        raise CliError("Scan not found.")
    status = str(scan.get("status") or "").lower()
    if status != "completed":
        print(
            f"Scanner did not complete (status: {status or 'unknown'}); "
            "security gate was not evaluated.",
            file=sys.stderr,
        )
        return 3

    requested_levels = getattr(args, "fail_on", None)
    if requested_levels is None:
        env_value = os.environ.get("SECPROBE_GATE_FAIL_ON", "")
        requested_levels = [
            part.strip().lower()
            for part in env_value.split(",")
            if part.strip()
        ]
    allowed_levels = {"critical", "high", "medium", "low", "info"}
    if any(level not in allowed_levels for level in requested_levels):
        raise CliError(
            "Invalid SECPROBE_GATE_FAIL_ON value; use critical, high, medium, low, or info."
        )

    minimum_score = getattr(args, "min_security_score", None)
    if minimum_score is None and os.environ.get("SECPROBE_GATE_MIN_SECURITY_SCORE"):
        try:
            minimum_score = int(os.environ["SECPROBE_GATE_MIN_SECURITY_SCORE"])
        except ValueError as exc:
            raise CliError(
                "SECPROBE_GATE_MIN_SECURITY_SCORE must be an integer from 0 to 100."
            ) from exc
    if minimum_score is not None and not 0 <= minimum_score <= 100:
        raise CliError("--min-security-score must be between 0 and 100.")

    scan = backend._ensure_scan_risk(args.scan_id, scan)
    assessment = scan.get("risk_assessment") or {}
    if not assessment or assessment.get("security_score") is None:
        raise InfrastructureError("Risk Engine assessment is unavailable for this scan.")
    findings = scan.get("canonical_findings") or []
    if not findings and hasattr(repo, "list_findings"):
        findings = repo.list_findings(args.scan_id)
    if not isinstance(findings, list):
        raise InfrastructureError("Stored findings could not be loaded.")

    severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    minimum_severity = min(
        (severity_order[level] for level in requested_levels),
        default=None,
    )
    triggering = [
        finding
        for finding in findings
        if minimum_severity is not None
        and severity_order.get(_severity(finding), -1) >= minimum_severity
    ]
    score = int(assessment["security_score"])
    reasons = []
    if triggering:
        threshold = min(requested_levels, key=severity_order.get)
        reasons.append(
            f"{len(triggering)} finding(s) meet the {threshold} severity threshold or higher"
        )
    if minimum_score is not None and score < minimum_score:
        reasons.append(f"Security Score {score} is below minimum {minimum_score}")

    result = {
        "scan_id": args.scan_id,
        "status": "FAIL" if reasons else "PASS",
        "security_score": score,
        "overall_risk": assessment.get("overall_risk"),
        "fail_on": requested_levels,
        "min_security_score": minimum_score,
        "triggering_findings": [
            {
                "title": _finding_type(finding),
                "severity": _severity(finding),
                "risk_score": finding.get("risk_score"),
                "url": _redact_output(_finding_url(finding)),
            }
            for finding in triggering
        ],
        "reasons": reasons,
    }
    if getattr(args, "json", False):
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(f"Security Gate: {result['status']}")
        print(f"Scan ID: {args.scan_id}")
        print(f"Security Score: {score}/100")
        print(f"Overall Risk: {assessment.get('overall_risk', 'unknown')}")
        thresholds = ", ".join(f"fail on {level}" for level in requested_levels)
        if minimum_score is not None:
            thresholds = f"{thresholds}; " if thresholds else ""
            thresholds += f"minimum score {minimum_score}"
        print(f"Thresholds: {thresholds or 'severity and score thresholds disabled'}")
        for reason in reasons:
            print(f" - {reason}")
        for finding in triggering:
            print(
                f"   {str(finding.get('severity') or 'info').upper()}: "
                f"{_redact_output(_finding_type(finding))} "
                f"({_redact_output(_finding_url(finding))})"
            )
    return 1 if reasons else 0


def _api_scan(args: argparse.Namespace) -> int:
    imports = {
        key: list(getattr(args, key, []) or [])
        for key in ("openapi", "postman", "har", "graphql", "websocket_urls")
        if getattr(args, key, None)
    }
    if not imports:
        imports["api_mode"] = True
    return _scan(args, imports=imports, api_mode=True)


def _sast(args: argparse.Namespace) -> int:
    backend = _load_backend()
    if backend.get_product_env("SECPROBE_ENTERPRISE_AUTH", "").strip().lower() in {
        "1", "true", "yes", "on"
    }:
        api_key = backend.get_product_env("SECPROBE_API_KEY")
        if not api_key:
            raise CliError(
                "Enterprise authentication is enabled; set SECPROBE_API_KEY for CLI SAST scans."
            )
    else:
        api_key = backend.get_product_env("SECPROBE_API_KEY")

    payload: dict[str, str] = {}
    if args.repo:
        payload = {"source_type": "github", "repository": args.repo}
        if args.branch:
            payload["branch"] = args.branch
    else:
        if args.branch:
            raise CliError("--branch is supported only with --repo.")
        payload = {"source_type": "local", "local_path": args.local}

    headers = {"X-API-KEY": api_key} if api_key else {}
    with backend.app.test_client() as client:
        response = client.post("/api/scan/repo", json=payload, headers=headers)
    result = response.get_json(silent=True) or {}
    if response.status_code not in {200, 202}:
        message = result.get("error") or "SAST scan could not be started."
        if response.status_code >= 500:
            raise InfrastructureError(message)
        raise CliError(message)

    scan_id = result.get("scan_id")
    if not scan_id:
        raise InfrastructureError("SAST API did not return a scan ID.")
    timeout = max(30, int(backend._scan_timeout_seconds()) + 60)
    deadline = time.monotonic() + timeout
    repo = _repository(backend)
    while time.monotonic() < deadline:
        scan = _stored_scan(backend, repo, scan_id) or {}
        status = str(scan.get("status") or "").lower()
        if status in {"completed", "failed", "cancelled", "timed_out"}:
            break
        time.sleep(0.5)
    else:
        raise InfrastructureError("SAST scan did not complete before the CLI timeout.")

    metadata = scan.get("repository_metadata") or {}
    findings = scan.get("canonical_findings") or []
    assessment = scan.get("risk_assessment") or {}
    print(f"Repository: {_redact_output(metadata.get('repository') or args.repo or args.local)}")
    print(f"Branch: {_redact_output(metadata.get('branch') or 'default')}")
    print(f"Commit: {_redact_output(metadata.get('commit') or 'not available')}")
    print(f"Files: {metadata.get('files_scanned', '0')}")
    analyzers = ", ".join((scan.get("module_metrics") or {}).keys()) or "not reported"
    print(f"Analyzers: {_redact_output(analyzers)}")
    print(f"Findings: {len(findings)}")
    if assessment.get("security_score") is not None:
        print(f"Security Score: {assessment['security_score']}")
    print(f"Status: {status or 'unknown'}")
    if scan.get("json_report_path"):
        print(f"JSON Report: {_redact_output(scan['json_report_path'])}")
    if scan.get("report_path"):
        print(f"PDF Report: {_redact_output(scan['report_path'])}")
    if status != "completed":
        raise InfrastructureError(_redact_output(scan.get("error") or "SAST scan failed."))
    return 0


def _attack_paths(args: argparse.Namespace) -> int:
    backend = _load_backend()
    repo = _repository(backend)
    scan = _stored_scan(backend, repo, args.scan_id)
    if scan is None:
        raise CliError("Scan not found.")
    paths = scan.get("attack_paths") or []
    print(f"Attack Paths — {args.scan_id}")
    print(f"Count: {len(paths)}")
    for index, path in enumerate(paths, 1):
        entry = path.get("entry_point") or {}
        print(
            f"{index}. {path.get('title', 'Attack path')} — "
            f"{path.get('status', 'POTENTIAL')} — "
            f"{path.get('risk_level', 'unrated')} — "
            f"{entry.get('method', 'GET')} {_redact_output(entry.get('url', '-'))}"
        )
        print(f"   Findings: {', '.join(path.get('finding_ids') or []) or 'none'}")
        print(f"   Impact: {_redact_output(path.get('impact', 'Not established'))}")
    if not paths:
        print("No attack paths identified from the available scan evidence.")
    return 0


def run_command(args: argparse.Namespace) -> int:
    if args.command == "scan":
        return _scan(args)
    if args.command == "api" and args.api_command == "scan":
        return _api_scan(args)
    if args.command == "sast":
        return _sast(args)
    if args.command == "attack-paths":
        return _attack_paths(args)
    if args.command == "scans":
        return _scans()
    if args.command == "findings":
        return _findings(args)
    if args.command == "risk":
        return _risk(args)
    if args.command == "ai":
        return _ai(args)
    if args.command == "report":
        return _report(args)
    if args.command == "gate":
        return _gate(args)
    raise CliError(f"Unsupported command: {args.command}")
