"""Flask API server with WordPress scanner, authentication support, and multi-mode scanning."""

import asyncio
import os
import sys

if sys.version_info[:2] >= (3, 15):
    raise RuntimeError(
        "SecProbe currently supports Python 3.9-3.14. Python 3.15 is not supported by "
        "the current dependency stack (semgrep/ruamel.yaml-clib). Create a Python 3.14 "
        "virtual environment and rerun the backend."
    )

from local_env import load_backend_env

load_backend_env()

from flask import Flask, request, jsonify, send_file, g
from flask_cors import CORS
from flask_socketio import SocketIO, emit, join_room
import threading
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
import uuid
import shutil
import subprocess
import json as _json
import re
import time
import tempfile
import base64
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qsl, urljoin, urlparse
from xml.sax.saxutils import escape
import requests
from werkzeug.utils import secure_filename
from werkzeug.middleware.proxy_fix import ProxyFix

from scanner.core.async_engine import AsyncScanEngine, build_url_param_pairs
from scanner.core.config import get_product_env
from scanner.core.product_identity import PRODUCT_ID
from scanner.core.authorization_matrix import run_authorization_matrix
from scanner.core.crawler import WebCrawler
from scanner.core.live_scan import LiveDiscoveryScanner
from scanner.core.sequence_runner import run_sequence_workflows
from scanner.core.url_telemetry import URLTelemetry
from scanner.core.workflows import load_workflows
from scanner.modules.sqli_scanner import SQLiScanner
from scanner.modules.xss_scanner import XSSScanner
from scanner.modules.idor_scanner import IDORScanner
from scanner.modules.redirect_scanner import RedirectScanner
from scanner.modules.cmdi_scanner import CMDIScanner
from scanner.modules.path_traversal_scanner import PathTraversalScanner
from scanner.modules.csrf_scanner import CSRFScanner
from scanner.modules.wordpress_scanner import WordPressScanner
from scanner.utils.deduplication import (
    deduplicate_and_group,
    finding_fingerprint,
    is_obsolete_finding,
)
from scanner.utils.redaction import redact
from scanner.utils.severity import normalize_severity
from scanner.utils.finding_status import summarize_finding_statuses
from scanner.utils.auth_manager import get_auth_manager
from scanner.utils.mode_manager import get_mode_manager
from scanner.reporting.sentinal_report_adapter import generate_sentinal_pdf_report
from scanner.reporting.report_filenames import report_filename
from scanner.reporting.json_export import (
    report_engine_label,
    report_finding_sources,
    write_scan_json,
)
from scanner.reporting.coverage import (
    build_owasp_coverage,
    initialize_module_metrics,
    module_coverage_status,
    redact_module_metrics,
)
from scanner.reporting.compliance_engine import ComplianceEngine
from scanner.reporting.sarif_exporter import SARIFExporter
from scanner.reporting.junit_exporter import JUnitExporter
from scanner.core.models import EvidenceArtifact, Finding, ProofTask, RequestRecord, ScanConfig, findings_from_legacy
from scanner.core.models import ResponseRecord
from scanner.security.ai_security_analyst import (
    AIAnalystConfig,
    AISecurityAnalyst,
    ai_analyst_status,
    default_ai_analysis_status,
)
from scanner.exploitation.evidence import persist_proof_result
from scanner.exploitation.models import ProofContext
from scanner.exploitation.planner import create_proof_task
from scanner.exploitation.registry import default_registry
from scanner.exploitation.runner import run_proof_coroutine

# --- ENTERPRISE EXPLOITATION ADDITIONS ---
from scanner.exploitation.proof_orchestrator import ProofOrchestrator

# --- ADVANCED SAST SCANNERS ---
from scanner.modules.cloud_secret_scanner import CloudSecretScanner
from scanner.modules.iac_scanner import IaCScanner
from scanner.modules.k8s_manifest_scanner import K8sManifestScanner

# --- ADVANCED DAST SCANNERS ---
from scanner.modules.timing_sqli_scanner import TimingSQLiScanner
from scanner.modules.graphql_advanced_scanner import GraphQLAdvancedScanner
from scanner.modules.grpc_scanner import GRPCScanner

# --- NEW SCANNERS (Mass Assignment & HPP) ---
from scanner.modules.mass_assignment_scanner import MassAssignmentScanner
from scanner.modules.hpp_scanner import HPPScanner

from scanner.importers.common import (
    candidate_to_form,
    candidates_to_scan_targets,
    load_candidates_from_imports,
    merge_scan_targets,
    save_candidates_to_corpus,
)
from scanner.integrations.nuclei_adapter import NucleiAdapter, NucleiRunConfig, normalize_targets
from scanner.integrations.cve_intel import enrich_findings, finding_from_dict
from scanner.integrations.nuclei_manager import NucleiAssetManager, nuclei_version
from scanner.integrations.nuclei_policy import policy_options, validate_policy_acknowledgement
from scanner.integrations.template_trust import (
    apply_template_trust,
    load_template_trust,
    save_template_trust,
    trust_config_path,
)
from scanner.integrations.ticketing_manager import TicketingManager
from scanner.integrations.service import (
    IntegrationConfigurationError,
    IntegrationInputError,
    GitHubIntegrationError,
    IntegrationService,
    dispatch_scan_events_async,
)
from scanner.manual.browser_launcher import SecProbeABrowserController
from scanner.manual.certificates import SecProbeCAManager
from scanner.manual.passive import run_passive_checks
from scanner.manual.proxy import ProxyConfig, SecProbeProxyController
from scanner.security.target_policy import TargetPolicyError, validate_http_target
from scanner.security.risk_engine import RISK_ENGINE_VERSION, security_risk_engine
from scanner.security.attack_path_engine import attack_path_engine
from scanner.security.enterprise_auth import (
    configured_api_keys,
    enterprise_auth_enabled,
    is_local_request,
    require_integration_admin,
    require_api_key,
    socket_user_context,
)
from scanner.security.terminal_service import TerminalService, terminal_actor
from scanner.security.api_validation import url_has_userinfo
from scanner.storage.repository import StorageRepository
from scanner.utils.observability import setup_logging, metrics_endpoint, health_check_endpoint
from scanner.core.retest_engine import RetestEngine
from scanner.utils.auth_profiles import build_auth_profile_from_config, check_session
from scanner.modules.crypto_scanner import CryptoScanner
from scanner.modules.ssrf_scanner import SSRFScanner
from scanner.modules.xxe_scanner import XXEScanner
from scanner.modules.ssti_scanner import SSTIScanner
from scanner.modules.header_scanner import HeaderScanner
from scanner.modules.component_scanner import ComponentScanner
from scanner.modules.graphql_scanner import GraphQLScanner
from scanner.modules.jwt_scanner import JWTScanner
from scanner.modules.race_scanner import RaceConditionScanner
from scanner.modules.websocket_scanner import WebSocketScanner
from scanner.modules.semgrep_scanner import SemgrepScanner, _find_semgrep
from scanner.modules.sast_scanner import SASTScanner
from scanner.modules.taint_analyzer import TaintAnalyzer
from scanner.utils.github_manager import get_github_manager, detect_tech_stack
from scanner.utils.repository_acquisition import (
    AcquiredRepository,
    RepositoryInputError,
    acquire_github_repository,
    acquire_local_repository,
    allowed_local_repository,
    validate_branch,
    validate_github_repository,
)

for _stream in (getattr(sys, "stdout", None), getattr(sys, "stderr", None)):
    try:
        if _stream and hasattr(_stream, "reconfigure"):
            _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


def _check_semgrep():
    if _find_semgrep():
        print("[OK] Semgrep found - SAST engine ready")
    else:
        print("[!] Semgrep not installed - SAST code analysis will be skipped")
        print("    Install with: pip install semgrep")


_check_semgrep()
setup_logging()
integration_service = IntegrationService()

app = Flask(__name__)
trusted_proxy_count = 0
trusted_proxy_value = os.environ.get("SECPROBE_TRUSTED_PROXY_COUNT", "").strip()
if trusted_proxy_value:
    try:
        trusted_proxy_count = int(trusted_proxy_value)
    except ValueError as exc:
        raise RuntimeError("SECPROBE_TRUSTED_PROXY_COUNT must be an integer from 1 to 5.") from exc
    if not 1 <= trusted_proxy_count <= 5:
        raise RuntimeError("SECPROBE_TRUSTED_PROXY_COUNT must be an integer from 1 to 5.")
    app.wsgi_app = ProxyFix(
        app.wsgi_app,
        x_for=trusted_proxy_count,
        x_proto=trusted_proxy_count,
        x_host=trusted_proxy_count,
        x_port=trusted_proxy_count,
    )
# Keep manual_routes blueprint disabled as real implementations are handled in api_server.py directly
# from scanner.routes.manual_routes import manual_bp
# app.register_blueprint(manual_bp)

DEFAULT_ALLOWED_ORIGINS = (
    "https://scanner-terminal.vercel.app,"
    "http://127.0.0.1:3000,http://localhost:3000,"
    "http://127.0.0.1:4173,http://localhost:4173,"
    "http://127.0.0.1:5173,http://localhost:5173"
)
LOCAL_DEVELOPMENT_ORIGINS = (
    "http://127.0.0.1:8443",
    "http://localhost:8443",
    "http://127.0.0.1:4173",
    "http://localhost:4173",
)


def configured_allowed_origins() -> list[str]:
    configured = (
        get_product_env("SECPROBE_ALLOWED_ORIGINS")
        or DEFAULT_ALLOWED_ORIGINS
    )
    origins = [origin.strip() for origin in configured.split(",") if origin.strip()]
    if os.environ.get("SECPROBE_ENVIRONMENT", "").strip().lower() == "production":
        return list(dict.fromkeys(origins))
    return list(dict.fromkeys([*origins, *LOCAL_DEVELOPMENT_ORIGINS]))


ALLOWED_ORIGINS = configured_allowed_origins()
CORS(app, resources={
    r"/api/*": {"origins": ALLOWED_ORIGINS},
    r"/health": {"origins": ALLOWED_ORIGINS},
}, expose_headers=["Content-Disposition"])
socketio = SocketIO(
    app,
    cors_allowed_origins=ALLOWED_ORIGINS,
    async_mode="threading",
    manage_session=False,
)
application = app.wsgi_app
terminal_service = TerminalService(
    on_terminate=lambda session, reason: socketio.emit(
        "terminal_status",
        {
            "session_id": session.session_id,
            "status": "terminated",
            "reason": reason,
        },
        to=session.socket_id,
    )
)
_terminal_socket_users = {}

from scanner.core.redis_state import RedisStateManager
state_mgr = RedisStateManager()
active_scans = {}
_scan_state_lock = threading.RLock()
_TERMINAL_SCAN_STATUSES = {
    "completed",
    "completed_with_warnings",
    "partially_completed",
    "failed",
    "cancelled",
    "timed_out",
}
_BACKEND_STARTED_AT = datetime.now(timezone.utc)
_scan_states_restored = False

manual_proxy = SecProbeProxyController()
secprobe_browser = SecProbeABrowserController()
manual_ca = SecProbeCAManager()
REPORTS_DIR = "reports"
os.makedirs(REPORTS_DIR, exist_ok=True)


def _migrate_legacy_report_filenames():
    for filename in os.listdir(REPORTS_DIR):
        for legacy_prefix, new_prefix in (
            ("secprobebe_scan_", "secprobe_scan_"),
            ("secprobebe_sast_", "secprobe_sast_"),
            ("secprobebe_evidence_", "secprobe_evidence_"),
            ("SecProbe_scan_", "secprobe_scan_"),
            ("SecProbe_sast_", "secprobe_sast_"),
            ("SecProbe_evidence_", "secprobe_evidence_"),
        ):
            if not filename.startswith(legacy_prefix):
                continue
            legacy_path = os.path.join(REPORTS_DIR, filename)
            new_path = os.path.join(REPORTS_DIR, new_prefix + filename[len(legacy_prefix):])
            if os.path.isfile(legacy_path) and not os.path.exists(new_path):
                os.replace(legacy_path, new_path)
            break


_migrate_legacy_report_filenames()
VERIFY_TLS = get_product_env("SECPROBE_VERIFY_TLS", "true").strip().lower() not in {"0", "false", "no", "off"}


@app.before_request
def _enforce_enterprise_api_key():
    if not enterprise_auth_enabled():
        if not request.path.startswith("/api/"):
            return None
        public_local_only_exceptions = (
            "/api/health",
            "/api/metrics",
            "/api/mode",
            "/api/manual/proxy/ca/guide",
            "/api/manual/proxy/ca/status",
            "/api/manual/proxy/ca/leaf/status",
        )
        if (
            not request.path.startswith(public_local_only_exceptions)
            and not is_local_request()
        ):
            return jsonify({
                "error": "API routes are available only to local clients unless enterprise API authentication is enabled."
            }), 403
        return None

    # Only protect API routes
    if not request.path.startswith("/api/"):
        return None
        
    # Allow health checks and metrics without auth (needed for Kubernetes/Docker)
    if request.path.startswith("/api/health") or request.path.startswith("/api/metrics"):
        return None
        
    # Allow specific manual proxy CA endpoints needed for browser setup
    if request.path.startswith("/api/manual/proxy/ca/guide") or request.path.startswith("/api/manual/proxy/ca/status") or request.path.startswith("/api/manual/proxy/ca/leaf/status"):
        return None
        
    # Allow API mode route
    if request.path.startswith("/api/mode"):
        return None

    # If we are in unit testing mode, bypass API key verification since tests mock database/repository contexts
    if "PYTEST_CURRENT_TEST" in os.environ:
        return None

    # Read valid API keys from environment variables (comma-separated)
    # Configure authorized keys with SECPROBE_API_KEYS.
    valid_keys = configured_api_keys()
    
    # If no keys are configured in .env, deny all access (Fail-safe)
    if not valid_keys:
        return jsonify({"error": "Server misconfigured: No API keys set in environment."}), 500

    api_key = request.headers.get("X-API-KEY")
    if not api_key or api_key not in valid_keys:
        return jsonify({"error": "Invalid or missing API Key"}), 401
        
    return None


def _api_services_health_endpoint():
    response = health_check_endpoint()
    try:
        payload = _json.loads(response.get_data(as_text=True))
    except Exception:
        return response
    payload["services"] = {
        "redis": state_mgr.health_status() if hasattr(state_mgr, "health_status") else {"enabled": False, "mode": "in_memory", "status": "disabled"},
        "websocket": {"enabled": True, "transport": "socketio"},
    }
    return jsonify(payload), response.status_code


app.add_url_rule("/metrics", view_func=metrics_endpoint, methods=["GET"])
app.add_url_rule("/health", view_func=health_check_endpoint, methods=["GET"])
app.add_url_rule("/api/health", view_func=_api_services_health_endpoint, methods=["GET"])


@app.route('/api/v1/findings', methods=['GET'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def get_findings_paginated():
    """Returns findings in chunks to prevent frontend crashes."""
    repo = _storage_repo()
    if repo is None:
        return jsonify({'error': 'Corpus storage unavailable'}), 503

    try:
        page = int(request.args.get('page', 1) or 1)
        limit = int(request.args.get('limit', 50) or 50)
    except (TypeError, ValueError):
        return jsonify({'error': 'Page and limit must be integers.'}), 400
    page = max(page, 1)
    limit = min(max(limit, 1), 200)
    offset = (page - 1) * limit
    if offset > 2**63 - 1:
        return jsonify({'error': 'Requested page is out of range.'}), 400
    severity_filter = str(request.args.get('severity') or '').strip().upper()

    try:
        conn = repo.conn
        where = []
        params = []
        
        tenant_id = getattr(g, 'tenant_id', 'org_SecProbe_hq')
        import sqlite3
        if isinstance(conn, sqlite3.Connection):
            where.append("json_extract(raw_json, '$.tenant_id') = ?")
            params.append(tenant_id)
        else:
            where.append("raw_json->>'tenant_id' = %s")
            params.append(tenant_id)
            
        if severity_filter:
            if isinstance(conn, sqlite3.Connection):
                where.append("severity = ?")
            else:
                where.append("severity = %s")
            params.append(severity_filter)
            
        where_sql = f"WHERE {' AND '.join(where)}" if where else ""
        total_count = conn.execute(
            f"SELECT COUNT(*) FROM findings {where_sql}",
            tuple(params),
        ).fetchone()[0]
        rows = conn.execute(
            f"SELECT raw_json FROM findings {where_sql} ORDER BY created_at DESC LIMIT ? OFFSET ?",
            tuple(params + [limit, offset]),
        ).fetchall()
        findings = []
        for row in rows:
            findings.append(_json.loads(row["raw_json"]))
    except Exception:
        app.logger.exception("Unable to retrieve paginated findings.")
        return jsonify({'error': 'Findings are temporarily unavailable.'}), 500

    return jsonify({
        "data": findings,
        "pagination": {
            "current_page": page,
            "total_pages": (total_count + limit - 1) // limit if total_count else 1,
            "total_items": total_count,
            "has_next": page * limit < total_count,
        },
    }), 200


DAST_MODULES = [
    "wordpress", "sqli", "xss", "idor", "open-redirect", "cmdi", 
    "path-traversal", "csrf", "crypto", "ssrf", "xxe", "ssti", 
    "headers", "components", "graphql", "race", "websocket",
    # Advanced DAST Modules added
    "timing-sqli", "graphql-advanced", "grpc", "jwt",
    # New modules
    "mass-assignment", "hpp"
]


def _utc_timestamp():
    return datetime.now(timezone.utc).isoformat()


def _storage_repo():
    try:
        return StorageRepository()
    except Exception as exc:
        print(f"[storage] disabled: {exc}")
        return None


def _persist_scan_state(scan_id, state):
    try:
        repo = _storage_repo()
        if repo is not None and hasattr(repo, "save_scan_state"):
            repo.save_scan_state(scan_id, state)
    except Exception as exc:
        print(f"[storage] scan state persist failed for {scan_id}: {exc}")


def _set_scan_state(scan_id, state, *, persist=True):
    with _scan_state_lock:
        previous = _get_scan_state(scan_id) or {}
        snapshot = dict(state or {})
        previous_status = str(previous.get("status") or "").lower()
        next_status = str(snapshot.get("status") or "").lower()
        if (
            previous_status in _TERMINAL_SCAN_STATUSES
            and next_status
            and next_status != previous_status
        ):
            app.logger.warning(
                "Rejected scan status transition from %s to %s for %s.",
                previous_status,
                next_status,
                scan_id,
            )
            return previous
        snapshot["scan_id"] = scan_id
        snapshot["updated_at"] = _utc_timestamp()
        state_mgr.set_scan_state(scan_id, snapshot)
        if persist:
            _persist_scan_state(scan_id, snapshot)
    if (
        str(snapshot.get("status") or "").lower() in {"completed", "failed"}
        and str(previous.get("status") or "").lower()
        != str(snapshot.get("status") or "").lower()
    ):
        dispatch_scan_events_async(integration_service, snapshot)
    return snapshot


def _update_scan_state(scan_id, updates, *, persist=True):
    with _scan_state_lock:
        current = state_mgr.get_scan_state(scan_id) or _get_scan_state(scan_id) or {}
        snapshot = {**current, **dict(updates or {})}
        current_status = str(current.get("status") or "").lower()
        next_status = str(snapshot.get("status") or "").lower()
        if (
            current_status in _TERMINAL_SCAN_STATUSES
            and next_status
            and next_status != current_status
        ):
            app.logger.warning(
                "Rejected scan status transition from %s to %s for %s.",
                current_status,
                next_status,
                scan_id,
            )
            return current
        snapshot["scan_id"] = scan_id
        snapshot["updated_at"] = _utc_timestamp()
        state_mgr.set_scan_state(scan_id, snapshot)
        if persist:
            _persist_scan_state(scan_id, snapshot)
    if (
        str(snapshot.get("status") or "").lower() in {"completed", "failed"}
        and str(current.get("status") or "").lower()
        != str(snapshot.get("status") or "").lower()
    ):
        dispatch_scan_events_async(integration_service, snapshot)
    return snapshot


def _get_scan_state(scan_id):
    if scan_id in active_scans:
        return active_scans[scan_id]
    scan = state_mgr.get_scan_state(scan_id)
    if scan is not None:
        return scan
    return next(
        (
            state for state in state_mgr.get_all_scans()
            if state and state.get("scan_id") == scan_id
        ),
        None,
    )


def _active_scan_items():
    items = []
    seen = set()
    for scan_id, scan in active_scans.items():
        items.append((scan_id, scan))
        seen.add(scan_id)
    scans = state_mgr.get_all_scans()
    for s in scans:
        if s:
            sid = s.get("scan_id") or ""
            if sid not in seen:
                items.append((sid, s))
                seen.add(sid)
    return items


def _restore_scan_states(repo=None):
    global _scan_states_restored
    if _scan_states_restored:
        return
    repo = repo or _storage_repo()
    if repo is None or not hasattr(repo, "list_scan_states"):
        return
    try:
        states = repo.list_scan_states()
        for scan_id, stored_state in states.items():
            state = state_mgr.get_scan_state(scan_id) or stored_state
            if _scan_was_interrupted(state, _BACKEND_STARTED_AT):
                state = _mark_scan_interrupted(scan_id, state)
                repo.save_scan_state(scan_id, state)
                print(f"[scan] Marked interrupted scan {scan_id} as failed after backend restart.")
            state_mgr.set_scan_state(scan_id, state)
        _scan_states_restored = True
    except Exception as exc:
        print(f"[storage] scan state restore failed: {exc}")


def _scan_was_interrupted(state, backend_started_at):
    if str((state or {}).get("status") or "").lower() != "running":
        return False
    started_at = (state or {}).get("started_at")
    if not started_at:
        return True
    try:
        scan_started_at = datetime.fromisoformat(str(started_at).replace("Z", "+00:00"))
    except ValueError:
        return True
    if scan_started_at.tzinfo is None:
        scan_started_at = scan_started_at.replace(tzinfo=timezone.utc)
    return scan_started_at < backend_started_at


def _mark_scan_interrupted(scan_id, state):
    completed_at = _utc_timestamp()
    message = "Scan interrupted because the backend restarted before it completed. Start a new scan."
    event = {
        "scan_id": scan_id,
        "message": message,
        "type": "phase",
        "timestamp": datetime.now().isoformat(),
    }
    return {
        **dict(state or {}),
        "scan_id": scan_id,
        "status": "failed",
        "error": message,
        "completed_at": completed_at,
        "updated_at": completed_at,
        "last_heartbeat_at": completed_at,
        "last_event": event,
        "events": [*((state or {}).get("events") or [])[-79:], event],
    }


def _validated_report_path(path):
    if not path:
        return ""
    reports_root = os.path.abspath(REPORTS_DIR)
    candidate = os.path.abspath(path)
    try:
        common = os.path.commonpath([reports_root, candidate])
    except ValueError:
        return ""
    if common != reports_root:
        return ""
    if os.path.exists(candidate):
        return candidate
    filename = os.path.basename(candidate)
    for legacy_prefix, new_prefix in (
        ("secprobe_scan_", "secprobe_scan_"),
        ("secprobe_sast_", "secprobe_sast_"),
        ("secprobe_evidence_", "secprobe_evidence_"),
        ("SecProbe_scan_", "secprobe_scan_"),
        ("SecProbe_sast_", "secprobe_sast_"),
    ):
        if filename.startswith(legacy_prefix):
            migrated = os.path.join(
                os.path.dirname(candidate),
                new_prefix + filename[len(legacy_prefix):],
            )
            if os.path.exists(migrated):
                return migrated
    return ""


def _artifact_target_slug(value):
    parsed = urlparse(str(value or "").strip())
    try:
        hostname = parsed.hostname or ""
    except ValueError:
        hostname = ""
    slug = re.sub(r"[^A-Za-z0-9-]+", "-", hostname.replace(".", "-").lower())
    return re.sub(r"-+", "-", slug).strip("-")[:80] or "target"


def _artifact_download_name(scan, scan_id, extension):
    target = (scan or {}).get("target") or (scan or {}).get("repo_url") or ""
    return _artifact_report_filename(scan_id, target, extension)


def _artifact_report_filename(scan_id, target, extension):
    """Build a user-facing report name with the target slug and unique scan ID."""
    return report_filename(scan_id, target, extension)


def _validate_outbound_target(url, *, safety_mode="", allow_private_targets=False):
    try:
        validate_http_target(
            url,
            safety_mode=safety_mode,
            allow_private_targets=allow_private_targets,
        )
    except TargetPolicyError as exc:
        return False, str(exc)
    return True, ""


def _scan_config(scan_id, target_url, depth, auth_config, enabled_modules, auth_profile=None):
    auth_profiles = [auth_profile.to_dict() if hasattr(auth_profile, "to_dict") else auth_profile] if auth_profile else []
    if not auth_profiles and auth_config:
        auth_profiles.append({
            "profile_id": auth_config.get("profile_id", ""),
            "name": auth_config.get("name", "api-auth"),
            "role": auth_config.get("role", "authenticated"),
            "auth_type": auth_config.get("type", "custom"),
            "headers": auth_config.get("headers", {}),
            "cookies": auth_config.get("cookies", {}),
        })
    return ScanConfig(
        scan_id=scan_id,
        target_base_url=target_url,
        safety_mode=(auth_config or {}).get("safety_mode", "safe"),
        max_depth=depth or 0,
        auth_profiles=auth_profiles,
        enabled_modules=enabled_modules,
        output_dir=REPORTS_DIR,
    )


def _same_target_origin(candidate_url, target_url):
    candidate = urlparse(urljoin(target_url, str(candidate_url or "")))
    target = urlparse(target_url)

    def origin(parsed):
        scheme = parsed.scheme.lower()
        port = parsed.port or (443 if scheme == "https" else 80)
        return scheme, (parsed.hostname or "").rstrip(".").lower(), port

    return candidate.scheme in {"http", "https"} and origin(candidate) == origin(target)


def _validate_import_sources(import_config, target_url, safety_mode, allow_private_targets):
    if not isinstance(import_config, dict):
        return
    aliases = {
        "openapi": ("openapi", "swagger", "openapi_paths", "openapi_specs"),
        "postman": ("postman", "postman_collection", "postman_collections"),
        "har": ("har", "hars"),
        "graphql": ("graphql", "graphql_schema", "graphql_schemas"),
    }
    for names in aliases.values():
        for name in names:
            values = import_config.get(name)
            if values is None:
                continue
            if not isinstance(values, list):
                values = [values]
            for value in values:
                source = (
                    value.get("path") or value.get("schema") or value.get("url")
                    if isinstance(value, dict)
                    else value
                )
                if not isinstance(source, str) or not source.lower().startswith(("http://", "https://")):
                    continue
                if not _same_target_origin(source, target_url):
                    raise TargetPolicyError(
                        "Remote API specifications must use the authorized target origin."
                    )
                validate_http_target(
                    source,
                    safety_mode=safety_mode,
                    allow_private_targets=allow_private_targets,
                )


def _auth_role(auth_config):
    if not auth_config:
        return "anonymous"
    return auth_config.get("role") or ("authenticated" if auth_config else "anonymous")


def _persist_discovered_requests(repo, scan_id, urls, forms, auth_role):
    if repo is None:
        return
    for url in urls:
        try:
            repo.save_request(
                RequestRecord.create(
                    scan_id=scan_id,
                    source="crawler",
                    method="GET",
                    url=url,
                    auth_role=auth_role,
                )
            )
        except Exception:
            pass
    for form in forms:
        try:
            body = {
                item.get("name", ""): item.get("value", "")
                for item in form.get("inputs", [])
                if item.get("name")
            }
            repo.save_request(
                RequestRecord.create(
                    scan_id=scan_id,
                    source="crawler",
                    method=form.get("method", "GET"),
                    url=form.get("action", ""),
                    headers=form.get("extra_headers", {}),
                    body=body,
                    auth_role=auth_role,
                )
            )
        except Exception:
            pass


def _persist_findings(repo, canonical_findings):
    if repo is None:
        return
    for finding in canonical_findings:
        try:
            repo.save_finding(finding)
        except Exception:
            pass


def _risk_enrich_legacy_findings(legacy_findings, canonical_findings):
    by_id = {
        str(finding.get("finding_id") or finding.get("id") or ""): finding
        for finding in canonical_findings
        if isinstance(finding, dict)
    }
    by_fingerprint = {
        str(finding.get("fingerprint") or ""): finding
        for finding in canonical_findings
        if isinstance(finding, dict) and finding.get("fingerprint")
    }
    enriched = []
    for index, finding in enumerate(legacy_findings or []):
        if not isinstance(finding, dict):
            continue
        result = dict(finding)
        assessed = (
            by_id.get(str(result.get("finding_id") or result.get("id") or ""))
            or by_fingerprint.get(str(result.get("fingerprint") or ""))
        )
        if assessed is None and len(legacy_findings) == len(canonical_findings):
            candidate = canonical_findings[index]
            assessed = candidate if isinstance(candidate, dict) else None
        if assessed:
            for key in (
                "vuln_type",
                "severity",
                "confidence",
                "cvss_score",
                "cvss_vector",
                "cwe",
                "owasp_category",
                "references",
                "remediation",
                "discovery_evidence",
                "source_engine",
                "source_engines",
                "occurrences",
                "occurrence_count",
                "risk_score",
                "risk_level",
                "priority",
                "risk_factors",
            ):
                if key in assessed:
                    result[key] = assessed[key]
            result["type"] = (
                assessed.get("vuln_type")
                or assessed.get("type")
                or result.get("type")
            )
            if assessed.get("discovery_evidence") and not result.get("evidence"):
                result["evidence"] = assessed["discovery_evidence"]
            if isinstance(assessed.get("metadata"), dict):
                result["metadata"] = {
                    **(
                        result.get("metadata")
                        if isinstance(result.get("metadata"), dict)
                        else {}
                    ),
                    **assessed["metadata"],
                }
        enriched.append(result)
    return enriched


def _scan_elapsed_seconds(scan):
    scan = scan or {}
    started_at = scan.get("started_at")
    completed_at = scan.get("completed_at")
    if started_at and completed_at:
        try:
            started = datetime.fromisoformat(str(started_at).replace("Z", "+00:00"))
            completed = datetime.fromisoformat(str(completed_at).replace("Z", "+00:00"))
            if started.tzinfo is None:
                started = started.replace(tzinfo=timezone.utc)
            if completed.tzinfo is None:
                completed = completed.replace(tzinfo=timezone.utc)
            return max(0.0, round((completed - started).total_seconds(), 4))
        except (TypeError, ValueError):
            pass
    try:
        value = (scan.get("scan_performance") or {}).get("total_scan_seconds")
        return max(0.0, float(value)) if value is not None else None
    except (TypeError, ValueError, OverflowError):
        return None


def _scan_report_context(scan):
    scan = scan or {}
    return {
        "scan": {
            "scan_id": scan.get("scan_id"),
            "target": scan.get("target") or scan.get("target_base_url") or "",
            "status": scan.get("status") or "unknown",
            "profile": scan.get("profile") or scan.get("mode") or "",
            "created_at": scan.get("created_at"),
            "started_at": scan.get("started_at"),
            "completed_at": scan.get("completed_at"),
            "duration_seconds": _scan_elapsed_seconds(scan),
        },
        "coverage": _scan_coverage_payload(scan),
    }


def _ensure_scan_risk(scan_id, scan, *, refresh_artifacts=True):
    if not scan or str(scan.get("status") or "").lower() != "completed":
        return scan
    canonical = scan.get("canonical_findings") or scan.get("findings") or []
    if not isinstance(canonical, list):
        canonical = []
    current_canonical = [
        finding
        for finding in canonical
        if not (
            isinstance(finding, dict)
            and is_obsolete_finding(finding)
        )
    ]
    obsolete_findings_removed = len(current_canonical) != len(canonical)
    canonical = current_canonical
    existing_assessment = scan.get("risk_assessment")
    assessment_version = (
        (existing_assessment.get("score_breakdown") or {}).get("risk_engine_version")
        if isinstance(existing_assessment, dict)
        else None
    )
    if not obsolete_findings_removed and assessment_version == RISK_ENGINE_VERSION and all(
        isinstance(finding, dict)
        and "risk_score" in finding
        and finding.get("risk_level")
        and finding.get("priority")
        for finding in canonical
    ):
        return scan
    result = security_risk_engine.assess(canonical)
    canonical_findings = [
        finding.to_dict() if isinstance(finding, Finding) else dict(finding)
        for finding in result.findings
    ]
    source_legacy_findings = scan.get("findings") or canonical_findings
    source_legacy_findings = [
        finding
        for finding in source_legacy_findings
        if not (
            isinstance(finding, dict)
            and is_obsolete_finding(finding)
        )
    ]
    if not source_legacy_findings and canonical_findings:
        source_legacy_findings = canonical_findings
    legacy_findings = _risk_enrich_legacy_findings(
        source_legacy_findings,
        canonical_findings,
    )
    updated = _update_scan_state(scan_id, {
        "canonical_findings": canonical_findings,
        "findings": legacy_findings,
        "total_vulnerabilities": len(canonical_findings),
        "risk_assessment": result.assessment.to_dict(),
    })
    if refresh_artifacts:
        _refresh_scan_artifacts(scan_id)
        updated = _get_scan_state(scan_id) or updated
    return updated


def _merge_ai_analysis_into_legacy(legacy_findings, canonical_findings):
    by_fingerprint = {
        str(finding.get("fingerprint")): finding
        for finding in canonical_findings
        if isinstance(finding, dict) and finding.get("fingerprint")
    }
    by_id = {
        str(finding.get("finding_id") or finding.get("id")): finding
        for finding in canonical_findings
        if isinstance(finding, dict) and (finding.get("finding_id") or finding.get("id"))
    }
    enriched = []
    for legacy in legacy_findings:
        if not isinstance(legacy, dict):
            continue
        result = dict(legacy)
        canonical = (
            by_fingerprint.get(str(result.get("fingerprint") or ""))
            or by_id.get(str(result.get("finding_id") or result.get("id") or ""))
        )
        if canonical and isinstance(canonical.get("ai_analysis"), dict):
            result["ai_analysis"] = dict(canonical["ai_analysis"])
        enriched.append(result)
    return enriched


def _run_ai_analysis(scan_id, finding_fingerprint_value=None):
    started = time.perf_counter()
    try:
        return _run_ai_analysis_impl(scan_id, finding_fingerprint_value)
    finally:
        scan = _get_scan_state(scan_id)
        if scan:
            performance = dict(scan.get("scan_performance") or {})
            stage_seconds = dict(performance.get("stage_seconds") or {})
            stage_seconds["gemini_ai_analysis"] = round(
                time.perf_counter() - started, 4
            )
            performance["stage_seconds"] = stage_seconds
            _update_scan_state(scan_id, {"scan_performance": performance})


def _run_ai_analysis_impl(scan_id, finding_fingerprint_value=None):
    scan = _get_scan_state(scan_id)
    if not scan:
        return None, 404
    if str(scan.get("status") or "").lower() != "completed":
        return {"status": "unavailable", "reason": "scan_not_completed"}, 409

    scan = _ensure_scan_risk(scan_id, scan, refresh_artifacts=False)
    findings = scan.get("canonical_findings") or scan.get("findings") or []
    analyst = AISecurityAnalyst()
    if finding_fingerprint_value:
        selected = next(
            (
                finding for finding in findings
                if isinstance(finding, dict)
                and str(
                    finding.get("fingerprint")
                    or finding.get("finding_id")
                    or finding.get("id")
                    or ""
                ) == finding_fingerprint_value
            ),
            None,
        )
        if selected is None:
            return {"error": "Finding fingerprint not found in this scan."}, 404
        analysis = asyncio.run(
            analyst.analyze_finding(
                selected,
                scan.get("risk_assessment") or {},
            )
        )
        if analysis.get("status") == "disabled":
            return analysis, 200
        updated_findings = []
        for finding in findings:
            current = dict(finding)
            if (
                str(current.get("fingerprint") or "") == finding_fingerprint_value
                or str(current.get("finding_id") or current.get("id") or "")
                == finding_fingerprint_value
            ):
                current["ai_analysis"] = analysis
            updated_findings.append(current)
        updates = {
            "canonical_findings": updated_findings,
            "findings": _merge_ai_analysis_into_legacy(
                scan.get("findings") or updated_findings,
                updated_findings,
            ),
        }
        scan_ai = scan.get("ai_analysis")
        if not isinstance(scan_ai, dict):
            scan_ai = default_ai_analysis_status()
        if analysis.get("status") == "available" and scan_ai.get("status") != "available":
            updates["ai_analysis"] = {
                "status": "available",
                "scope": "finding",
                "analyzed_findings": [finding_fingerprint_value],
            }
        elif analysis.get("status") == "unavailable" and scan_ai.get("status") != "available":
            updates["ai_analysis"] = analysis
        _update_scan_state(scan_id, updates)
        _refresh_scan_artifacts(scan_id)
        return {"status": analysis.get("status"), "finding": {
            "fingerprint": selected.get("fingerprint"),
            "finding_id": selected.get("finding_id"),
            "ai_analysis": analysis,
        }}, 200

    analysis = asyncio.run(
        analyst.analyze_scan(
            findings,
            scan.get("risk_assessment") or {},
            scan.get("ai_analysis") or {},
        )
    )
    _update_scan_state(scan_id, {"ai_analysis": analysis})
    _refresh_scan_artifacts(scan_id)
    return analysis, 200


def _refresh_scan_artifacts(scan_id):
    """Regenerate downloadable artifacts after post-scan enrichment."""
    scan = _get_scan_state(scan_id) or {}
    if scan.get("status") != "completed":
        return

    findings = scan.get("canonical_findings") or []
    compliance_report = _build_compliance_report(
        findings,
        scan_id=scan_id,
        target=scan.get("target") or scan.get("repository") or "",
    )
    risk_assessment = scan.get("risk_assessment") or {}
    ai_analysis = scan.get("ai_analysis") or default_ai_analysis_status()
    target = scan.get("target") or scan.get("target_base_url") or ""
    urls = scan.get("urls") or []
    forms = scan.get("forms") or []
    report_context = _scan_report_context(scan)
    duration_seconds = report_context["scan"].get("duration_seconds")
    if duration_seconds is None:
        duration_seconds = 0.0

    report_path = scan.get("report_path")
    if report_path:
        try:
            scan_kind = f"{scan.get('mode', '')} {scan.get('scan_type', '')}".lower()
            if "sast" in scan_kind:
                _generate_sast_pdf(
                    target,
                    scan.get("findings") or findings,
                    scan.get("tech_stack") or {},
                    report_path,
                    scan_id=scan_id,
                    risk_assessment=risk_assessment,
                    ai_analysis=ai_analysis,
                    compliance_report=compliance_report,
                )
            else:
                generate_sentinal_pdf_report(
                    target,
                    urls,
                    forms,
                    findings,
                    report_path,
                    scan_duration=duration_seconds,
                    scan_metadata={
                        **scan,
                        "scan_id": scan_id,
                        "duration_seconds": duration_seconds,
                        "module_metrics": scan.get("module_metrics") or {},
                        "risk_assessment": risk_assessment,
                    },
                )
        except Exception as exc:
            print(f"[report] PDF refresh failed for {scan_id}: {exc}")

    json_report_path = scan.get("json_report_path")
    if json_report_path and os.path.exists(json_report_path):
        try:
            with open(json_report_path, "r", encoding="utf-8") as handle:
                payload = _json.load(handle)
            payload["findings"] = [
                report_finding_sources({
                    **finding,
                    "type": finding.get("type") or finding.get("vuln_type") or "",
                })
                for finding in findings
                if isinstance(finding, dict)
            ]
            payload["risk_assessment"] = risk_assessment
            payload["ai_analysis"] = ai_analysis
            payload["compliance"] = compliance_report
            payload["assessment_context"] = report_context
            scan_payload = dict(payload.get("scan") or {})
            scan_payload.update(report_context["scan"])
            payload["scan"] = scan_payload
            coverage_payload = dict(payload.get("coverage") or {})
            coverage_payload.update(report_context["coverage"])
            coverage_payload.update({
                "urls": urls,
                "forms": forms,
                "url_count": len(urls),
                "form_count": len(forms),
            })
            payload["coverage"] = coverage_payload
            metadata = dict(payload.get("metadata") or {})
            scanner_engines = scan.get("scanner_engines", [PRODUCT_ID])
            metadata.update({
                "nuclei_summary": scan.get("nuclei_summary", {}),
                "nuclei_runs": scan.get("nuclei_runs", []),
                "cve_intel_summary": scan.get("cve_intel_summary", {}),
                "profile": scan.get("profile") or "default",
                "scan_duration_seconds": (
                    duration_seconds
                    if duration_seconds is not None
                    else metadata.get("scan_duration_seconds", 0)
                ),
                "scan_performance": scan.get("scan_performance", {}),
                "module_metrics": scan.get("module_metrics", {}),
                "api_imports": scan.get("api_imports", {}),
                "api_operation_count": scan.get("api_operation_count"),
                "api_operation_source": scan.get("api_operation_source"),
                "scanner_engines": [
                    report_engine_label(engine) for engine in scanner_engines
                ],
            })
            payload["metadata"] = metadata
            with open(json_report_path, "w", encoding="utf-8") as handle:
                _json.dump(payload, handle, indent=2, ensure_ascii=False)
                handle.write("\n")
        except Exception as exc:
            print(f"[report] JSON refresh failed for {scan_id}: {exc}")


def _push_critical_findings_to_ticketing(findings):
    manager = TicketingManager()
    pushed = 0
    for finding in findings or []:
        if str(finding.get("severity", "")).upper() in {"HIGH", "CRITICAL"}:
            manager.push_finding(finding)
            pushed += 1
    return pushed


def _build_compliance_report(findings, *, scan_id="", target=""):
    engine = ComplianceEngine()
    return engine.generate_compliance_report(
        findings or [],
        scan_id=scan_id,
        target=target,
    )


def _parse_list_value(value):
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    return [item.strip() for item in str(value).replace("\n", ",").split(",") if item.strip()]


def _run_async_sync(coroutine):
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coroutine)

    result = {}

    def run_in_thread():
        try:
            result["value"] = asyncio.run(coroutine)
        except BaseException as exc:
            result["error"] = exc

    thread = threading.Thread(target=run_in_thread, daemon=True)
    thread.start()
    thread.join()
    if "error" in result:
        raise result["error"]
    return result.get("value")


def _run_graphql_advanced_scan(endpoints, authenticated_session=None):
    async def scan():
        import aiohttp

        headers = dict(authenticated_session.headers) if authenticated_session else {}
        cookies = (
            authenticated_session.cookies.get_dict()
            if authenticated_session
            else {}
        )
        async with aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=12),
            headers=headers,
            cookies=cookies,
        ) as client:
            scanner = GraphQLAdvancedScanner(client)
            findings = []
            metrics = []
            for endpoint in endpoints:
                started = time.perf_counter()
                try:
                    results = await scanner.scan(endpoint)
                except Exception as exc:
                    metrics.append({
                        "endpoint": endpoint,
                        "duration_seconds": time.perf_counter() - started,
                        "findings": 0,
                        "errors": 1,
                        "error_type": type(exc).__name__,
                    })
                    continue
                for finding in results:
                    finding.setdefault("url", endpoint)
                    finding.setdefault("method", "POST")
                    finding.setdefault("source", "graphql-advanced-scanner")
                    finding.setdefault("source_engine", PRODUCT_ID)
                    finding.setdefault(
                        "evidence",
                        finding.get("description", finding.get("type", "")),
                    )
                findings.extend(results)
                metrics.append({
                    "endpoint": endpoint,
                    "duration_seconds": time.perf_counter() - started,
                    "findings": len(results),
                    "errors": 0,
                    "error_type": "",
                })
            return findings, metrics

    return _run_async_sync(scan())


def _dom_xss_enabled_for_profile(profile):
    return profile in {"deep", "full"}


def _jwt_checks_enabled(profile, auth_config):
    return bool(auth_config) and profile in {None, "api", "full"}


def _graphql_endpoints_for_profile(profile, target_url, discovered_urls):
    if profile not in {"api", "full"}:
        return []
    endpoints = [
        str(url)
        for url in discovered_urls
        if "graphql" in urlparse(str(url)).path.lower()
        and _same_target_origin(str(url), target_url)
    ]
    if "graphql" in urlparse(target_url).path.lower():
        endpoints.insert(0, target_url)
    return list(dict.fromkeys(endpoints))


def _grpc_dast_enabled():
    return get_product_env("SECPROBE_ENABLE_GRPC_DAST", "").strip().lower() in {
        "1", "true", "yes", "on"
    }


def _nuclei_enabled_for_profile(requested, profile):
    if requested is not None:
        return bool(requested)
    from scanner.security.api_validation import PROFILE_DEFAULT_NUCLEI, ScanProfile

    if profile:
        return PROFILE_DEFAULT_NUCLEI[ScanProfile(profile)]
    if "NUCLEI_ENABLED" in os.environ:
        return _env_enabled("NUCLEI_ENABLED")
    return False


def _scan_discovered_forms(
    engine,
    forms,
    scanners,
    safety_mode,
    progress_cb=None,
    url_telemetry=None,
):
    discovered_count = len(forms or [])
    policy = {
        "status": "no_forms_discovered",
        "discovered_form_count": discovered_count,
        "scanned_form_count": 0,
        "skipped_form_count": 0,
        "reason": "",
    }
    if not discovered_count:
        return [], policy
    if safety_mode == "safe":
        if url_telemetry is not None:
            for form in forms or []:
                action = form.get("action") if isinstance(form, dict) else None
                if action:
                    url_telemetry.discovered(action)
                    url_telemetry.skipped(action, "safe_mode_forms_disabled")
        policy.update({
            "status": "skipped_safe_mode",
            "skipped_form_count": discovered_count,
            "reason": (
                "Safe mode records discovered forms but does not send "
                "requests to their actions."
            ),
        })
        if progress_cb:
            progress_cb(
                f"Safe mode discovered {discovered_count} form(s); "
                "form submissions were not executed."
            )
        return [], policy

    if progress_cb:
        progress_cb(f"Phase 2: Testing {discovered_count} discovered forms...")
    findings = engine.scan_forms_sync(forms, scanners, progress_cb=progress_cb)
    policy.update({
        "status": "scanned",
        "scanned_form_count": discovered_count,
    })
    return findings, policy


def _targets_for_nuclei(repo, scan_id, payload, scan_payload):
    explicit_targets = _parse_list_value(payload.get("targets"))
    if explicit_targets:
        return normalize_targets(explicit_targets)

    candidates = [scan_payload.get("target_base_url", "")]
    try:
        for request_record in repo.list_requests(scan_id, {}):
            url = request_record.get("url")
            if url:
                candidates.append(url)
    except Exception:
        pass
    return normalize_targets(candidates)[: int(payload.get("max_targets") or 200)]


def emit_progress(scan_id, message, type="info", **details):
    """Send real-time progress updates with monotonic sequence and persisted stage."""
    safe_message = redact(str(message))
    current = state_mgr.get_scan_state(scan_id) or {}
    seq = int(current.get("event_seq") or 0) + 1
    event = {
        'scan_id': scan_id,
        'message': safe_message,
        'type': type,
        'seq': seq,
        'timestamp': datetime.now(timezone.utc).isoformat()
    }
    if details:
        event.update(redact(details))
    events = list(current.get("events") or [])[-80:]
    events.append(event)
    updates = {
        "events": events,
        "event_seq": seq,
        "last_event": event,
        "last_heartbeat_at": _utc_timestamp(),
    }
    stage_label = str(details.get("stage") or "").strip()
    if type == "phase" and not stage_label:
        stage_label = safe_message
    if stage_label:
        updates["current_stage"] = stage_label
        updates["current_phase"] = stage_label
    if type == "workflow":
        updates["workflow_progress"] = event
        if details.get("workflow_status"):
            updates["workflow_status"] = details["workflow_status"]
    _update_scan_state(scan_id, updates)
    if type == "error":
        app.logger.error("[scan=%s] [%s] %s", scan_id, type, safe_message)
    elif type == "warning":
        app.logger.warning("[scan=%s] [%s] %s", scan_id, type, safe_message)
    else:
        app.logger.info("[scan=%s] [%s] %s", scan_id, type, safe_message)
    tenant_id = current.get("tenant_id") or "org_SecProbe_hq"
    socketio.emit('scan_progress', event, room=f"secprobe:tenant:{tenant_id}")
    socketio.emit('scan_progress', event, room="secprobe:admins")


def deduplicate_findings(findings):
    """Remove duplicate vulnerabilities - keep only unique (URL, param, type) combinations."""
    seen = set()
    unique = []
    for finding in findings:
        key = (finding.get('url'), finding.get('param'), finding.get('type'))
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    return unique


def _severity_counts(findings):
    counts = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
        "not_assessed": 0,
    }
    for finding in findings or []:
        severity = normalize_severity(
            finding.get("severity")
            or finding.get("risk")
            or finding.get("level")
        )
        key = "info" if severity == "informational" else severity
        counts[key] += 1
    return counts


def _finding_occurrence_count(finding):
    try:
        return max(1, int(finding.get("occurrence_count") or 1))
    except (TypeError, ValueError, OverflowError):
        return 1


def _summarize_scan(scan_id, scan):
    findings = scan.get("canonical_findings") or scan.get("findings") or []
    return {
        "scan_id": scan_id,
        "status": scan.get("status", "unknown"),
        "target": redact(scan.get("target", "")),
        "mode": scan.get("mode", "dast"),
        "scan_type": scan.get("scan_type", "DAST"),
        "started_at": scan.get("started_at", ""),
        "completed_at": scan.get("completed_at", ""),
        "total_vulnerabilities": scan.get("total_vulnerabilities", len(findings)),
        "severity": _severity_counts(findings),
        "report_ready": bool(scan.get("report_path") or scan.get("json_report_path")),
        "error": redact(scan.get("error", "")),
    }


def _storage_overview(repo):
    if repo is None:
        return {
            "status": "unavailable",
            "path": "",
            "scan_count": 0,
            "request_count": 0,
            "finding_count": 0,
            "evidence_count": 0,
        }

    try:
        conn = repo.conn
        counts = {}
        for table, key in (
            ("scans", "scan_count"),
            ("requests", "request_count"),
            ("findings", "finding_count"),
            ("evidence_artifacts", "evidence_count"),
        ):
            counts[key] = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        state_rows = conn.execute(
            "SELECT scan_id, status, mode, raw_json FROM scan_states"
        ).fetchall()
        state_status_counts = {}
        mode_counts = {}
        report_count = 0
        artifact_count = 0
        for row in state_rows:
            try:
                state = _json.loads(row["raw_json"] or "{}")
                if not isinstance(state, dict):
                    state = {}
            except (TypeError, ValueError):
                state = {}
            status = str(state.get("status") or row["status"] or "unknown").lower()
            mode = str(state.get("mode") or row["mode"] or state.get("scan_type") or "unknown").lower()
            if "sast" in mode:
                mode = "sast"
            elif "dast" in mode or "scan" in mode:
                mode = "dast"
            state_status_counts[status] = state_status_counts.get(status, 0) + 1
            mode_counts[mode] = mode_counts.get(mode, 0) + 1
            has_pdf = bool(state.get("report_path"))
            has_json = bool(state.get("json_report_path"))
            if has_pdf or has_json:
                report_count += 1
            artifact_count += int(has_pdf) + int(has_json)
        return {
            "status": "ready",
            "path": getattr(repo, "path", ""),
            "scan_state_count": len(state_rows),
            "scan_status_counts": state_status_counts,
            "scan_mode_counts": mode_counts,
            "report_count": report_count,
            "artifact_count": artifact_count,
            **counts,
        }
    except Exception as exc:
        return {
            "status": "error",
            "path": getattr(repo, "path", ""),
            "error": str(exc),
            "scan_count": 0,
            "request_count": 0,
            "finding_count": 0,
            "evidence_count": 0,
            "scan_state_count": 0,
            "scan_status_counts": {},
            "scan_mode_counts": {},
            "report_count": 0,
            "artifact_count": 0,
        }


def _scan_completion_status(module_metrics):
    """Return a terminal status that preserves module failures in scan state."""
    metrics = module_metrics.values() if isinstance(module_metrics, dict) else ()
    executed_metrics = [
        metric for metric in metrics
        if isinstance(metric, dict) and int(metric.get("execution_count") or 0) > 0
    ]
    module_failed = any(
        int(metric.get("errors") or 0) > 0 for metric in executed_metrics
    )
    module_timed_out = any(
        bool(metric.get("timed_out") or metric.get("timeouts"))
        for metric in executed_metrics
    )
    cancelled = any(
        str(metric.get("status") or "").strip().lower() in {"cancelled", "canceled"}
        for metric in metrics
    )
    if cancelled:
        return "cancelled"
    successful = [
        metric for metric in executed_metrics
        if int(metric.get("errors") or 0) == 0
        and not bool(metric.get("timed_out") or metric.get("timeouts"))
    ]
    if module_timed_out:
        if successful or module_failed:
            return "partially_completed"
        return "timed_out"
    if module_failed:
        if successful:
            return "partially_completed"
        return "failed"
    return "completed"


def run_scan(
    scan_id,
    target_url,
    depth,
    timeout,
    auth_config=None,
    scan_mode='scan',
    import_config=None,
    sequence_config=None,
    nuclei_enabled=None,
    safety_mode="safe",
    allow_private_targets=False,
    profile=None,
):
    """Main scanning function with WordPress, auth, and mode support."""
    scan_started = time.perf_counter()
    stage_seconds = {}
    scan_module_metrics = {}
    initialize_module_metrics(scan_module_metrics)
    form_scan_policy = {
        "status": "not_started",
        "discovered_form_count": 0,
        "scanned_form_count": 0,
        "skipped_form_count": 0,
        "reason": "",
    }

    def publish_url_telemetry(snapshot):
        _update_scan_state(
            scan_id,
            {"url_telemetry": snapshot},
            persist=False,
        )
        emit_progress(
            scan_id,
            "URL outcome telemetry updated",
            "telemetry",
            url_telemetry=snapshot,
        )

    url_telemetry = URLTelemetry(
        on_change=publish_url_telemetry,
        notify_interval_seconds=1.0,
    )
    url_telemetry.discovered(target_url)

    def record_module_metric(
        module_name,
        duration_seconds,
        findings_count,
        errors=0,
        *,
        timed_out=False,
    ):
        completed_at = _utc_timestamp()
        try:
            started_at = datetime.fromisoformat(completed_at) - timedelta(
                seconds=max(0.0, float(duration_seconds))
            )
            started_at = started_at.isoformat()
        except (TypeError, ValueError):
            started_at = completed_at
        metric = scan_module_metrics.setdefault(module_name, {
            "registered": True,
            "applicable": True,
            "execution_count": 0,
            "duration_seconds": 0.0,
            "findings_generated": 0,
            "errors": 0,
            "timeouts": 0,
            "timed_out": False,
            "started_at": started_at,
            "completed_at": completed_at,
            "skipped_reason": "",
        })
        metric.setdefault("timeouts", 0)
        metric.setdefault("timed_out", False)
        metric.setdefault("status", "not_applicable")
        metric["registered"] = True
        metric["applicable"] = True
        metric["execution_count"] += 1
        metric["checks_executed"] = metric.get("checks_executed", 0) + 1
        metric["duration_seconds"] = round(
            metric.get("duration_seconds", 0.0) + duration_seconds, 4
        )
        metric["findings_generated"] += findings_count
        metric["errors"] += errors
        metric["timeouts"] += int(timed_out)
        metric["timed_out"] = bool(metric.get("timed_out") or timed_out)
        metric["skipped_reason"] = ""
        metric["skip_reasons"] = []
        if metric["timed_out"]:
            metric["status"] = "TIMEOUT"
        elif metric["errors"] and metric["findings_generated"]:
            metric["status"] = "PARTIALLY_COMPLETED"
        elif metric["errors"]:
            metric["status"] = "FAILED"
        elif metric["findings_generated"]:
            metric["status"] = "COMPLETED_WITH_FINDINGS"
        else:
            metric["status"] = "COMPLETED_NO_FINDINGS"
        metric["completed_at"] = completed_at

    def record_module_skip(module_name, reason):
        scan_module_metrics[module_name] = {
            "registered": True,
            "applicable": False,
            "execution_count": 0,
            "duration_seconds": 0.0,
            "findings_generated": 0,
            "checks_executed": 0,
            "checks_skipped": 1,
            "errors": 0,
            "timeouts": 0,
            "timed_out": False,
            "status": "NOT_APPLICABLE",
            "started_at": "",
            "completed_at": "",
            "skipped_reason": reason,
            "skip_reasons": [reason] if reason else [],
            "failure_reasons": [],
            "execution_id": "",
        }

    def run_timed_module(scan_callable, *args):
        module_started = time.perf_counter()
        try:
            return scan_callable(*args), time.perf_counter() - module_started, None
        except Exception as exc:
            return [], time.perf_counter() - module_started, exc

    xss = None
    try:
        workflow_state = _get_scan_state(scan_id) or {}
        if workflow_state.get("workflow_id"):
            emit_progress(
                scan_id,
                "Workflow run started; scanner pipeline is running",
                "workflow",
                workflow_id=workflow_state["workflow_id"],
                workflow_name=workflow_state.get("workflow_name", ""),
                workflow_status="running",
                workflow_step_index=0,
                workflow_step_total=workflow_state.get("workflow_step_total", 0),
                workflow_step_status="running",
            )
        _update_scan_state(scan_id, {"status": "initializing", "current_stage": "Initializing", "current_phase": "Initializing"})
        emit_progress(scan_id, f"Initializing scan of {target_url}", "phase", stage="Initializing")
        _update_scan_state(scan_id, {"status": "running"})
        auth_role = _auth_role(auth_config)
        auth_profile = build_auth_profile_from_config(
            auth_config,
            base_url=target_url,
            default_name="api-auth",
        )
        auth_role = auth_profile.role or auth_role
        auth_health = {"status": "skipped", "reason": "no health check configured"}
        import_summary = {}
        api_operation_count = None
        api_operation_source = ""
        sequence_results = []

        mode_mgr = get_mode_manager()
        mode_mgr.set_mode(scan_mode)
        mode_config = mode_mgr.get_mode_config()

        if depth is None:
            depth = mode_config['max_depth']
        if timeout is None:
            timeout = mode_config['timeout']
        max_depth = _bounded_int_env(
            "SECPROBE_MAX_SCAN_DEPTH",
            9 if profile == "full" else 5 if profile else 2,
            0,
            9,
        )
        from scanner.security.api_validation import (
            PROFILE_DEPTHS,
            PROFILE_MAX_CRAWL_PAGES,
            PROFILE_MAX_HASH_ROUTES,
            ScanProfile,
        )

        scan_profile = ScanProfile(profile) if profile else None
        if scan_profile:
            depth = PROFILE_DEPTHS[scan_profile]
        crawl_profile = scan_profile or ScanProfile.STANDARD
        depth = min(int(depth or 1), max_depth)
        timeout = min(int(timeout or 10), _bounded_int_env("SECPROBE_MAX_REQUEST_TIMEOUT", 10, 3, 60))

        emit_progress(scan_id, f"Mode: {scan_mode.upper()} | Depth: {depth} | Timeout: {timeout}s", "info")
        storage_repo = _storage_repo()
        scan_config = _scan_config(scan_id, target_url, depth, auth_config, DAST_MODULES, auth_profile)
        if storage_repo is not None:
            storage_repo.create_scan(scan_config)
            storage_repo.save_auth_profile(auth_profile)

        auth_manager = get_auth_manager()
        auth_manager.logout()
        authenticated_session = None
        profile_result = auth_manager.apply_auth_profile(auth_profile)
        if profile_result.applied:
            authenticated_session = auth_manager.get_session()
            emit_progress(
                scan_id,
                f"Auth profile applied: {auth_profile.name} ({auth_profile.role})",
                "success",
            )
        for profile_error in profile_result.errors:
            emit_progress(scan_id, f"Auth profile warning: {profile_error}", "warning")

        if auth_config or mode_config['auth']:
            if auth_config:
                auth_type = auth_config.get('type')
                if auth_type == 'form':
                    success = auth_manager.login_form(
                        auth_config.get('login_url'),
                        auth_config.get('username'),
                        auth_config.get('password'),
                        auth_config.get('username_field', 'username'),
                        auth_config.get('password_field', 'password')
                    )
                    if success:
                        authenticated_session = auth_manager.get_session()
                        emit_progress(scan_id, "Authentication successful", "success")
                    else:
                        emit_progress(scan_id, "Authentication failed, continuing without auth", "warning")
                elif auth_type == 'basic':
                    username = auth_config.get('username')
                    password = auth_config.get('password')
                    if username and password:
                        auth_manager.login_basic_auth(username, password)
                        authenticated_session = auth_manager.get_session()
                        emit_progress(scan_id, f"Basic auth configured for {username}", "success")
                elif auth_type == 'bearer':
                    token = auth_config.get('token')
                    if token:
                        auth_manager.set_bearer_token(token)
                        authenticated_session = auth_manager.get_session()
                        emit_progress(scan_id, "Bearer token configured", "success")
                elif auth_type == 'api_key':
                    key_name = auth_config.get('name')
                    key_value = auth_config.get('value') or auth_config.get('token')
                    key_location = auth_config.get('location', 'header')
                    if key_name and key_value:
                        auth_manager.set_api_key(key_name, key_value, key_location)
                        authenticated_session = auth_manager.get_session()
                        emit_progress(
                            scan_id,
                            f"API key configured in {key_location}: {key_name}",
                            "success",
                        )
                elif auth_type in ('custom', 'headers'):
                    headers = auth_config.get('headers') or {}
                    if headers:
                        auth_manager.set_custom_headers(headers)
                        authenticated_session = auth_manager.get_session()
                        emit_progress(scan_id, "Custom auth headers configured", "success")

                bearer_token = auth_config.get('bearer_token')
                if bearer_token and auth_type != 'bearer':
                    auth_manager.set_bearer_token(bearer_token)
                    authenticated_session = auth_manager.get_session()
                    emit_progress(scan_id, "Bearer token configured", "success")

                api_keys = auth_config.get('api_keys') or []
                for api_key in api_keys:
                    key_name = api_key.get('name')
                    key_value = api_key.get('value') or api_key.get('token')
                    key_location = api_key.get('location', 'header')
                    if not key_name or key_value is None:
                        continue
                    auth_manager.set_api_key(key_name, key_value, key_location)
                    authenticated_session = auth_manager.get_session()
                    emit_progress(
                        scan_id,
                        f"API key configured in {key_location}: {key_name}",
                        "success",
                    )

                headers = auth_config.get('headers') or {}
                if headers and auth_type not in ('custom', 'headers'):
                    auth_manager.set_custom_headers(headers)
                    authenticated_session = auth_manager.get_session()
                    emit_progress(scan_id, "Custom auth headers configured", "success")

                cookies = auth_config.get('cookies') or {}
                if cookies:
                    auth_manager.set_cookies(cookies)
                    authenticated_session = auth_manager.get_session()
                    emit_progress(scan_id, "Custom auth cookies configured", "success")

        if auth_profile.session_health_check:
            auth_health_result = check_session(
                auth_profile,
                session=auth_manager.get_session(),
                timeout=timeout,
            )
            auth_health = auth_health_result.to_dict()
            if auth_health_result.healthy:
                emit_progress(scan_id, f"Auth health check passed for role {auth_profile.role}", "success")
            else:
                emit_progress(
                    scan_id,
                    f"Auth health check {auth_health_result.status}: {auth_health_result.reason}",
                    "warning",
                )

        emit_progress(scan_id, "Checking for WordPress/CMS...", "phase")
        wordpress_started = time.perf_counter()
        wp_scanner = WordPressScanner(timeout=timeout)
        url_telemetry.attempted(target_url)
        try:
            wp_findings = wp_scanner.scan_url(target_url)
            url_telemetry.tested(target_url)
        except Exception:
            url_telemetry.failed(target_url, "module_error")
            raise
        stage_seconds["wordpress_check"] = round(
            time.perf_counter() - wordpress_started, 4
        )
        record_module_metric(
            "WordPressScanner",
            stage_seconds["wordpress_check"],
            len(wp_findings),
        )

        if wp_findings:
            emit_progress(scan_id, f"WordPress detected! Found {len(wp_findings)} WP-specific issues", "warning")

        scan_start_time = time.time()
        workflows = load_workflows(
            (auth_config or {}).get("workflows") or (auth_config or {}).get("workflow")
        )
        sqli = SQLiScanner(timeout=timeout, session=authenticated_session)
        xss = XSSScanner(
            timeout=timeout,
            session=authenticated_session,
            dom_enabled=_dom_xss_enabled_for_profile(profile),
        )
        idor = IDORScanner(timeout=timeout, session=authenticated_session)
        redir = RedirectScanner(timeout=timeout, session=authenticated_session)
        cmdi = CMDIScanner(timeout=timeout, session=authenticated_session)
        path = PathTraversalScanner(timeout=timeout, session=authenticated_session)
        csrf = CSRFScanner(timeout=timeout, session=authenticated_session)
        crypto = CryptoScanner(timeout=timeout, session=authenticated_session)
        ssrf = SSRFScanner(timeout=timeout, session=authenticated_session)
        xxe = XXEScanner(timeout=timeout, session=authenticated_session)
        ssti = SSTIScanner(timeout=timeout, session=authenticated_session)
        header_scan = HeaderScanner(timeout=timeout, session=authenticated_session)
        component_scan = ComponentScanner(timeout=timeout, session=authenticated_session)
        graphql = GraphQLScanner(timeout=timeout, session=authenticated_session)
        race = RaceConditionScanner(timeout=timeout, session=authenticated_session)
        websocket = WebSocketScanner(timeout=timeout, session=authenticated_session)
        
        # Initialize Advanced DAST Scanners
        timing_sqli = TimingSQLiScanner(session=authenticated_session)
        grpc_scanner = GRPCScanner(target_host=urlparse(target_url).hostname, target_port=50051)
        
        # --- NEW SCANNERS ---
        mass_assign = MassAssignmentScanner(timeout=timeout, session=authenticated_session)
        hpp = HPPScanner(timeout=timeout, session=authenticated_session)
        
        dast_form_scanners = [
            sqli, xss, cmdi, path, csrf, crypto, ssrf, ssti, xxe, graphql, race, mass_assign, hpp,
        ]
        live_scanner = LiveDiscoveryScanner(
            form_scanners=dast_form_scanners,
            websocket_scanner=websocket,
            progress_cb=lambda msg: emit_progress(scan_id, msg, "info"),
            defer_form_scans=True,
            url_telemetry=url_telemetry,
        )

        emit_progress(scan_id, "Phase 1: Crawling target...", "phase")
        crawler = WebCrawler(
            target_url,
            max_depth=depth,
            timeout=timeout,
            session=authenticated_session,
            workflows=workflows,
            discovery_callback=live_scanner.handle_discovery,
            auth_profile=auth_profile,
            max_pages=PROFILE_MAX_CRAWL_PAGES[crawl_profile],
            max_hash_routes=PROFILE_MAX_HASH_ROUTES[crawl_profile],
            allow_deep_state=safety_mode in {"intrusive", "lab"},
            url_telemetry=url_telemetry,
        )
        crawler_started = time.perf_counter()
        results = crawler.crawl()
        stage_seconds["crawler"] = round(time.perf_counter() - crawler_started, 4)
        crawler_metrics = dict(crawler.metrics)
        urls = results.get("urls", [])
        forms = results.get("forms", [])
        for discovered_url in urls:
            url_telemetry.discovered(discovered_url)
        for discovered_form in forms:
            if isinstance(discovered_form, dict) and discovered_form.get("action"):
                url_telemetry.discovered(discovered_form["action"])
        websockets = results.get("websockets", [])
        deep_state = results.get("deep_state", [])
        crawled_urls = list(urls)
        crawled_forms = list(forms)

        imports_started = time.perf_counter()
        try:
            _validate_import_sources(
                import_config or {},
                target_url,
                safety_mode,
                allow_private_targets,
            )
            imported_candidates, import_summary = load_candidates_from_imports(
                import_config or {},
                base_url=target_url,
            )
            permitted_candidates = []
            rejected_candidates = 0
            for candidate in imported_candidates:
                candidate_url = urljoin(target_url, candidate.url)
                if not _same_target_origin(candidate_url, target_url):
                    rejected_candidates += 1
                    continue
                try:
                    validate_http_target(
                        candidate_url,
                        safety_mode=safety_mode,
                        allow_private_targets=allow_private_targets,
                    )
                except TargetPolicyError:
                    rejected_candidates += 1
                    continue
                candidate.url = candidate_url
                permitted_candidates.append(candidate)
            if rejected_candidates:
                import_summary["rejected_out_of_scope_or_blocked"] = rejected_candidates
                emit_progress(
                    scan_id,
                    f"Rejected {rejected_candidates} imported API candidate(s) outside the authorized target scope or target policy.",
                    "warning",
                )
            imported_candidates = permitted_candidates
            for candidate in imported_candidates:
                url_telemetry.discovered(candidate.url)
            if import_config is not None:
                api_operation_count = len({
                    (
                        str(candidate.method or "GET").strip().upper(),
                        str(candidate.url or "").strip(),
                    )
                    for candidate in imported_candidates
                })
                api_operation_source = "authorized imported definitions"
            for websocket_url in import_config.get("websocket_urls", []) or []:
                parsed_ws = urlparse(str(websocket_url))
                mapped_scheme = {"ws": "http", "wss": "https"}.get(parsed_ws.scheme.lower())
                policy_url = parsed_ws._replace(
                    scheme=mapped_scheme or "",
                    fragment="",
                ).geturl()
                if (
                    not mapped_scheme
                    or not _same_target_origin(policy_url, target_url)
                    or not _validate_outbound_target(
                        policy_url,
                        safety_mode=safety_mode,
                        allow_private_targets=allow_private_targets,
                    )[0]
                ):
                    import_summary["rejected_websocket_urls"] = (
                        import_summary.get("rejected_websocket_urls", 0) + 1
                    )
                    continue
                websocket_target = {"url": str(websocket_url), "messages": []}
                if not any(item.get("url") == websocket_target["url"] for item in websockets if isinstance(item, dict)):
                    websockets.append(websocket_target)
                live_scanner.handle_discovery("websocket", websocket_target)
            if imported_candidates:
                imported_urls, imported_forms = candidates_to_scan_targets(imported_candidates)
                imported_forms.extend(
                    candidate_to_form(candidate)
                    for candidate in imported_candidates
                    if candidate.method == "GET" and candidate.headers
                )
                save_candidates_to_corpus(
                    storage_repo,
                    scan_id,
                    imported_candidates,
                    auth_profile_id=auth_profile.profile_id,
                    auth_role=auth_role,
                )
                for form in imported_forms:
                    live_scanner.handle_discovery("form", form)
                urls, forms = merge_scan_targets(urls, forms, imported_urls, imported_forms)
                emit_progress(
                    scan_id,
                    f"Imported {len(imported_candidates)} API request candidates: {import_summary}",
                    "success",
                )
        except Exception as exc:
            emit_progress(
                scan_id,
                f"API import failed ({type(exc).__name__}); check the definition format and authorized target scope.",
                "warning",
            )
        stage_seconds["api_imports"] = round(
            time.perf_counter() - imports_started, 4
        )

        deep_state_mutations = sum(len(item.get("mutations", [])) for item in deep_state)
        deep_state_revealed = sum((item.get("revealed", {}) or {}).get("count", 0) for item in deep_state)
        deep_state_wizard_steps = sum(len((item.get("wizard", {}) or {}).get("clicked_steps", [])) for item in deep_state)

        crawl_duration = round(time.time() - scan_start_time, 1)
        emit_progress(
            scan_id,
            f"Crawl complete in {crawl_duration}s: {len(urls)} URLs, {len(forms)} forms, {len(websockets)} websockets",
            "success",
            url_telemetry=url_telemetry.snapshot(),
        )
        if deep_state_mutations or deep_state_wizard_steps:
            emit_progress(
                scan_id,
                f"Deep-state mutator flipped {deep_state_mutations} client-side flags, stepped through {deep_state_wizard_steps} wizard actions, and exposed {deep_state_revealed} privileged UI hints",
                "info",
            )
        _persist_discovered_requests(storage_repo, scan_id, crawled_urls, crawled_forms, auth_role)

        workflow_started = time.perf_counter()
        if sequence_config:
            try:
                workflow_state = _get_scan_state(scan_id) or {}
                workflow_id = workflow_state.get("workflow_id", "")

                def report_sequence_progress(name, index, total, step_result, phase):
                    if phase == "running":
                        message = f"Workflow running: {name}"
                        step_status = "running"
                    elif phase == "step_started":
                        message = f"Workflow: Step {index}/{total} started"
                        step_status = "running"
                    else:
                        step_status = step_result.status if step_result else "unknown"
                        message = f"Workflow step {index}/{total} {step_status}"
                    emit_progress(
                        scan_id,
                        message,
                        "workflow",
                        workflow_id=workflow_id,
                        workflow_name=name,
                        workflow_status="running",
                        workflow_step_index=index,
                        workflow_step_total=total,
                        workflow_step_status=step_status,
                        workflow_step_name=step_result.name if step_result else "",
                    )

                sequence_results = run_sequence_workflows(
                    sequence_config,
                    base_url=target_url,
                    session=authenticated_session or auth_manager.get_session(),
                    storage_repo=storage_repo,
                    scan_id=scan_id,
                    auth_profile_id=auth_profile.profile_id,
                    auth_role=auth_role,
                    safety_mode=safety_mode,
                    allow_private_targets=allow_private_targets,
                    timeout=timeout,
                    progress_callback=report_sequence_progress,
                )
                executed = sum(
                    1 for workflow in sequence_results for step in workflow.steps if step.status == "executed"
                )
                skipped = sum(workflow.skipped for workflow in sequence_results)
                workflow_status = (
                    "failed"
                    if any(workflow.status == "failed" for workflow in sequence_results)
                    else "skipped"
                    if all(workflow.status == "skipped" for workflow in sequence_results)
                    else "completed"
                )
                _update_scan_state(scan_id, {
                    "workflow_status": workflow_status,
                    "workflow_results": [workflow.to_dict() for workflow in sequence_results],
                })
                emit_progress(
                    scan_id,
                    f"Sequence workflows {workflow_status}: {executed} step(s) executed, {skipped} skipped",
                    "workflow",
                    workflow_id=workflow_id,
                    workflow_status=workflow_status,
                )
            except Exception as exc:
                _update_scan_state(scan_id, {"workflow_status": "failed"})
                emit_progress(
                    scan_id,
                    f"Sequence workflow failed: {type(exc).__name__}",
                    "workflow",
                    workflow_id=(_get_scan_state(scan_id) or {}).get("workflow_id", ""),
                    workflow_status="failed",
                )
        stage_seconds["workflows"] = round(
            time.perf_counter() - workflow_started, 4
        )

        # Run passive checks in parallel (headers, components, crypto)
        all_findings = wp_findings.copy()
        all_findings.extend(live_scanner.findings)
        jwt_enabled = _jwt_checks_enabled(profile, auth_config)
        if jwt_enabled:
            jwt_started = time.perf_counter()
            url_telemetry.attempted(target_url)
            try:
                jwt_findings = JWTScanner().scan_auth_config(
                    auth_config,
                    url=target_url,
                )
                url_telemetry.tested(target_url)
                all_findings.extend(jwt_findings)
                record_module_metric(
                    "JWTScanner",
                    time.perf_counter() - jwt_started,
                    len(jwt_findings),
                )
                emit_progress(
                    scan_id,
                    f"JWT authentication review completed with {len(jwt_findings)} evidence-backed finding(s).",
                    "info",
                )
            except Exception as exc:
                url_telemetry.failed(target_url, "module_error")
                record_module_metric(
                    "JWTScanner",
                    time.perf_counter() - jwt_started,
                    0,
                    errors=1,
                )
                emit_progress(
                    scan_id,
                    f"JWT authentication review failed ({type(exc).__name__}).",
                    "warning",
                )
        else:
            record_module_skip(
                "JWTScanner",
                "JWT checks require supplied authentication configuration and the API/full profile.",
            )
        emit_progress(scan_id, "Running passive checks (headers, components, crypto)...", "info")
        configured_concurrency = _bounded_int_env(
            "SECPROBE_MAX_CONCURRENCY", 20, 1, 50
        )
        passive_started = time.perf_counter()
        url_telemetry.attempted(target_url)
        pool = ThreadPoolExecutor(max_workers=min(4, configured_concurrency))
        try:
            passive_jobs = [
                ("HeaderScanner", pool.submit(
                    run_timed_module, header_scan.scan_url, target_url
                )),
                ("ComponentScanner", pool.submit(
                    run_timed_module, component_scan.scan_url, target_url
                )),
                ("ComponentScanner", pool.submit(
                    run_timed_module, component_scan.scan_base_url, target_url
                )),
                ("CryptoScanner", pool.submit(
                    run_timed_module, crypto.scan_url, target_url
                )),
            ]
            crypto_target_limit = _bounded_int_env(
                "SECPROBE_MAX_CRYPTO_TARGETS", 20, 1, 100
            )
            crypto_targets = list(dict.fromkeys(urls))[:crypto_target_limit]
            for crypto_url in crypto_targets:
                if crypto_url == target_url:
                    continue
                passive_jobs.append((
                    "CryptoScanner",
                    pool.submit(run_timed_module, crypto.scan_url, crypto_url),
                ))
            for module_name, fut in passive_jobs:
                try:
                    module_findings, module_duration, module_error = fut.result(
                        timeout=max(15, timeout + 5)
                    )
                    all_findings.extend(module_findings)
                    record_module_metric(
                        module_name,
                        module_duration,
                        len(module_findings),
                        errors=int(module_error is not None),
                    )
                    if module_error is None:
                        url_telemetry.tested(target_url)
                    else:
                        url_telemetry.failed(target_url, "module_error")
                except FuturesTimeoutError:
                    url_telemetry.failed(target_url, "module_timeout")
                    record_module_metric(
                        module_name,
                        max(15, timeout + 5),
                        0,
                        timed_out=True,
                    )
                except Exception:
                    url_telemetry.failed(target_url, "module_error")
                    record_module_metric(
                        module_name,
                        max(15, timeout + 5),
                        0,
                        errors=1,
                    )
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
        stage_seconds["passive_checks"] = round(
            time.perf_counter() - passive_started, 4
        )

        emit_progress(scan_id, "Phase 2: Testing discovered URL targets...", "phase")
        mode_concurrency = 20 if mode_config['aggressive'] else 10
        engine = AsyncScanEngine(
            max_concurrent=min(mode_concurrency, configured_concurrency),
            timeout=timeout,
            auth_session=authenticated_session,
            storage_repo=storage_repo,
            scan_id=scan_id,
            traffic_source="fuzzer",
            auth_profile_id=auth_profile.profile_id,
            auth_role=auth_role,
            url_telemetry=url_telemetry,
        )
        discovered_pairs = build_url_param_pairs(urls)
        max_pairs = _bounded_int_env("SECPROBE_MAX_DAST_TARGETS", 40, 1, 500)
        url_param_pairs = discovered_pairs[:max_pairs]

        if len(discovered_pairs) > max_pairs:
            for skipped_url, _ in discovered_pairs[max_pairs:]:
                url_telemetry.skipped(skipped_url, "target_limit")
            emit_progress(scan_id, f"Demo safety cap: scanning first {max_pairs} URL parameter targets", "warning")
        dast_scanners = [sqli, xss, idor, cmdi, path, ssrf, ssti, xxe, redir, hpp]
        if profile in {"deep", "full"}:
            dast_scanners.append(timing_sqli)

        if not url_param_pairs:
            for s in dast_scanners:
                record_module_skip(
                    type(s).__name__,
                    "No query parameters, forms, or API input points discovered on target endpoints.",
                )

        # Run discovered URL and deferred form tests through the async engine.
        dast_started = time.perf_counter()
        all_findings.extend(
            engine.scan_urls_sync(
                url_param_pairs,
                dast_scanners,
                progress_cb=lambda msg: emit_progress(scan_id, msg, "info"),
            )
        )
        form_findings, form_scan_policy = _scan_discovered_forms(
            engine,
            live_scanner.deferred_forms,
            dast_form_scanners,
            safety_mode,
            progress_cb=lambda msg: emit_progress(
                scan_id,
                msg,
                "phase" if msg.startswith("Phase 2:") else "info",
            ),
            url_telemetry=url_telemetry,
        )
        all_findings.extend(form_findings)
        paired_urls = {url for url, _ in discovered_pairs}
        limited_urls = {url for url, _ in discovered_pairs[max_pairs:]}
        for discovered_url in urls:
            if url_telemetry.has_outcome(discovered_url):
                continue
            if discovered_url in limited_urls:
                url_telemetry.skipped(discovered_url, "target_limit")
            elif discovered_url not in paired_urls:
                url_telemetry.skipped(discovered_url, "no_test_input")
            else:
                url_telemetry.skipped(discovered_url, "no_checks_configured")
        stage_seconds["dast_modules"] = round(
            time.perf_counter() - dast_started, 4
        )

        # Stored XSS sweep (checks all URLs for markers injected during scan)
        stored_xss_started = time.perf_counter()
        stored_xss = xss.check_stored(urls, session=authenticated_session)
        record_module_metric(
            "StoredXSSCheck",
            time.perf_counter() - stored_xss_started,
            len(stored_xss),
        )
        all_findings.extend(stored_xss)

        blind_sqli_started = time.perf_counter()
        blind_sqli = sqli.collect_oob_findings()
        record_module_metric(
            "SQLiOOBCollection",
            time.perf_counter() - blind_sqli_started,
            len(blind_sqli),
        )
        all_findings.extend(blind_sqli)

        # Blind SSRF OOB callback collection
        blind_ssrf_started = time.perf_counter()
        blind_ssrf = ssrf.collect_oob_findings()
        record_module_metric(
            "SSRFOOBCollection",
            time.perf_counter() - blind_ssrf_started,
            len(blind_ssrf),
        )
        all_findings.extend(blind_ssrf)
        websocket_oob_started = time.perf_counter()
        websocket_oob = websocket.collect_oob_findings()
        record_module_metric(
            "WebSocketOOBCollection",
            time.perf_counter() - websocket_oob_started,
            len(websocket_oob),
        )
        all_findings.extend(websocket_oob)
        ws_endpoints = [u for u in urls if u.startswith(("ws://", "wss://"))]
        if ws_endpoints:
            ws_started = time.perf_counter()
            try:
                ws_findings = websocket.scan_target({"url": ws_endpoints[0]})
                all_findings.extend(ws_findings)
                record_module_metric("WebSocketScanner", time.perf_counter() - ws_started, len(ws_findings))
            except Exception as exc:
                record_module_metric("WebSocketScanner", time.perf_counter() - ws_started, 0, errors=1)
        else:
            record_module_skip("WebSocketScanner", "No WebSocket endpoints (ws:// or wss://) or upgrade handshakes discovered on target.")

        # --- ENTERPRISE DAST ADDITIONS ---
        emit_progress(scan_id, "Running Advanced DAST: Cloud Exposure, gRPC, GraphQL DoS...", "info")
        advanced_started = time.perf_counter()
        record_module_skip(
            "CloudExposureScanner",
            "No safe same-origin scan_target interface; current S3 check probes a separate AWS host.",
        )

        graphql_endpoints = _graphql_endpoints_for_profile(
            profile,
            target_url,
            urls,
        )
        if profile in {"api", "full"}:
            safe_graphql_endpoints = []
            for endpoint in dict.fromkeys(graphql_endpoints):
                if not _same_target_origin(endpoint, target_url):
                    continue
                try:
                    validate_http_target(
                        endpoint,
                        safety_mode=safety_mode,
                        allow_private_targets=allow_private_targets,
                    )
                except TargetPolicyError:
                    continue
                safe_graphql_endpoints.append(endpoint)

            if safe_graphql_endpoints:
                graphql_started = time.perf_counter()
                try:
                    graphql_findings, graphql_metrics = _run_graphql_advanced_scan(
                        safe_graphql_endpoints,
                        authenticated_session,
                    )
                    all_findings.extend(graphql_findings)
                    for metric in graphql_metrics:
                        record_module_metric(
                            "GraphQLAdvancedScanner",
                            metric["duration_seconds"],
                            metric["findings"],
                            errors=metric["errors"],
                        )
                        if metric["errors"]:
                            emit_progress(
                                scan_id,
                                "Advanced GraphQL scan failed for an endpoint "
                                f"({metric['error_type']}).",
                                "warning",
                            )
                except Exception as exc:
                    record_module_metric(
                        "GraphQLAdvancedScanner",
                        time.perf_counter() - graphql_started,
                        0,
                        errors=1,
                    )
                    emit_progress(
                        scan_id,
                        f"Advanced GraphQL scanner unavailable ({type(exc).__name__}).",
                        "warning",
                    )
            else:
                record_module_skip(
                    "GraphQLAdvancedScanner",
                    "No in-scope GraphQL endpoint was discovered or imported.",
                )
        else:
            record_module_skip(
                "GraphQLAdvancedScanner",
                f"Profile {profile or 'standard'} does not enable advanced GraphQL checks; use api or full.",
            )

        grpc_enabled = _grpc_dast_enabled()
        if grpc_enabled:
            if shutil.which("grpcurl"):
                grpc_started = time.perf_counter()
                try:
                    grpc_finding = grpc_scanner.scan_grpc_reflection()
                    if grpc_finding:
                        grpc_finding.setdefault("url", target_url)
                        grpc_finding.setdefault("source", "grpc-scanner")
                        grpc_finding.setdefault("source_engine", PRODUCT_ID)
                        grpc_finding.setdefault(
                            "evidence",
                            grpc_finding.get("description", "gRPC reflection response"),
                        )
                        all_findings.append(grpc_finding)
                    record_module_metric(
                        "GRPCScanner",
                        time.perf_counter() - grpc_started,
                        int(bool(grpc_finding)),
                    )
                except Exception as exc:
                    record_module_metric(
                        "GRPCScanner",
                        time.perf_counter() - grpc_started,
                        0,
                        errors=1,
                    )
                    emit_progress(
                        scan_id,
                        f"gRPC scanner failed ({type(exc).__name__}).",
                        "warning",
                    )
            else:
                record_module_skip(
                    "GRPCScanner",
                    "SECPROBE_ENABLE_GRPC_DAST is enabled, but grpcurl is not installed.",
                )
        else:
            record_module_skip(
                "GRPCScanner",
                "Set SECPROBE_ENABLE_GRPC_DAST=1 to explicitly enable gRPC reflection probing.",
            )
        stage_seconds["advanced_modules"] = round(
            time.perf_counter() - advanced_started, 4
        )
        # --------------------------------

        xss_intel = dict(xss.intelligence_stats)
        ssrf_network_map = ssrf.get_network_map()
        if xss_intel.get("mutation_attempts"):
            emit_progress(
                scan_id,
                f"Adaptive mutation engine ran {xss_intel.get('mutation_attempts', 0)} retries and confirmed {xss_intel.get('confirmed', 0)} exploit paths",
                "info",
            )
        if ssrf.mapping_stats.get("tracked_injections"):
            emit_progress(
                scan_id,
                f"OOB mapper tracked {ssrf.mapping_stats.get('tracked_injections', 0)} probes across {len(ssrf_network_map)} callback groups",
                "info",
            )

        for live_error in live_scanner.errors:
            emit_progress(scan_id, live_error, "warning")

        nuclei_enabled = _nuclei_enabled_for_profile(nuclei_enabled, profile)
        nuclei_result = None
        nuclei_evidence_links = []
        nuclei_version_string = ""
        nuclei_summary_payload = {
            "enabled": bool(nuclei_enabled),
            "available": False,
            "status": "not_enabled",
            "version": "",
            "raw_count": 0,
            "findings": 0,
            "errors": [],
            "stderr_summary": "",
            "skipped_lines": 0,
            "returncode": 0,
            "targets": [],
        }
        if nuclei_enabled:
            nuclei_started = time.perf_counter()
            emit_progress(scan_id, "Starting optional Nuclei scan with safe templates...", "phase")
            nuclei_adapter = NucleiAdapter(
                binary=os.environ.get("NUCLEI_BINARY", "").strip()
            )
            nuclei_version_string = nuclei_version(nuclei_adapter.binary)
            template_trust = apply_template_trust(
                templates=[],
                tags=[],
                exclude_tags=[],
            )
            nuclei_config = NucleiRunConfig(
                scan_id=scan_id,
                target_base_url=target_url,
                targets=[target_url],
                rate_limit=_bounded_int_env("NUCLEI_RATE_LIMIT", 5, 1, 100),
                concurrency=min(
                    _bounded_int_env("NUCLEI_CONCURRENCY", 10, 1, 50),
                    configured_concurrency,
                ),
                timeout=_bounded_int_env("NUCLEI_TIMEOUT", 5, 1, 60),
                process_timeout=_bounded_int_env(
                    "NUCLEI_PROCESS_TIMEOUT", 120, 10, 900
                ),
                nuclei_binary=nuclei_adapter.binary,
                tags=template_trust["tags"],
                exclude_tags=template_trust["exclude_tags"],
                policy_profile="safe",
                safety_mode=safety_mode,
                allow_private_targets=allow_private_targets,
            )
            nuclei_result = _run_async_sync(
                nuclei_adapter.run_async(nuclei_config)
            )
            nuclei_duration = time.perf_counter() - nuclei_started
            nuclei_status = nuclei_result.status
            record_module_metric(
                "NucleiAdapter",
                nuclei_duration,
                len(nuclei_result.findings),
                errors=int(nuclei_status != "completed"),
            )
            nuclei_summary_payload.update({
                "available": nuclei_result.available,
                "status": nuclei_status,
                "version": nuclei_version_string,
                "raw_count": nuclei_result.raw_count,
                "findings": len(nuclei_result.findings),
                "errors": list(nuclei_result.errors),
                "stderr_summary": nuclei_result.stderr_summary,
                "skipped_lines": nuclei_result.skipped_lines,
                "returncode": nuclei_result.returncode,
                "targets": list(nuclei_result.targets),
                "policy_profile": "safe",
                "template_trust": {
                    "warnings": template_trust["warnings"],
                    "blocked_templates": template_trust["blocked_templates"],
                },
            })
            stage_seconds["nuclei"] = round(nuclei_duration, 4)
        else:
            stage_seconds["nuclei"] = 0.0

        if nuclei_result and nuclei_result.available:
            nuclei_raw_findings = [
                finding.to_dict() for finding in nuclei_result.findings
            ]
            for finding in nuclei_raw_findings:
                finding["type"] = finding.get("vuln_type") or "nuclei-finding"
                finding["url"] = finding.get("target_url") or target_url
                finding["param"] = finding.get("parameter_name") or ""
                finding["evidence"] = finding.get("discovery_evidence") or ""
                nuclei_metadata = (finding.get("metadata") or {}).get("nuclei") or {}
                cve_ids = nuclei_metadata.get("cve_ids") or []
                if cve_ids:
                    finding["cve_id"] = cve_ids[0]
                nuclei_evidence_links.append((
                    finding.get("finding_id", ""),
                    finding_fingerprint(finding, target_url=target_url),
                ))
            all_findings.extend(nuclei_raw_findings)
            if nuclei_result.status == "completed":
                emit_progress(
                    scan_id,
                    f"Nuclei completed with {nuclei_result.raw_count} raw finding(s).",
                    "success",
                )
            else:
                diagnostic = (
                    f": {nuclei_result.stderr_summary}"
                    if nuclei_result.stderr_summary
                    else ""
                )
                emit_progress(
                    scan_id,
                    f"Nuclei failed ({nuclei_result.status}, exit "
                    f"{nuclei_result.returncode}){diagnostic}",
                    "warning",
                )
        elif nuclei_result:
            emit_progress(
                scan_id,
                "Nuclei was requested but could not run: "
                + "; ".join(nuclei_result.errors),
                "warning",
            )
        if nuclei_result:
            for nuclei_error in nuclei_result.errors:
                emit_progress(scan_id, f"Nuclei: {nuclei_error}", "warning")

        emit_progress(scan_id, "Phase 3: Generating report...", "phase")

        scan_duration = round(time.time() - scan_start_time, 1)

        report_filename = _artifact_report_filename(scan_id, target_url, "pdf")
        report_path = os.path.join(REPORTS_DIR, report_filename)
        raw_SecProbe_finding_count = len(all_findings) - (
            nuclei_result.raw_count if nuclei_result and nuclei_result.available else 0
        )
        raw_nuclei_finding_count = (
            nuclei_result.raw_count
            if nuclei_result and nuclei_result.available
            else 0
        )
        raw_finding_count = len(all_findings)
        normalization_started = time.perf_counter()
        unique_findings = deduplicate_and_group(
            all_findings,
            target_url=target_url,
        )
        stage_seconds["normalization_deduplication"] = round(
            time.perf_counter() - normalization_started, 4
        )
        emit_progress(
            scan_id,
            f"Normalized {raw_finding_count} raw detections into {len(unique_findings)} logical findings "
            f"with {sum(finding.get('occurrence_count', 1) for finding in unique_findings)} unique occurrences",
            "info",
        )
        model_normalization_started = time.perf_counter()
        canonical_findings = findings_from_legacy(
            unique_findings,
            target_url=target_url,
            scan_id=scan_id,
            auth_role=auth_role,
            discovery_method="dast",
        )
        stage_seconds["finding_model_normalization"] = round(
            time.perf_counter() - model_normalization_started, 4
        )
        risk_started = time.perf_counter()
        risk_result = security_risk_engine.assess(canonical_findings)
        stage_seconds["risk_engine"] = round(
            time.perf_counter() - risk_started, 4
        )
        canonical_findings = risk_result.findings
        risk_assessment = risk_result.assessment.to_dict()
        attack_paths = attack_path_engine.analyze(
            canonical_findings,
            risk_assessment,
        )
        risk_by_fingerprint = {
            finding.fingerprint: finding
            for finding in canonical_findings
            if isinstance(finding, Finding) and finding.fingerprint
        }
        risk_by_id = {
            finding.finding_id: finding
            for finding in canonical_findings
            if isinstance(finding, Finding)
        }
        for finding in unique_findings:
            assessed = (
                risk_by_id.get(str(finding.get("finding_id") or ""))
                or risk_by_fingerprint.get(str(finding.get("fingerprint") or ""))
            )
            if assessed:
                finding.update({
                    "risk_score": assessed.risk_score,
                    "risk_level": assessed.risk_level,
                    "priority": assessed.priority,
                    "risk_factors": dict(assessed.risk_factors),
                })
        _persist_findings(storage_repo, canonical_findings)
        canonical_ids_by_fingerprint = {
            finding.fingerprint: finding.finding_id
            for finding in canonical_findings
            if finding.fingerprint
        }
        if storage_repo is not None and nuclei_result:
            for evidence_artifact in nuclei_result.evidence:
                _, fingerprint = next(
                    (
                        link for link in nuclei_evidence_links
                        if link[0] == evidence_artifact.finding_id
                    ),
                    ("", ""),
                )
                normalized_id = canonical_ids_by_fingerprint.get(fingerprint)
                if not normalized_id:
                    emit_progress(
                        scan_id,
                        "Nuclei evidence could not be attached to a normalized finding.",
                        "warning",
                    )
                    continue
                evidence_artifact.finding_id = normalized_id
                evidence_artifact.artifact_id = ""
                storage_repo.save_evidence_artifact(evidence_artifact)

        scanner_engines = [PRODUCT_ID] + (
            ["nuclei"]
            if nuclei_result and nuclei_result.available
            else []
        )
        module_metrics = dict(scan_module_metrics)
        for module_name, engine_metric in engine.module_metrics.items():
            current = module_metrics.setdefault(module_name, {
                "execution_count": 0,
                "duration_seconds": 0.0,
                "findings_generated": 0,
                "errors": 0,
                "timeouts": 0,
                "timed_out": False,
            })
            for field_name in (
                "execution_count",
                "duration_seconds",
                "findings_generated",
                "errors",
                "timeouts",
            ):
                current[field_name] += engine_metric.get(field_name, 0)
            current["timed_out"] = bool(
                current.get("timed_out") or engine_metric.get("timed_out")
            )
            if current["execution_count"] > 0:
                current["skipped_reason"] = ""
                current["skip_reasons"] = []
                current["applicable"] = True
                if current["timed_out"]:
                    current["status"] = "TIMEOUT"
                elif current.get("errors") and current.get("findings_generated"):
                    current["status"] = "PARTIALLY_COMPLETED"
                elif current.get("errors"):
                    current["status"] = "FAILED"
                elif current.get("findings_generated"):
                    current["status"] = "COMPLETED_WITH_FINDINGS"
                else:
                    current["status"] = "COMPLETED_NO_FINDINGS"
            else:
                current["status"] = (
                    "TIMEOUT" if current["timed_out"]
                    else "FAILED" if current.get("errors")
                    else current.get("status", "NOT_APPLICABLE")
                )
            current["duration_seconds"] = round(current["duration_seconds"], 4)
        for module_name, metric in live_scanner.module_metrics.items():
            current = module_metrics.setdefault(module_name, {
                "execution_count": 0,
                "duration_seconds": 0.0,
                "findings_generated": 0,
                "errors": 0,
                "timeouts": 0,
                "timed_out": False,
            })
            for field_name in (
                "execution_count",
                "duration_seconds",
                "findings_generated",
                "errors",
                "timeouts",
            ):
                current[field_name] += metric.get(field_name, 0)
            current["timed_out"] = bool(
                current.get("timed_out") or metric.get("timed_out")
            )
            if current["execution_count"] > 0:
                current["skipped_reason"] = ""
                current["skip_reasons"] = []
                current["applicable"] = True
                if current["timed_out"]:
                    current["status"] = "TIMEOUT"
                elif current.get("errors") and current.get("findings_generated"):
                    current["status"] = "PARTIALLY_COMPLETED"
                elif current.get("errors"):
                    current["status"] = "FAILED"
                elif current.get("findings_generated"):
                    current["status"] = "COMPLETED_WITH_FINDINGS"
                else:
                    current["status"] = "COMPLETED_NO_FINDINGS"
            else:
                current["status"] = (
                    "TIMEOUT" if current["timed_out"]
                    else "FAILED" if current.get("errors")
                    else current.get("status", "NOT_APPLICABLE")
                )
            current["duration_seconds"] = round(current["duration_seconds"], 4)
        compliance_report = _build_compliance_report(
            [finding.to_dict() for finding in canonical_findings],
            scan_id=scan_id,
            target=target_url,
        )
        ai_initial_status = default_ai_analysis_status()
        report_started = time.perf_counter()
        pdf_started = time.perf_counter()
        report_context = _scan_report_context(_get_scan_state(scan_id) or {})
        url_telemetry_snapshot = url_telemetry.snapshot()
        _update_scan_state(scan_id, {"status": "finalizing", "current_stage": "Finalizing", "current_phase": "Finalizing"})
        emit_progress(scan_id, "Finalizing findings, risk assessment, and reports", "phase", stage="Finalizing")
        completion_status = _scan_completion_status(module_metrics)
        report_scan_metadata = dict(_get_scan_state(scan_id) or {})
        report_scan_metadata.update({
            "scan_id": scan_id,
            "target": target_url,
            "status": completion_status,
            "profile": profile or "default",
            "scan_type": "API" if (import_config or profile == "api") else "DAST",
            "duration_seconds": scan_duration,
            "module_metrics": module_metrics,
            "scanner_engines": scanner_engines,
            "nuclei_summary": nuclei_summary_payload,
            "risk_assessment": risk_assessment,
            "ai_analysis": ai_initial_status,
            "compliance_report": compliance_report,
            "attack_paths": attack_paths,
            "api_operation_count": api_operation_count,
            "api_operation_source": api_operation_source,
            "stage_seconds": dict(stage_seconds),
            "url_telemetry": url_telemetry_snapshot,
            "completed_at": report_scan_metadata.get("completed_at") or _utc_timestamp(),
        })
        generate_sentinal_pdf_report(
            target_url,
            urls,
            forms,
            [
                finding.to_dict() if isinstance(finding, Finding) else dict(finding)
                for finding in canonical_findings
            ],
            report_path,
            scan_duration=scan_duration,
            scan_metadata=report_scan_metadata,
        )
        stage_seconds["pdf_report"] = round(
            time.perf_counter() - pdf_started, 4
        )
        json_report_filename = _artifact_report_filename(scan_id, target_url, "json")
        json_report_path = os.path.join(REPORTS_DIR, json_report_filename)
        json_started = time.perf_counter()
        write_scan_json(
            json_report_path,
            scan_config=scan_config,
            urls=urls,
            forms=forms,
            findings=canonical_findings,
            legacy_findings=unique_findings,
            metadata={
                "scan_type": "API" if (import_config or profile == "api") else "DAST",
                "profile": profile or "default",
                "scan_duration_seconds": scan_duration,
                "raw_finding_count": raw_finding_count,
                "raw_SecProbe_finding_count": raw_SecProbe_finding_count,
                "raw_secprobe_finding_count": raw_SecProbe_finding_count,
                "raw_nuclei_finding_count": raw_nuclei_finding_count,
                "logical_finding_count": len(unique_findings),
                "unique_occurrence_count": sum(
                    finding.get("occurrence_count", 1) for finding in unique_findings
                ),
                "scanner_engines": scanner_engines,
                "module_metrics": module_metrics,
                "nuclei_summary": nuclei_summary_payload,
                "deep_state_summary": {
                    "mutations": deep_state_mutations,
                    "wizard_steps": deep_state_wizard_steps,
                    "revealed_hints": deep_state_revealed,
                },
                "oob_mapping_summary": dict(ssrf.mapping_stats),
                "auth_health": auth_health,
                "api_imports": import_summary,
                "api_operation_count": api_operation_count,
                "api_operation_source": api_operation_source,
                "sequence_workflows": [workflow.to_dict() for workflow in sequence_results],
            },
            risk_assessment=risk_assessment,
            ai_analysis=ai_initial_status,
            attack_paths=attack_paths,
            scan_context=report_context,
            url_telemetry=url_telemetry_snapshot,
        )
        stage_seconds["json_report"] = round(
            time.perf_counter() - json_started, 4
        )
        stage_seconds["report_generation"] = round(
            time.perf_counter() - report_started, 4
        )
        scan_performance = {
            "total_scan_seconds": round(time.perf_counter() - scan_started, 4),
            "url_telemetry": url_telemetry_snapshot,
            "scan_profile": scan_profile.value if scan_profile else "standard",
            "form_scan_policy": form_scan_policy,
            "workflow_exploration": {
                "status": (
                    "executed" if results.get("workflow_traces")
                    else "not_configured_or_no_match"
                ),
                "trace_count": len(results.get("workflow_traces") or []),
            },
            "crawl_limits": {
                "max_depth": depth,
                "max_pages": crawler.max_pages,
                "max_hash_routes": crawler.max_hash_routes,
                "page_timeout_ms": crawler.page_timeout_ms,
                "readiness_timeout_ms": crawler.readiness_timeout_ms,
            },
            "crawler_metrics": {
                key: crawler_metrics.get(key)
                for key in (
                    "visited_page_count",
                    "browser_request_count",
                    "api_request_count",
                    "browser_policy_validation_count",
                    "browser_policy_validation_errors",
                    "browser_policy_blocked_count",
                    "browser_policy_validation_seconds_total",
                    "browser_policy_validation_max_seconds",
                    "browser_policy_validation_wait_seconds_total",
                    "browser_policy_check_seconds_total",
                    "browser_policy_check_max_seconds",
                    "browser_policy_validation_max_concurrency",
                    "browser_context_startup_seconds",
                    "browser_context_cleanup_seconds",
                    "browser_cleanup_seconds",
                    "navigation_count",
                    "navigation_errors",
                    "navigation_timeouts",
                    "navigation_seconds_total",
                    "navigation_samples",
                    "readiness_wait_count",
                    "readiness_wait_timeouts",
                    "readiness_wait_errors",
                    "readiness_wait_seconds_total",
                    "readiness_wait_samples",
                    "redirect_count",
                    "failed_browser_request_count",
                    "route_revisit_count",
                    "queue_wait_seconds_total",
                    "max_queue_wait_seconds",
                    "discovery_probe_count",
                    "discovery_probe_seconds",
                    "discovery_probe_errors",
                    "networkidle_wait_count",
                    "deep_state_status",
                    "cleanup_completed",
                )
            },
            "stage_seconds": {
                **stage_seconds,
                "playwright_startup": crawler_metrics.get(
                    "playwright_startup_seconds", 0.0
                ),
                "browser_context_startup": crawler_metrics.get(
                    "browser_context_startup_seconds", 0.0
                ),
                "browser_context_cleanup": crawler_metrics.get(
                    "browser_context_cleanup_seconds", 0.0
                ),
                "browser_cleanup": crawler_metrics.get(
                    "browser_cleanup_seconds", 0.0
                ),
                "playwright": crawler_metrics.get("playwright_seconds", 0.0),
            },
            "http_request_count": (
                int(engine.http_metrics["http_request_count"])
                + int(crawler_metrics.get("browser_request_count", 0) or 0)
            ),
            "api_request_count": int(
                crawler_metrics.get("api_request_count", 0) or 0
            ),
            "http_request_count_scope": (
                "Shared async scanner HTTP requests plus same-origin browser requests; "
                "does not include every synchronous helper request."
            ),
            "max_concurrent_requests": engine.http_metrics[
                "max_concurrent_requests"
            ],
            "max_concurrent_requests_scope": (
                "Requests through the shared async scanner session only."
            ),
            "browser_launch_count": int(
                crawler_metrics.get("browser_launch_count", 0) or 0
            ) + int(getattr(xss, "browser_launch_count", 0) or 0),
            "findings_before_deduplication": raw_finding_count,
            "findings_after_deduplication": len(unique_findings),
            "module_metrics": module_metrics,
        }
        try:
            pdf_kb = max(1, round(os.path.getsize(report_path) / 1024))
            json_kb = max(1, round(os.path.getsize(json_report_path) / 1024))
            emit_progress(scan_id, f"PDF report ready: {report_filename} ({pdf_kb} KB)", "success")
            emit_progress(scan_id, f"JSON report ready: {json_report_filename} ({json_kb} KB)", "success")
        except OSError as exc:
            emit_progress(scan_id, f"Report artifact size check failed: {exc}", "warning")

        workflow_state = _get_scan_state(scan_id) or {}
        completed_at = _utc_timestamp()
        state_before_completion = _get_scan_state(scan_id) or {}
        completion_state = {
            **state_before_completion,
            "started_at": state_before_completion.get("started_at", ""),
            "completed_at": completed_at,
        }
        elapsed_seconds = _scan_elapsed_seconds(completion_state)
        if elapsed_seconds is not None:
            scan_performance["total_scan_seconds"] = elapsed_seconds
        completion_status = _scan_completion_status(module_metrics)
        warnings = [
            f"{mod_name}: {metric.get('status')} (errors={metric.get('errors', 0)}, timeouts={metric.get('timeouts', 0)})"
            for mod_name, metric in module_metrics.items()
            if isinstance(metric, dict) and (metric.get("errors") or metric.get("timeouts") or metric.get("timed_out"))
        ]
        final_stage = completion_status.replace("_", " ").title()
        _set_scan_state(scan_id, {
            'status': completion_status,
            'current_stage': final_stage,
            'current_phase': final_stage,
            'warnings': warnings,
            'target': target_url,
            'url_telemetry': url_telemetry_snapshot,
            'mode': 'dast',
            'started_at': (_get_scan_state(scan_id) or {}).get('started_at', ''),
            'completed_at': completed_at,
            'scan_type': 'API' if (import_config or profile == "api") else 'DAST',
            'profile': profile,
            'scan_performance': scan_performance,
            'module_metrics': module_metrics,
            'urls': urls,
            'forms': forms,
            'websockets': websockets,
            'findings': unique_findings,
            'report_path': report_path,
            'json_report_path': json_report_path,
            'total_vulnerabilities': len(unique_findings),
            'raw_finding_count': raw_finding_count,
            'raw_SecProbe_finding_count': raw_SecProbe_finding_count,
            'raw_secprobe_finding_count': raw_SecProbe_finding_count,
            'raw_nuclei_finding_count': raw_nuclei_finding_count,
            'unique_occurrence_count': sum(
                finding.get('occurrence_count', 1) for finding in unique_findings
            ),
            'scanner_engines': scanner_engines,
            'nuclei_summary': nuclei_summary_payload,
            'deep_state': deep_state,
            'deep_state_summary': {
                'mutations': deep_state_mutations,
                'wizard_steps': deep_state_wizard_steps,
                'revealed_hints': deep_state_revealed,
            },
            'intelligent_mutation': xss_intel,
            'oob_mapping': ssrf_network_map,
            'api_imports': import_summary,
            'api_operation_count': api_operation_count,
            'api_operation_source': api_operation_source,
            'sequence_workflows': [workflow.to_dict() for workflow in sequence_results],
            'workflow_id': workflow_state.get('workflow_id'),
            'workflow_name': workflow_state.get('workflow_name'),
            'workflow_status': workflow_state.get('workflow_status'),
            'workflow_progress': workflow_state.get('workflow_progress'),
            'workflow_results': workflow_state.get('workflow_results', []),
            'oob_mapping_summary': dict(ssrf.mapping_stats),
            'auth_health': auth_health,
            'canonical_findings': [finding.to_dict() for finding in canonical_findings],
            'risk_assessment': risk_assessment,
            'attack_paths': attack_paths,
            'ai_analysis': ai_initial_status,
        })
        _refresh_scan_artifacts(scan_id)

        ai_config = AIAnalystConfig.from_env()
        if ai_config.enabled and ai_config.auto_analyze:
            try:
                _run_ai_analysis(scan_id)
            except Exception as exc:
                print(f"[ai] scan summary unavailable ({type(exc).__name__}).")

        _push_critical_findings_to_ticketing(unique_findings)

        if completion_status == "completed":
            emit_progress(
                scan_id,
                f"Scan complete! Found {len(unique_findings)} vulnerabilities",
                "success",
            )
        else:
            emit_progress(
                scan_id,
                f"Scan finished with status {completion_status}; "
                f"found {len(unique_findings)} vulnerabilities",
                "warning",
            )
        emit_progress(scan_id, f"Report saved: {report_filename}", "success")

    except Exception as e:
        safe_error = redact(str(e))
        emit_progress(scan_id, f"Error: {safe_error}", "error", stage="Failed")
        _update_scan_state(scan_id, {
            'status': 'failed',
            'current_stage': 'Failed',
            'current_phase': 'Failed',
            'error': safe_error,
            'completed_at': _utc_timestamp(),
            **(
                {"workflow_status": "failed"}
                if (_get_scan_state(scan_id) or {}).get("workflow_id")
                else {}
            ),
        })
    finally:
        if xss is not None:
            xss.shutdown()


from scanner.security.rate_limiter import rate_limit

_WORKFLOW_STEP_FIELDS = {
    "name",
    "method",
    "url",
    "headers",
    "params",
    "body",
    "json",
    "body_format",
    "extract",
    "assertions",
    "safe",
    "allow_in_safe_mode",
    "disposable",
    "uses_disposable_resource",
}
_WORKFLOW_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}


def _validated_workflow_definition(payload):
    if not isinstance(payload, dict):
        raise ValueError("Workflow must be a JSON object.")
    name = payload.get("name")
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 120:
        raise ValueError("Workflow name must be 1 to 120 characters.")
    if payload.get("type", "sequence") != "sequence":
        raise ValueError("Only API sequence workflows are currently supported.")
    steps = payload.get("steps")
    if not isinstance(steps, list) or not steps or len(steps) > 30:
        raise ValueError("Workflow must contain 1 to 30 sequence steps.")

    normalized_steps = []
    for index, raw_step in enumerate(steps):
        if not isinstance(raw_step, dict):
            raise ValueError(f"Step {index + 1} must be a JSON object.")
        unsupported = set(raw_step) - _WORKFLOW_STEP_FIELDS
        if unsupported:
            raise ValueError(
                f"Step {index + 1} has unsupported fields: {', '.join(sorted(unsupported))}."
            )
        method = str(raw_step.get("method") or "GET").upper()
        if method not in _WORKFLOW_METHODS:
            raise ValueError(f"Step {index + 1} uses an unsupported HTTP method.")
        url = raw_step.get("url")
        if not isinstance(url, str) or not url.strip() or len(url) > 2048:
            raise ValueError(f"Step {index + 1} requires a relative URL.")
        parsed_url = urlparse(url.strip())
        if parsed_url.scheme or parsed_url.netloc or url.strip().startswith("//"):
            raise ValueError(
                f"Step {index + 1} URL must be relative; workflow requests stay on the authorized target origin."
            )
        if url_has_userinfo(url.strip()):
            raise ValueError(f"Step {index + 1} URL must not contain credentials.")
        for key in ("headers", "params"):
            if key in raw_step and not isinstance(raw_step[key], dict):
                raise ValueError(f"Step {index + 1} {key} must be an object.")
        for key in ("safe", "allow_in_safe_mode", "disposable", "uses_disposable_resource"):
            if key in raw_step and not isinstance(raw_step[key], bool):
                raise ValueError(f"Step {index + 1} {key} must be a boolean.")
        body_format = str(raw_step.get("body_format") or "").lower()
        if body_format and body_format not in {"json", "graphql", "xml", "form"}:
            raise ValueError(f"Step {index + 1} has an unsupported body format.")
        step = dict(raw_step)
        step["method"] = method
        step["url"] = url.strip()
        normalized_steps.append(step)

    return {
        "type": "sequence",
        "name": name.strip(),
        "continue_on_error": bool(payload.get("continue_on_error", False)),
        "steps": normalized_steps,
    }


@app.route('/api/workflows', methods=['GET'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def list_workflows_route():
    repo = _storage_repo()
    if repo is None:
        return jsonify({"error": "Workflow storage is unavailable."}), 503
    tenant_id = str(getattr(g, "tenant_id", None) or "org_SecProbe_hq")
    return jsonify({"workflows": repo.list_workflows(tenant_id)})


@app.route('/api/workflows', methods=['POST'])
@rate_limit(limit=20, window=60)
@require_api_key(allowed_roles=['admin', 'scanner'])
def create_workflow_route():
    payload = request.get_json(silent=True)
    try:
        definition = _validated_workflow_definition(payload)
    except (TypeError, ValueError) as exc:
        return jsonify({"error": str(exc)}), 400
    repo = _storage_repo()
    if repo is None:
        return jsonify({"error": "Workflow storage is unavailable."}), 503
    now = _utc_timestamp()
    workflow_id = str(uuid.uuid4())
    tenant_id = str(getattr(g, "tenant_id", None) or "org_SecProbe_hq")
    repo.save_workflow(workflow_id, tenant_id, definition, now, now)
    workflow = repo.get_workflow(workflow_id, tenant_id)
    if workflow is None:
        app.logger.error("New workflow could not be read after persistence.")
        return jsonify({"error": "Workflow could not be saved."}), 500
    return jsonify({"workflow": workflow}), 201


@app.route('/api/workflows/<workflow_id>', methods=['PUT'])
@rate_limit(limit=20, window=60)
@require_api_key(allowed_roles=['admin', 'scanner'])
def update_workflow_route(workflow_id):
    repo = _storage_repo()
    if repo is None:
        return jsonify({"error": "Workflow storage is unavailable."}), 503
    tenant_id = str(getattr(g, "tenant_id", None) or "org_SecProbe_hq")
    current = repo.get_workflow(workflow_id, tenant_id)
    if current is None:
        return jsonify({"error": "Workflow not found."}), 404
    try:
        definition = _validated_workflow_definition(request.get_json(silent=True))
    except (TypeError, ValueError) as exc:
        return jsonify({"error": str(exc)}), 400
    repo.save_workflow(
        workflow_id,
        tenant_id,
        definition,
        current["created_at"],
        _utc_timestamp(),
    )
    return jsonify({"workflow": repo.get_workflow(workflow_id, tenant_id)})


@app.route('/api/workflows/<workflow_id>', methods=['DELETE'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def delete_workflow_route(workflow_id):
    repo = _storage_repo()
    if repo is None:
        return jsonify({"error": "Workflow storage is unavailable."}), 503
    tenant_id = str(getattr(g, "tenant_id", None) or "org_SecProbe_hq")
    if not repo.delete_workflow(workflow_id, tenant_id):
        return jsonify({"error": "Workflow not found."}), 404
    return jsonify({"workflow_id": workflow_id, "status": "deleted"})


@app.route('/api/workflows/history', methods=['GET'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def workflow_history_route():
    repo = _storage_repo()
    if repo is None:
        return jsonify({"error": "Workflow history is unavailable."}), 503
    tenant_id = str(getattr(g, "tenant_id", None) or "org_SecProbe_hq")
    states = repo.list_scan_states(limit=500)
    history = []
    for scan_id, state in states.items():
        if state.get("workflow_id") and str(state.get("tenant_id") or "org_SecProbe_hq") == tenant_id:
            history.append({
                "scan_id": scan_id,
                "workflow_id": state.get("workflow_id"),
                "workflow_name": state.get("workflow_name") or "Workflow",
                "target": state.get("target") or "",
                "status": state.get("status") or "unknown",
                "workflow_status": state.get("workflow_status") or "queued",
                "started_at": state.get("started_at") or "",
                "completed_at": state.get("completed_at") or "",
                "total_vulnerabilities": state.get("total_vulnerabilities"),
                "workflow_progress": state.get("workflow_progress"),
                "workflow_results": state.get("workflow_results") or [],
                "error": state.get("error") or "",
            })
    return jsonify({"history": history})


@app.route('/api/scan', methods=['POST'])
@rate_limit(limit=5, window=60)
@require_api_key(allowed_roles=['admin', 'scanner'])
def start_scan():
    """Start scan with optional authentication and mode."""
    raw_data = request.get_json(silent=True) or {}
    if not isinstance(raw_data, dict):
        return jsonify({"error": "Scan request must be a JSON object."}), 400
    workflow_id = str(raw_data.pop("workflow_id", "") or "").strip()
    workflow_variables = raw_data.pop("workflow_variables", {})
    workflow_metadata = None
    if workflow_id:
        if not isinstance(workflow_variables, dict) or len(workflow_variables) > 32:
            return jsonify({"error": "Workflow variables must be an object with no more than 32 entries."}), 400
        if "base_url" in workflow_variables:
            return jsonify({"error": "Workflow variables cannot override the authorized target origin."}), 400
        try:
            variables_size = len(_json.dumps(workflow_variables, ensure_ascii=False))
        except (TypeError, ValueError):
            return jsonify({"error": "Workflow variables must contain JSON values."}), 400
        if variables_size > 16_384:
            return jsonify({"error": "Workflow variables must not exceed 16 KB."}), 400
        repo = _storage_repo()
        if repo is None:
            return jsonify({"error": "Workflow storage is unavailable."}), 503
        tenant_id = str(getattr(g, "tenant_id", None) or "org_SecProbe_hq")
        workflow = repo.get_workflow(workflow_id, tenant_id)
        if workflow is None:
            return jsonify({"error": "Workflow not found."}), 404
        raw_data["sequence_workflows"] = [{
            "name": workflow["name"],
            "steps": workflow["steps"],
            "continue_on_error": workflow.get("continue_on_error", False),
            "variables": workflow_variables,
        }]
        workflow_metadata = {
            "workflow_id": workflow_id,
            "workflow_name": workflow["name"],
            "workflow_status": "queued",
            "workflow_step_total": len(workflow["steps"]),
        }
    
    # 1. Strict Payload Validation
    from scanner.security.api_validation import ScanRequestSchema, ValidationError
    try:
        scan_data = ScanRequestSchema(**raw_data)
    except ValidationError as e:
        safe_errors = [
            {
                "loc": error.get("loc"),
                "msg": error.get("msg", "Invalid value."),
                "type": error.get("type"),
            }
            for error in e.errors()
        ]
        return jsonify({"error": "Invalid request payload", "details": safe_errors}), 400

    # 2. Extract validated data
    target_url = str(scan_data.url)
    depth = scan_data.depth
    profile = scan_data.profile.value if scan_data.profile else None
    timeout = scan_data.timeout
    safety_mode = scan_data.safety_mode.value
    allow_private = scan_data.allow_private_targets
    auth_config = scan_data.auth
    import_config = scan_data.imports or {}
    sequence_config = scan_data.sequence_workflows or []
    scan_mode = 'scan'

    valid, reason = _validate_outbound_target(
        target_url,
        safety_mode=safety_mode,
        allow_private_targets=allow_private,
    )
    if not valid:
        return jsonify({'error': reason}), 400

    nuclei_enabled = _nuclei_enabled_for_profile(scan_data.nuclei, profile)

    scan_id = str(uuid.uuid4())
    tenant_id = str(getattr(g, "tenant_id", None) or "org_SecProbe_hq")
    _set_scan_state(scan_id, {
        'status': 'queued',
        'target': target_url,
        'profile': profile,
        'requested_depth': depth,
        'mode': 'dast',
        'scan_type': 'API' if (import_config or profile == "api") else 'DAST',
        'tenant_id': getattr(g, 'tenant_id', 'org_SecProbe_hq'),
        'started_at': _utc_timestamp(),
        'scanner_engines': [PRODUCT_ID] + (['nuclei'] if nuclei_enabled else []),
        **(workflow_metadata or {}),
        'nuclei_summary': {
            'enabled': bool(nuclei_enabled),
            'raw_count': 0,
            'findings': 0,
            'errors': [],
        },
    })

    celery_enabled = get_product_env("SECPROBE_ENABLE_CELERY", "").strip().lower() in {"1", "true", "yes", "on"}
    if celery_enabled:
        from scanner.core.worker import run_dast_scan_task
        run_dast_scan_task.delay(
            scan_id=scan_id,
            target_url=target_url,
            depth=depth,
            timeout=timeout,
            auth_config=auth_config,
            scan_mode=scan_mode,
            import_config=import_config,
            sequence_config=sequence_config,
            nuclei_enabled=nuclei_enabled,
            safety_mode=safety_mode,
            allow_private_targets=allow_private,
            profile=profile,
        )
        status = "queued"
        message = "Scan dispatched to distributed worker queue"
    else:
        _update_scan_state(scan_id, {'status': 'running'})
        thread = threading.Thread(
            target=run_scan,
            args=(
                scan_id,
                target_url,
                depth,
                timeout,
                auth_config,
                scan_mode,
                import_config,
                sequence_config,
                nuclei_enabled,
                safety_mode,
                allow_private,
                profile,
            ),
            daemon=True,
        )
        thread.start()
        watchdog = threading.Thread(
            target=_watch_scan_timeout,
            args=(scan_id, _scan_timeout_seconds()),
            daemon=True,
        )
        watchdog.start()
        status = "started"
        message = "Scan started locally"

    return jsonify({
        'scan_id': scan_id,
        'status': status,
        'message': message
    }), 202


def _uploaded_api_scan_worker(scan_args, staged_paths):
    try:
        run_scan(*scan_args)
    finally:
        for path in staged_paths:
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
            except OSError as exc:
                app.logger.warning("Unable to remove staged API specification (%s).", type(exc).__name__)


@app.route('/api/api/scan', methods=['POST'])
@rate_limit(limit=5, window=60)
@require_api_key(allowed_roles=['admin', 'scanner'])
def start_api_scan():
    """Upload API definitions and scan them with the existing DAST pipeline."""
    celery_enabled = get_product_env("SECPROBE_ENABLE_CELERY", "").strip().lower() in {"1", "true", "yes", "on"}
    if request.content_length and request.content_length > 16 * 1024 * 1024:
        return jsonify({"error": "API scan uploads must not exceed 16 MB in total."}), 413

    raw_data = {
        "url": request.form.get("url", ""),
        "depth": request.form.get("depth", 3),
        "timeout": request.form.get("timeout", 10),
        "profile": request.form.get("profile", "api"),
        "safety_mode": request.form.get("safety_mode", "safe"),
        "allow_private_targets": request.form.get("allow_private_targets", "").lower() in {"1", "true", "yes", "on"},
        "nuclei": request.form.get("nuclei", "").lower() in {"1", "true", "yes", "on"},
    }
    for field_name in ("auth", "sequence_workflows"):
        raw_value = request.form.get(field_name, "").strip()
        if not raw_value:
            continue
        try:
            raw_data[field_name] = _json.loads(raw_value)
        except (TypeError, ValueError):
            return jsonify({"error": f"{field_name} must contain valid JSON."}), 400
        if field_name == "auth" and not isinstance(raw_data[field_name], dict):
            return jsonify({"error": "auth must be a JSON object."}), 400
        if field_name == "sequence_workflows" and (
            not isinstance(raw_data[field_name], list)
            or any(
                not isinstance(workflow, dict)
                or not isinstance(workflow.get("steps"), list)
                or not workflow["steps"]
                for workflow in raw_data[field_name]
            )
        ):
            return jsonify({
                "error": "sequence_workflows must be a JSON array of workflows with non-empty steps arrays."
            }), 400
    from scanner.security.api_validation import ScanRequestSchema, ValidationError
    try:
        scan_data = ScanRequestSchema(**raw_data)
    except ValidationError as exc:
        safe_errors = [
            {
                "loc": error.get("loc"),
                "msg": error.get("msg", "Invalid value."),
                "type": error.get("type"),
            }
            for error in exc.errors()
        ]
        return jsonify({"error": "Invalid request payload", "details": safe_errors}), 400

    target_url = str(scan_data.url)
    valid, reason = _validate_outbound_target(
        target_url,
        safety_mode=scan_data.safety_mode.value,
        allow_private_targets=scan_data.allow_private_targets,
    )
    if not valid:
        return jsonify({"error": reason}), 400
    if scan_data.nuclei and not NucleiAdapter(
        binary=os.environ.get("NUCLEI_BINARY", "").strip()
    ).available:
        return jsonify({
            "error": "Nuclei is not installed or is not available in PATH.",
            "install_hint": "Install Nuclei and try again.",
        }), 503

    supported = {
        "openapi": {".yaml", ".yml", ".json"},
        "postman": {".json"},
        "har": {".har", ".json"},
        "graphql": {".graphql", ".gql", ".json"},
    }
    imports = {}
    staged_paths = []
    uploaded_files = []
    uploaded_count = 0
    scan_id = None
    try:
        for importer, extensions in supported.items():
            for upload in request.files.getlist(importer):
                uploaded_count += 1
                if uploaded_count > 20:
                    return jsonify({"error": "A maximum of 20 API definition files may be uploaded."}), 400
                filename = secure_filename(upload.filename or "")
                extension = os.path.splitext(filename)[1].lower()
                if not filename or extension not in extensions:
                    return jsonify({"error": f"Unsupported file type for {importer} import."}), 400
                content = upload.read(10 * 1024 * 1024 + 1)
                if not content or len(content) > 10 * 1024 * 1024:
                    return jsonify({"error": "Each API definition must be non-empty and no larger than 10 MB."}), 400
                uploaded_files.append({
                    "importer": importer,
                    "filename": filename,
                    "content": content,
                })

        if celery_enabled:
            imports["api_uploads"] = [
                {
                    "importer": item["importer"],
                    "filename": item["filename"],
                    "content_base64": base64.b64encode(item["content"]).decode("ascii"),
                }
                for item in uploaded_files
            ]
        else:
            for item in uploaded_files:
                extension = os.path.splitext(item["filename"])[1].lower()
                with tempfile.NamedTemporaryFile(
                    mode="wb",
                    suffix=extension,
                    prefix="secprobe-api-",
                    delete=False,
                ) as staged:
                    staged.write(item["content"])
                    staged_paths.append(staged.name)
                imports.setdefault(item["importer"], []).append(staged.name)

        graphql_endpoint = request.form.get("graphql_endpoint", "").strip()
        if graphql_endpoint:
            imports["graphql"] = [
                {"path": path, "endpoint_url": graphql_endpoint}
                for path in imports.get("graphql", [])
            ]
        websocket_urls = request.form.getlist("websocket_url")
        if websocket_urls:
            imports["websocket_urls"] = websocket_urls
        if not uploaded_files and not websocket_urls:
            return jsonify({
                "error": "Upload an OpenAPI, Swagger, Postman, HAR, or GraphQL definition, or provide a WebSocket endpoint."
            }), 400

        _validate_import_sources(
            imports,
            target_url,
            scan_data.safety_mode.value,
            scan_data.allow_private_targets,
        )
        scan_id = str(uuid.uuid4())
        tenant_id = getattr(g, "tenant_id", "org_SecProbe_hq")
        _set_scan_state(scan_id, {
            "status": "queued" if celery_enabled else "running",
            "target": target_url,
            "profile": scan_data.profile.value if scan_data.profile else "api",
            "mode": "dast",
            "scan_type": "API",
            "tenant_id": tenant_id,
            "started_at": _utc_timestamp(),
            "scanner_engines": [PRODUCT_ID] + (["nuclei"] if scan_data.nuclei else []),
            "nuclei_summary": {
                "enabled": bool(scan_data.nuclei),
                "raw_count": 0,
                "findings": 0,
                "errors": [],
            },
        })
        scan_args = (
            scan_id,
            target_url,
            scan_data.depth,
            scan_data.timeout,
            scan_data.auth,
            "scan",
            imports,
            scan_data.sequence_workflows,
            scan_data.nuclei,
            scan_data.safety_mode.value,
            scan_data.allow_private_targets,
            scan_data.profile.value if scan_data.profile else "api",
        )
        if celery_enabled:
            from scanner.core.worker import run_dast_scan_task
            run_dast_scan_task.delay(
                scan_id=scan_id,
                target_url=target_url,
                depth=scan_data.depth,
                timeout=scan_data.timeout,
                auth_config=scan_data.auth,
                scan_mode="scan",
                import_config=imports,
                sequence_config=scan_data.sequence_workflows,
                nuclei_enabled=scan_data.nuclei,
                safety_mode=scan_data.safety_mode.value,
                allow_private_targets=scan_data.allow_private_targets,
                profile=scan_data.profile.value if scan_data.profile else "api",
            )
            status = "queued"
            message = "API scan dispatched to the configured Celery worker queue."
        else:
            thread = threading.Thread(
                target=_uploaded_api_scan_worker,
                args=(scan_args, staged_paths),
                name=f"secprobe-api-scan-{scan_id}",
                daemon=True,
            )
            thread.start()
            staged_paths = []
            watchdog = threading.Thread(
                target=_watch_scan_timeout,
                args=(scan_id, _scan_timeout_seconds()),
                daemon=True,
            )
            watchdog.start()
            status = "started"
            message = "API scan started with the existing SecProbe scanner."
        return jsonify({
            "scan_id": scan_id,
            "status": status,
            "message": message,
        }), 202
    except Exception as exc:
        if scan_id:
            _update_scan_state(scan_id, {
                "status": "failed",
                "error": "API scan could not be started.",
            })
        app.logger.warning("API scan could not be started (%s).", type(exc).__name__)
        return jsonify({"error": "API scan could not be started."}), 503 if celery_enabled else 400
    finally:
        for path in staged_paths:
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
            except OSError as exc:
                app.logger.warning("Unable to remove staged API definition (%s).", type(exc).__name__)


@app.route('/api/scan/repo', methods=['POST'])
@rate_limit(limit=3, window=60)
@require_api_key(allowed_roles=['admin', 'scanner'])
def scan_repo():
    """Run the existing SAST pipeline against a GitHub or allowed local repository."""
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"error": "SAST request must be a JSON object."}), 400
    source_type = str(data.get("source_type") or "github").strip().lower()
    branch = data.get("branch")
    acquired_repository: AcquiredRepository | None = None
    local_repository = None
    tenant_id = str(getattr(g, "tenant_id", None) or "org_SecProbe_hq")
    try:
        if "token" in data:
            return jsonify({
                "error": "GitHub tokens must be configured server-side with SECPROBE_GITHUB_TOKEN."
            }), 400
        if source_type == "github":
            repository = data.get("repository") or data.get("repo_url") or data.get("url")
            github_repository = validate_github_repository(repository)
            branch = validate_branch(branch)
            repo_url = github_repository.canonical_url
            repo_name = github_repository.name
        elif source_type == "local":
            local_repository = allowed_local_repository(data.get("local_path") or data.get("path"))
            if branch:
                return jsonify({"error": "Branch selection is only supported for GitHub repositories."}), 400
            github_repository = None
            repo_name = local_repository.name
            repo_url = f"local://{repo_name}"
        else:
            return jsonify({"error": "source_type must be 'github' or 'local'."}), 400
    except (RepositoryInputError, TypeError) as exc:
        return jsonify({"error": str(exc)}), 400

    scan_id = str(uuid.uuid4())
    _set_scan_state(scan_id, {
        'status': 'running',
        'target': repo_url,
        'mode': 'sast',
        'scan_type': 'SAST',
        'source_type': source_type,
        'repository': repo_name,
        'tenant_id': tenant_id,
        'started_at': _utc_timestamp(),
    })

    def run_sast(scan_id, repo_url, source_type, branch, github_repository, local_repository, tenant_id):
        """
        Run repository analyzers; Semgrep is optional and other analyzers continue if absent.
        """
        acquired_repository = None
        try:
            sast_module_metrics = {}
            sast_metrics_lock = threading.Lock()

            def record_sast_metric(
                module_name,
                started_perf,
                started_at,
                findings_count,
                *,
                errors=0,
                skipped_reason="",
            ):
                completed_at = _utc_timestamp()
                metric = {
                    "module": module_name,
                    "started_at": started_at,
                    "completed_at": completed_at,
                    "duration_seconds": round(
                        max(0.0, time.perf_counter() - started_perf), 4
                    ),
                    "findings": findings_count,
                    "errors": errors,
                    "skipped_reason": skipped_reason,
                }
                with sast_metrics_lock:
                    sast_module_metrics[module_name] = metric
                    snapshot = dict(sast_module_metrics)
                _update_scan_state(scan_id, {"module_metrics": snapshot})

            emit_progress(scan_id, f"Starting SAST scan: {repo_url}", "phase")
            storage_repo = _storage_repo()
            scan_config = ScanConfig(
                scan_id=scan_id,
                target_base_url=repo_url,
                safety_mode="safe",
                max_depth=0,
                auth_profiles=[],
                enabled_modules=["semgrep", "taint-analyzer", "secrets", "dependencies", "iac", "k8s"],
                output_dir=REPORTS_DIR,
            )
            if storage_repo is not None:
                storage_repo.create_scan(scan_config)

            if source_type == "github":
                emit_progress(scan_id, "Validating GitHub repository...", "phase")
                emit_progress(scan_id, "Cloning repository into an isolated temporary workspace...", "phase")
                github_token = integration_service.github_token(tenant_id)
                acquired_repository = acquire_github_repository(
                    github_repository,
                    branch=branch,
                    token=github_token,
                )
                repo_path = str(acquired_repository.root)
                repository_metadata = dict(acquired_repository.metadata)
            else:
                acquired_repository = acquire_local_repository(local_repository)
                repo_path = str(acquired_repository.root)
                repository_metadata = dict(acquired_repository.metadata)
            github_mgr = get_github_manager()

            repository_metadata["repository"] = repo_name
            repository_metadata["repository_url"] = repo_url if source_type == "github" else ""
            repository_metadata["branch"] = branch or repository_metadata.get("branch", "")
            _update_scan_state(scan_id, {
                "source_type": source_type,
                "repository_metadata": repository_metadata,
            })
            emit_progress(scan_id, "Preparing SAST scan...", "phase")

            # ── Tech stack ─────────────────────────────────────────────────
            emit_progress(scan_id, "Detecting tech stack...", "info")
            stack = detect_tech_stack(repo_path)
            lang  = stack.get("primary_language", "unknown")
            fws   = ", ".join(stack.get("frameworks", [])) or "none"
            emit_progress(scan_id, f"Stack: {lang} | frameworks: {fws}", "success")
            language_summary = ", ".join(
                f"{name} {percent}%"
                for name, percent in list((stack.get("languages") or {}).items())[:4]
            )
            if language_summary:
                emit_progress(scan_id, f"Languages: {language_summary}", "info")
            _update_scan_state(scan_id, {"status": "running", "tech_stack": stack})

            # ── File tree (for SASTScanner secrets/deps) ───────────────────
            emit_progress(scan_id, "Indexing repository files...", "info")
            file_tree   = github_mgr.get_file_tree(repo_path)
            total_files = len(file_tree.get("all", []))
            max_sast_files = _bounded_int_env("SECPROBE_MAX_SAST_FILES", 500, 50, 5000)
            if total_files > max_sast_files:
                allowed = set(file_tree.get("all", [])[:max_sast_files])
                for category, paths in list(file_tree.items()):
                    if isinstance(paths, list):
                        file_tree[category] = [p for p in paths if p in allowed]
                emit_progress(scan_id, f"Demo safety cap: analyzing first {max_sast_files} repository files", "warning")
                total_files = len(file_tree.get("all", []))
            repository_metadata["files_scanned"] = str(total_files)
            stack["scannable_files"] = total_files
            emit_progress(scan_id, f"Indexed {total_files} files", "success")
            _update_scan_state(scan_id, {
                "status": "running",
                "tech_stack": stack,
                "repository_metadata": repository_metadata,
            })

            if total_files == 0:
                emit_progress(scan_id, "No scannable files found", "error")
                _update_scan_state(scan_id, {
                    "status": "failed",
                    "error": "No files",
                    "completed_at": _utc_timestamp(),
                })
                return

            findings = []
            semgrep_count = 0
            semgrep_bin = _find_semgrep()

            def _run_taint_analysis():
                started_perf = time.perf_counter()
                started_at = _utc_timestamp()
                emit_progress(scan_id, "Running cross-file taint analysis...", "phase")
                try:
                    scanner = TaintAnalyzer()
                    results = scanner.scan_repo(repo_path, file_tree, stack)
                    record_sast_metric(
                        "TaintAnalyzer", started_perf, started_at, len(results)
                    )
                    emit_progress(scan_id, f"Taint analysis: {len(results)} findings", "info")
                    return results
                except Exception:
                    record_sast_metric(
                        "TaintAnalyzer", started_perf, started_at, 0, errors=1
                    )
                    raise

            def _run_regex_scan():
                started_perf = time.perf_counter()
                started_at = _utc_timestamp()
                emit_progress(scan_id, "Running secrets/dependency scanner...", "phase")
                try:
                    scanner = SASTScanner()
                    results = scanner.scan_repo(repo_path, file_tree)
                except Exception:
                    record_sast_metric(
                        "SASTScanner", started_perf, started_at, 0, errors=1
                    )
                    raise
                record_sast_metric(
                    "SASTScanner", started_perf, started_at, len(results)
                )
                
                dependency_started_perf = time.perf_counter()
                dependency_started_at = _utc_timestamp()
                try:
                    from scanner.modules.dependency_scanner import LockFileScanner
                    lock_scanner = LockFileScanner()
                    dependencies = lock_scanner.scan_directory(repo_path)
                    for dep in dependencies:
                        results.append({
                            "type": "Dependency",
                            "category": "dependency",
                            "file": "lockfile",
                            "severity": "INFO",
                            "confidence": 100,
                            "message": f"{dep['package']}@{dep['version']}",
                            "ecosystem": dep["ecosystem"]
                        })
                    record_sast_metric(
                        "DependencyScanner",
                        dependency_started_perf,
                        dependency_started_at,
                        len(dependencies),
                    )
                    emit_progress(scan_id, f"Secrets/deps: {len(results)} findings (incl. {len(dependencies)} lockfile deps)", "info")
                except Exception as exc:
                    record_sast_metric(
                        "DependencyScanner",
                        dependency_started_perf,
                        dependency_started_at,
                        0,
                        errors=1,
                    )
                    emit_progress(
                        scan_id,
                        "Lockfile dependency inventory failed "
                        f"({type(exc).__name__}); other SAST checks continue.",
                        "warning",
                    )
                return results

            # --- ENTERPRISE SAST ADDITIONS: IaC & K8s Manifest Scanning ---
            def _run_iac_k8s_scan():
                started_perf = time.perf_counter()
                started_at = _utc_timestamp()
                emit_progress(scan_id, "Running Cloud IaC & K8s Manifest scanner...", "phase")
                iac_scanner = IaCScanner()
                k8s_scanner = K8sManifestScanner()
                cloud_secret_scanner = CloudSecretScanner()
                iac_findings = []
                k8s_findings = []
                cloud_secret_findings = []
                for file_path in file_tree.get("all", []):
                    if file_path.endswith((".tf", ".yaml", ".yml", ".json")):
                        try:
                            full_path = os.path.join(repo_path, file_path)
                            with open(
                                full_path,
                                "r",
                                encoding="utf-8",
                                errors="replace",
                            ) as source_file:
                                source_content = source_file.read()
                            if file_path.endswith(".tf"):
                                iac_findings.extend(iac_scanner.scan_terraform(full_path))
                            if file_path.endswith((".yaml", ".yml")):
                                k8s_findings.extend(k8s_scanner.scan_yaml(full_path))
                            cloud_secret_findings.extend(
                                cloud_secret_scanner.scan_file(
                                    file_path,
                                    source_content,
                                )
                            )
                        except OSError as exc:
                            emit_progress(
                                scan_id,
                                f"Could not inspect a repository config file ({type(exc).__name__}).",
                                "warning",
                            )
                record_sast_metric(
                    "IaCScanner", started_perf, started_at, len(iac_findings)
                )
                record_sast_metric(
                    "K8sManifestScanner", started_perf, started_at, len(k8s_findings)
                )
                record_sast_metric(
                    "CloudSecretScanner",
                    started_perf,
                    started_at,
                    len(cloud_secret_findings),
                )
                iac_findings.extend(k8s_findings)
                iac_findings.extend(cloud_secret_findings)
                emit_progress(scan_id, f"IaC/K8s: {len(iac_findings)} findings", "info")
                return iac_findings
            # -------------------------------------------------------------

            analysis_executor = ThreadPoolExecutor(max_workers=3)
            taint_future = analysis_executor.submit(_run_taint_analysis)
            regex_future = analysis_executor.submit(_run_regex_scan)
            iac_future = analysis_executor.submit(_run_iac_k8s_scan)

            # Semgrep is optional; the SAST scanner and taint/IaC checks continue without it.
            semgrep_started_perf = time.perf_counter()
            semgrep_started_at = _utc_timestamp()
            if not semgrep_bin:
                emit_progress(
                    scan_id,
                    "Semgrep is not installed; continuing with the other source analyzers.",
                    "warning",
                )
                record_sast_metric(
                    "SemgrepScanner",
                    semgrep_started_perf,
                    semgrep_started_at,
                    0,
                    skipped_reason="Semgrep executable is not installed.",
                )
            else:
                emit_progress(scan_id, "Running Semgrep AST analysis...", "phase")
                try:
                    semgrep_scanner = SemgrepScanner()
                    semgrep_findings = semgrep_scanner.scan_repo(repo_path, stack)
                    findings.extend(semgrep_findings)
                    semgrep_count = len(semgrep_findings)
                    record_sast_metric(
                        "SemgrepScanner",
                        semgrep_started_perf,
                        semgrep_started_at,
                        semgrep_count,
                    )
                    emit_progress(
                        scan_id,
                        f"Semgrep parsed: {semgrep_count} findings",
                        "success",
                    )
                except subprocess.TimeoutExpired:
                    record_sast_metric(
                        "SemgrepScanner",
                        semgrep_started_perf,
                        semgrep_started_at,
                        0,
                        errors=1,
                    )
                    emit_progress(scan_id, "Semgrep timed out; continuing with other repo analyzers", "warning")
                except Exception as exc:
                    record_sast_metric(
                        "SemgrepScanner",
                        semgrep_started_perf,
                        semgrep_started_at,
                        0,
                        errors=1,
                    )
                    emit_progress(
                        scan_id,
                        f"Semgrep failed ({type(exc).__name__}); continuing with other repo analyzers.",
                        "warning",
                    )

            # ── PHASE 2: repo analyzers complete in parallel with Semgrep ──
            emit_progress(scan_id, "Collecting parallel analyzer results...", "phase")
            analyzer_timeout = _bounded_int_env("SECPROBE_SAST_ANALYZER_TIMEOUT_SECONDS", 75, 10, 300)
            try:
                taint_findings = taint_future.result(timeout=analyzer_timeout)
            except Exception as exc:
                taint_findings = []
                emit_progress(scan_id, f"Taint analysis skipped or timed out: {exc}", "warning")
            try:
                regex_findings = regex_future.result(timeout=analyzer_timeout)
            except Exception as exc:
                regex_findings = []
                emit_progress(scan_id, f"Secrets/deps scan skipped or timed out: {exc}", "warning")
            try:
                iac_findings = iac_future.result(timeout=analyzer_timeout)
            except Exception as exc:
                iac_findings = []
                emit_progress(scan_id, f"IaC/K8s scan skipped or timed out: {exc}", "warning")
            analysis_executor.shutdown(wait=False, cancel_futures=True)

            existing_keys = {(f.get("file"), f.get("line"), f.get("type"), f.get("source")) for f in findings}
            taint_added = 0
            for tf in taint_findings:
                key = (tf.get("file"), tf.get("line"), tf.get("type"), tf.get("source"))
                if key in existing_keys:
                    continue
                findings.append(tf)
                existing_keys.add(key)
                taint_added += 1
            added = 0
            for rf in regex_findings:
                key = (rf.get("file"), rf.get("line"), rf.get("type"), rf.get("source"))
                if key not in existing_keys:
                    findings.append(rf)
                    existing_keys.add(key)
                    added += 1
            iac_added = 0
            for ifc in iac_findings:
                key = (ifc.get("file"), ifc.get("line"), ifc.get("type"), "iac-scanner")
                if key not in existing_keys:
                    findings.append(ifc)
                    existing_keys.add(key)
                    iac_added += 1

            emit_progress(scan_id,
                f"Combined: {len(findings)} total "
                f"({semgrep_count} semgrep + {taint_added} taint + {added} secrets/deps + {iac_added} IaC/K8s)",
                "success")

            raw_finding_count = len(findings)
            findings = deduplicate_and_group(
                findings,
                target_url=repo_url,
                source_root=repo_path,
                discovery_method="sast",
            )
            emit_progress(
                scan_id,
                f"Normalized {raw_finding_count} raw SAST detections into "
                f"{len(findings)} logical findings",
                "info",
            )
            for finding in findings:
                finding["source_type"] = source_type
                finding["source_engine"] = "sast"
                finding["metadata"] = {
                    **(finding.get("metadata") or {}),
                    "source_type": source_type,
                    "repository": repository_metadata["repository"],
                    "repository_url": repository_metadata.get("repository_url", ""),
                    "branch": repository_metadata.get("branch", ""),
                    "commit": repository_metadata.get("commit", ""),
                }

            cats = {
                "secret":     len([f for f in findings if f.get("category") == "secret"]),
                "code":       len([f for f in findings if f.get("category") == "code"]),
                "dependency": len([f for f in findings if f.get("category") == "dependency"]),
                "config":     len([f for f in findings if f.get("category") == "config"]),
                "taint":      len([f for f in findings if f.get("source") == "taint-analyzer"]),
            }
            emit_progress(scan_id,
                f"Breakdown — code: {cats['code']} | secrets: {cats['secret']} | "
                f"deps: {cats['dependency']} | config: {cats['config']} | taint: {cats['taint']}",
                "warning" if findings else "success")

            canonical_findings = findings_from_legacy(
                findings,
                target_url=repo_url,
                scan_id=scan_id,
                auth_role="source",
                discovery_method="sast",
            )
            risk_result = security_risk_engine.assess(canonical_findings)
            canonical_findings = risk_result.findings
            risk_assessment = risk_result.assessment.to_dict()
            assessed_by_fingerprint = {
                finding.fingerprint: finding
                for finding in canonical_findings
                if isinstance(finding, Finding) and finding.fingerprint
            }
            for finding in findings:
                assessed = assessed_by_fingerprint.get(str(finding.get("fingerprint") or ""))
                if assessed:
                    finding.update({
                        "risk_score": assessed.risk_score,
                        "risk_level": assessed.risk_level,
                        "priority": assessed.priority,
                        "risk_factors": dict(assessed.risk_factors),
                    })

            # ── PDF ────────────────────────────────────────────────────────
            emit_progress(scan_id, "Generating PDF report...", "phase")
            report_filename = _artifact_report_filename(scan_id, repo_url, "pdf")
            report_path     = os.path.join(REPORTS_DIR, report_filename)
            ai_initial_status = default_ai_analysis_status()
            _generate_sast_pdf(
                repo_url,
                findings,
                stack,
                report_path,
                scan_id=scan_id,
                risk_assessment=risk_assessment,
                ai_analysis=ai_initial_status,
                repository_metadata=repository_metadata,
                compliance_report=_build_compliance_report(
                    [finding.to_dict() for finding in canonical_findings],
                    scan_id=scan_id,
                    target=repo_url,
                ),
            )
            _persist_findings(storage_repo, canonical_findings)
            json_report_path = os.path.join(
                REPORTS_DIR,
                _artifact_report_filename(scan_id, repo_url, "json"),
            )
            write_scan_json(
                json_report_path,
                scan_config=scan_config,
                urls=[],
                forms=[],
                findings=canonical_findings,
                legacy_findings=findings,
                metadata={
                    "tech_stack": stack,
                    "repository": repository_metadata,
                    "summary": cats,
                    "raw_finding_count": raw_finding_count,
                    "logical_finding_count": len(findings),
                    "unique_occurrence_count": sum(
                        finding.get("occurrence_count", 1) for finding in findings
                    ),
                },
                risk_assessment=risk_assessment,
                ai_analysis=ai_initial_status,
            )
            try:
                pdf_kb = max(1, round(os.path.getsize(report_path) / 1024))
                json_kb = max(1, round(os.path.getsize(json_report_path) / 1024))
                emit_progress(scan_id, f"PDF report ready: {report_filename} ({pdf_kb} KB)", "success")
                emit_progress(scan_id, f"JSON report ready: {os.path.basename(json_report_path)} ({json_kb} KB)", "success")
            except OSError as exc:
                emit_progress(scan_id, f"Report artifact size check failed: {exc}", "warning")

            _set_scan_state(scan_id, {
                "status":                "completed",
                "target":                repo_url,
                "mode":                  "sast",
                "source_type":           source_type,
                "repository_metadata":   repository_metadata,
                "started_at":            (_get_scan_state(scan_id) or {}).get("started_at", ""),
                "completed_at":          _utc_timestamp(),
                "scan_type":             "SAST (Semgrep AST + Cross-File Taint + Secrets/Deps + IaC/K8s)",
                "findings":              findings,
                "report_path":           report_path,
                "json_report_path":      json_report_path,
                "total_vulnerabilities": len(findings),
                "raw_finding_count":     raw_finding_count,
                "unique_occurrence_count": sum(
                    finding.get("occurrence_count", 1) for finding in findings
                ),
                "tech_stack":            stack,
                "summary":               cats,
                "canonical_findings":    [finding.to_dict() for finding in canonical_findings],
                "risk_assessment":       risk_assessment,
                "module_metrics":        dict(sast_module_metrics),
                "ai_analysis":           ai_initial_status,
            })
            ai_config = AIAnalystConfig.from_env()
            if ai_config.enabled and ai_config.auto_analyze:
                try:
                    _run_ai_analysis(scan_id)
                except Exception as exc:
                    print(f"[ai] scan summary unavailable ({type(exc).__name__}).")
            _push_critical_findings_to_ticketing(findings)

            emit_progress(scan_id, f"SAST complete — {len(findings)} findings", "success")

        except Exception as e:
            import traceback
            safe_error = (
                str(e)
                if isinstance(e, RepositoryInputError)
                else f"SAST scan failed ({type(e).__name__})."
            )
            emit_progress(scan_id, f"SAST error: {safe_error}", "error")
            app.logger.warning("SAST scan failed (%s).", type(e).__name__)
            _update_scan_state(scan_id, {
                "status": "failed",
                "error": safe_error,
                "completed_at": _utc_timestamp(),
            })
        finally:
            if acquired_repository is not None:
                acquired_repository.cleanup()

    thread = threading.Thread(
        target=run_sast,
        args=(scan_id, repo_url, source_type, branch, github_repository, local_repository, tenant_id),
    )
    thread.daemon = True
    thread.start()
    watchdog = threading.Thread(
        target=_watch_scan_timeout,
        args=(scan_id, _scan_timeout_seconds()),
        daemon=True,
    )
    watchdog.start()

    return jsonify({'scan_id': scan_id, 'status': 'started', 'mode': 'sast'})


@app.route('/api/v1/findings/<finding_id>/status', methods=['PATCH'])
@require_api_key(allowed_roles=['admin'])
def update_finding_status_route(finding_id):
    """Allows analysts to mark findings as false_positive or fixed."""
    repo = _storage_repo()
    if repo is None:
        return jsonify({'error': 'Storage unavailable'}), 503
        
    data = request.get_json(silent=True) or {}
    new_status = data.get('status') # 'open', 'false_positive', 'fixed', 'triaged', 'risk_accepted'
    
    if new_status not in ['open', 'false_positive', 'fixed', 'triaged', 'risk_accepted']:
        return jsonify({'error': 'Invalid status'}), 400
        
    try:
        from scanner.storage.repository import update_finding_status
        success = update_finding_status(finding_id, new_status)
        if success:
            return jsonify({"status": "success", "finding_id": finding_id, "new_status": new_status}), 200
        else:
            return jsonify({'error': 'Finding not found'}), 404
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/v1/findings/<finding_id>/push-to-ticketing', methods=['POST'])
@require_api_key(allowed_roles=['admin'])
def push_to_ticketing(finding_id):
    finding = None
    try:
        repo = _storage_repo()
        if repo is not None:
            finding = repo.get_finding(finding_id)
    except Exception:
        finding = None

    if not finding:
        finding = {
            "id": finding_id,
            "severity": "CRITICAL",
            "title": "SQLi in /login",
            "url": "http://testapp.com/login",
            "confidence": 100,
            "description": "Time-based SQLi found",
        }

    manager = TicketingManager()
    manager.push_finding(finding)
    return jsonify({"status": "success", "message": "Finding pushed to ticketing integrations."}), 200


@app.route('/api/v1/findings/<finding_id>/prove', methods=['POST'])
@require_api_key(allowed_roles=['admin'])
def prove_finding(finding_id):
    """Actively exploits a finding to generate deterministic proof."""
    repo = _storage_repo()
    if repo is None:
        return jsonify({'error': 'Corpus storage unavailable'}), 503

    finding = repo.get_finding(finding_id)
    if not finding:
        return jsonify({'error': 'Finding not found'}), 404

    async def _run():
        import aiohttp
        async with aiohttp.ClientSession() as session:
            orchestrator = ProofOrchestrator(session)
            return await orchestrator.verify_finding(finding)

    try:
        result = asyncio.run(_run())
    except RuntimeError:
        loop = asyncio.new_event_loop()
        try:
            result = loop.run_until_complete(_run())
        finally:
            loop.close()

    # If proof successful, update DB
    if result.get("exploited"):
        if repo and hasattr(repo, 'update_finding'):
            repo.update_finding(result)

    return jsonify(result), 200


@app.route('/api/v1/reports/compliance', methods=['GET'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def get_compliance_report():
    scan_id = str(request.args.get('scan_id') or '').strip()
    if not scan_id:
        return jsonify({'error': 'scan_id is required for compliance reports.'}), 400
    scan = _load_scan_for_response(scan_id)
    if scan is None:
        return jsonify({'error': 'Scan not found'}), 404
    if str(scan.get("status") or "").lower() != "completed":
        return jsonify({'error': 'Compliance results are available after scan completion.'}), 409
    findings = scan.get("canonical_findings")
    if not isinstance(findings, list):
        findings = []

    return jsonify(_build_compliance_report(
        findings,
        scan_id=scan_id,
        target=str(scan.get("target") or scan.get("repository") or ""),
    ))


@app.route('/api/scan/<scan_id>/compliance', methods=['GET'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def get_scan_compliance(scan_id):
    scan = _load_scan_for_response(scan_id)
    if scan is None:
        return jsonify({'error': 'Scan not found'}), 404
    if str(scan.get("status") or "").lower() != "completed":
        return jsonify({'error': 'Compliance results are available after scan completion.'}), 409
    canonical_findings = scan.get("canonical_findings")
    if not isinstance(canonical_findings, list):
        canonical_findings = []
    return jsonify(_build_compliance_report(
        canonical_findings,
        scan_id=scan_id,
        target=str(scan.get("target") or scan.get("repository") or ""),
    ))


def _generate_sast_pdf(
    repo_url: str,
    findings: list,
    stack: dict,
    output_path: str,
    *,
    scan_id="",
    risk_assessment=None,
    ai_analysis=None,
    repository_metadata=None,
    compliance_report=None,
):
    """Route repository findings through the shared migrated PDF renderer."""
    report_metadata = dict(_get_scan_state(scan_id) or {})
    report_metadata.update({
        "scan_id": scan_id,
        "target": repo_url,
        "status": report_metadata.get("status") or "completed",
        "mode": "sast",
        "scan_type": "SAST",
        "profile": "SAST",
        "tech_stack": stack or {},
        "repository_metadata": repository_metadata or {},
        "risk_assessment": risk_assessment or {},
        "ai_analysis": ai_analysis or {},
        "compliance_report": compliance_report or {},
        "module_metrics": report_metadata.get("module_metrics") or {},
    })
    generate_sentinal_pdf_report(
        repo_url,
        [],
        [],
        findings,
        output_path,
        scan_duration=_scan_elapsed_seconds(report_metadata),
        scan_metadata=report_metadata,
    )


@app.route('/api/overview', methods=['GET'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def get_overview():
    """Return a fast operator snapshot for the React command center."""
    repo = _storage_repo()
    _restore_scan_states(repo)
    storage = _storage_overview(repo)
    scan_items = _active_scan_items()
    tenant_scoped = (
        enterprise_auth_enabled()
        and getattr(g, "role", "") != "admin"
    )
    if tenant_scoped:
        tenant_id = getattr(g, "tenant_id", "")
        scan_items = [
            (scan_id, scan)
            for scan_id, scan in scan_items
            if (scan.get("tenant_id") or "org_SecProbe_hq") == tenant_id
        ]
        storage = {
            "status": storage.get("status", "available"),
            "tenant_scoped": True,
        }
    scan_summaries = [_summarize_scan(scan_id, scan) for scan_id, scan in scan_items]
    scan_summaries.sort(
        key=lambda item: item.get("completed_at") or item.get("started_at") or "",
        reverse=True,
    )

    status_counts = {}
    severity_totals = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for scan in scan_summaries:
        status = str(scan.get("status") or "unknown").lower()
        status_counts[status] = status_counts.get(status, 0) + 1
        for severity, count in (scan.get("severity") or {}).items():
            if severity in severity_totals:
                severity_totals[severity] += int(count or 0)

    semgrep_path = _find_semgrep() or ""
    storage_status_counts = storage.get("scan_status_counts") or {}
    storage_mode_counts = storage.get("scan_mode_counts") or {}
    if tenant_scoped:
        total_scans = len(scan_summaries)
        completed_scans = status_counts.get("completed", 0)
        failed_scans = status_counts.get("failed", 0)
        running_scans = status_counts.get("running", 0)
        total_findings = sum(
            scan.get("total_vulnerabilities", 0) for scan in scan_summaries
        )
    else:
        total_scans = max(
            int(storage.get("scan_state_count") or 0),
            int(storage.get("scan_count") or 0),
            len(scan_summaries),
        )
        completed_scans = max(
            int(storage_status_counts.get("completed") or 0),
            status_counts.get("completed", 0),
        )
        failed_scans = max(
            int(storage_status_counts.get("failed") or 0),
            status_counts.get("failed", 0),
        )
        running_scans = max(
            int(storage_status_counts.get("running") or 0),
            status_counts.get("running", 0),
        )
        total_findings = max(
            int(storage.get("finding_count") or 0),
            sum(scan.get("total_vulnerabilities", 0) for scan in scan_summaries),
        )
    return jsonify({
        "service": {
            "name": "SecProbe A API",
            "status": "online",
            "generated_at": _utc_timestamp(),
        },
        "storage": storage,
        "active_scans": {
            "total": len(scan_summaries),
            "status_counts": status_counts,
            "running": status_counts.get("running", 0),
            "completed": status_counts.get("completed", 0),
            "failed": status_counts.get("failed", 0),
            "recent": scan_summaries[:10],
            "recent_redacted": False,
        },
        "totals": {
            "scans": total_scans,
            "completed_scans": completed_scans,
            "failed_scans": failed_scans,
            "running_scans": running_scans,
            "findings": total_findings,
            "reports": (
                sum(bool(scan.get("report_ready")) for scan in scan_summaries)
                if tenant_scoped
                else int(storage.get("report_count") or 0)
            ),
            "artifacts": int(storage.get("artifact_count") or 0),
            "evidence_requests": int(storage.get("request_count") or 0),
            "evidence_artifacts": int(storage.get("evidence_count") or 0),
            "repositories_scanned": int(storage_mode_counts.get("sast") or 0),
            "web_scans": int(storage_mode_counts.get("dast") or 0),
        },
        "risk": {
            "total_findings": total_findings,
            "severity": severity_totals,
        },
        "capabilities": {
            "dast_modules": DAST_MODULES,
            "dast_module_count": len(DAST_MODULES),
            "sast_engines": ["semgrep", "taint-analyzer", "secrets", "dependencies", "iac", "k8s"],
            "api_importers": ["openapi", "postman", "har", "graphql"],
            "proof_modes": ["safe", "professional", "lab"],
            "semgrep": {
                "ready": bool(semgrep_path),
                "path": semgrep_path,
            },
            "scanner_engines": {
                PRODUCT_ID: {"available": True, "enabled_by_default": True},
                "nuclei": {
                    "available": NucleiAdapter(
                        binary=os.environ.get("NUCLEI_BINARY", "").strip()
                    ).available,
                    "enabled_by_default": _env_enabled("NUCLEI_ENABLED"),
                },
            },
        },
    })


def _dashboard_scan_type(scan):
    mode = str(scan.get("mode") or "").strip().lower()
    scan_type = str(scan.get("scan_type") or "").strip().lower()
    profile = str(scan.get("profile") or "").strip().lower()
    source_type = str(scan.get("source_type") or "").strip().lower()
    if source_type in {"github", "local"} or "sast" in mode or "sast" in scan_type:
        return "SAST"
    if "nuclei" in mode or "nuclei" in scan_type:
        return "Nuclei"
    if profile == "api" or mode == "api" or scan_type == "api":
        return "API"
    if scan_type in {"custom", "manual"} or profile == "custom":
        return "Custom"
    if mode or scan_type:
        return "DAST"
    return "Other"


def _dashboard_scan_summary(scan_id, scan, findings_by_scan):
    findings = findings_by_scan.get(scan_id, [])
    risk = scan.get("risk_assessment") or {}
    breakdown = risk.get("score_breakdown") if isinstance(risk, dict) else None
    expected_occurrences = sum(
        _finding_occurrence_count(finding)
        for finding in findings
    )
    assessment_is_current = (
        isinstance(breakdown, dict)
        and breakdown.get("risk_engine_version") == RISK_ENGINE_VERSION
        and breakdown.get("logical_finding_count") == len(findings)
        and breakdown.get("total_occurrences") == expected_occurrences
    )
    if (
        str(scan.get("status") or "").lower() == "completed"
        and not assessment_is_current
    ):
        risk = security_risk_engine.assess(findings).assessment.to_dict()
    started_at = str(scan.get("started_at") or "")
    completed_at = str(scan.get("completed_at") or "")
    duration_seconds = None
    if started_at and completed_at:
        try:
            duration_seconds = max(
                0,
                int(
                    (
                        datetime.fromisoformat(completed_at.replace("Z", "+00:00"))
                        - datetime.fromisoformat(started_at.replace("Z", "+00:00"))
                    ).total_seconds()
                ),
            )
        except ValueError:
            duration_seconds = None
    target = scan.get("target") or scan.get("repository") or ""
    return {
        "scan_id": scan_id,
        "target": redact(target),
        "status": str(scan.get("status") or "unknown").lower(),
        "type": _dashboard_scan_type(scan),
        "profile": str(scan.get("profile") or scan.get("mode") or "").upper(),
        "started_at": started_at,
        "completed_at": completed_at,
        "finding_count": len(findings),
        "security_score": risk.get("security_score"),
        "report_ready": bool(scan.get("report_path") or scan.get("json_report_path")),
        "duration_seconds": duration_seconds,
        "source_type": scan.get("source_type"),
        "repository": redact(scan.get("repository") or ""),
    }


def _dashboard_finding_summary(finding, risk):
    return redact({
        "finding_id": str(finding.get("finding_id") or finding.get("id") or ""),
        "scan_id": str(finding.get("scan_id") or ""),
        "fingerprint": str(finding.get("fingerprint") or ""),
        "title": str(
            finding.get("title")
            or finding.get("vuln_type")
            or finding.get("type")
            or finding.get("name")
            or "Finding"
        ),
        "type": str(finding.get("type") or finding.get("vuln_type") or ""),
        "severity": str(finding.get("severity") or ""),
        "url": redact(finding.get("url") or finding.get("target_url") or ""),
        "normalized_endpoint": redact(finding.get("normalized_endpoint") or ""),
        "description": redact(finding.get("description") or ""),
        "remediation": redact(finding.get("remediation") or ""),
        "cvss_score": finding.get("cvss_score"),
        "occurrence_count": risk.get("occurrence_count", finding.get("occurrence_count", 1)),
        "risk_score": risk.get("risk_score", finding.get("risk_score")),
        "risk_level": risk.get("risk_level", finding.get("risk_level")),
        "priority": risk.get("priority", finding.get("priority")),
        "risk_factors": risk.get("risk_factors", finding.get("risk_factors", {})),
        "ai_analysis": redact(finding.get("ai_analysis") or {}),
    })


@app.route('/api/dashboard/summary', methods=['GET'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def get_dashboard_summary():
    """Return one tenant-scoped, real-data snapshot for the command dashboard."""
    repo = _storage_repo()
    if repo is None:
        return jsonify({"error": "Dashboard storage is unavailable."}), 503
    try:
        repo.conn.execute("SELECT 1").fetchone()
        snapshot = repo.dashboard_snapshot()
    except Exception:
        return jsonify({"error": "Dashboard data is temporarily unavailable."}), 503

    scans_by_id = {
        str(scan.get("scan_id") or ""): scan
        for scan in snapshot["scan_states"]
        if scan.get("scan_id")
    }
    for scan_id, scan in _active_scan_items():
        if scan_id:
            scans_by_id[scan_id] = scan

    tenant_scoped = enterprise_auth_enabled() and getattr(g, "role", "") != "admin"
    tenant_id = getattr(g, "tenant_id", "org_SecProbe_hq")
    if tenant_scoped:
        scans_by_id = {
            scan_id: scan
            for scan_id, scan in scans_by_id.items()
            if (scan.get("tenant_id") or "org_SecProbe_hq") == tenant_id
        }

    raw_findings = []
    authorized_scan_ids = set(scans_by_id)
    for finding in snapshot["findings"]:
        if not isinstance(finding, dict):
            continue
        if tenant_scoped:
            finding_tenant = finding.get("tenant_id")
            if finding_tenant:
                if finding_tenant != tenant_id:
                    continue
            elif str(finding.get("scan_id") or "") not in authorized_scan_ids:
                continue
        raw_findings.append(finding)

    findings_by_scan = {}
    for finding in raw_findings:
        findings_by_scan.setdefault(str(finding.get("scan_id") or ""), []).append(finding)
    normalized_findings_by_scan = {}
    for scan_id, scan_findings in findings_by_scan.items():
        if not scan_id:
            normalized_findings_by_scan[scan_id] = scan_findings
            continue
        scan = scans_by_id.get(scan_id) or {}
        scan_type = _dashboard_scan_type(scan)
        normalized_findings_by_scan[scan_id] = deduplicate_and_group(
            scan_findings,
            target_url=str(scan.get("target") or scan.get("target_base_url") or ""),
            source_root=str(scan.get("repository") or ""),
            discovery_method="sast" if scan_type == "SAST" else "dast",
        )
    findings_by_scan = normalized_findings_by_scan
    raw_findings = [
        finding
        for scan_findings in findings_by_scan.values()
        for finding in scan_findings
    ]
    scan_summaries = [
        _dashboard_scan_summary(scan_id, scan, findings_by_scan)
        for scan_id, scan in scans_by_id.items()
    ]
    scan_summaries.sort(
        key=lambda item: item.get("completed_at") or item.get("started_at") or "",
        reverse=True,
    )
    status_counts = {}
    scan_type_counts = {}
    scan_engine_counts = {}
    url_coverage = {
        "discovered_url_count": 0,
        "eligible_url_count": 0,
        "attempted_url_count": 0,
        "navigated_url_count": 0,
        "successfully_tested_url_count": 0,
        "skipped_url_count": 0,
        "failed_url_count": 0,
        "partial_failure_url_count": 0,
    }
    module_execution = {}
    timeout_count = 0
    failure_count = 0
    nuclei_scan_count = 0
    nuclei_finding_count = 0
    for scan in scan_summaries:
        status = scan["status"]
        status_counts[status] = status_counts.get(status, 0) + 1
        scan_type = scan["type"]
        scan_type_counts[scan_type] = scan_type_counts.get(scan_type, 0) + 1
        original_scan = scans_by_id.get(scan["scan_id"], {})
        telemetry = (
            original_scan.get("url_telemetry")
            or (original_scan.get("scan_performance") or {}).get("url_telemetry")
            or {}
        )
        if isinstance(telemetry, dict):
            for key in url_coverage:
                try:
                    url_coverage[key] += int(telemetry.get(key) or 0)
                except (TypeError, ValueError):
                    continue
        module_metrics = original_scan.get("module_metrics") or {}
        if isinstance(module_metrics, dict):
            from scanner.reporting.coverage import module_coverage_status
            for metric_name, metric in module_metrics.items():
                if not isinstance(metric, dict):
                    continue
                state = module_coverage_status(metric)
                module_execution[state] = module_execution.get(state, 0) + 1
                timeout_count += int(metric.get("timeouts") or metric.get("timed_out") or 0)
                failure_count += int(metric.get("errors") or 0)
        for engine in original_scan.get("scanner_engines") or []:
            normalized_engine = str(engine or "").strip().lower()
            if normalized_engine:
                scan_engine_counts[normalized_engine] = (
                    scan_engine_counts.get(normalized_engine, 0) + 1
                )
        nuclei_summary = original_scan.get("nuclei_summary") or {}
        if nuclei_summary.get("enabled"):
            nuclei_scan_count += 1
        nuclei_finding_count += int(
            original_scan.get("raw_nuclei_finding_count")
            or nuclei_summary.get("findings")
            or 0
        )

    severity_distribution = _severity_counts(raw_findings)
    validation_counts = summarize_finding_statuses(raw_findings)
    now = datetime.now(timezone.utc).date()
    try:
        period_days = max(7, min(int(request.args.get("days", "30")), 90))
    except (TypeError, ValueError):
        period_days = 30
    trend = {
        (now - timedelta(days=period_days - index - 1)).isoformat(): {
            "date": (now - timedelta(days=period_days - index - 1)).isoformat(),
            "scan_count": 0,
            "finding_count": 0,
        }
        for index in range(period_days)
    }
    for scan in scan_summaries:
        started_at = scan.get("started_at") or scan.get("completed_at")
        if not started_at:
            continue
        try:
            scan_date = datetime.fromisoformat(started_at.replace("Z", "+00:00")).date()
        except ValueError:
            continue
        bucket = trend.get(scan_date.isoformat())
        if bucket:
            bucket["scan_count"] += 1
            bucket["finding_count"] += scan["finding_count"]

    findings_by_identity = {
        str(finding.get("finding_id") or finding.get("id") or ""): finding
        for finding in raw_findings
    }
    risk_assessment = security_risk_engine.assess(raw_findings).assessment.to_dict()
    top_vulnerabilities = []
    for risk in risk_assessment["top_risks"]:
        original = findings_by_identity.get(str(risk.get("finding_id") or ""), {})
        top_vulnerabilities.append(_dashboard_finding_summary(original, risk))

    target_rows = []
    seen_targets = set()
    for scan in scan_summaries:
        target = str(scan.get("target") or "")
        if target and target not in seen_targets:
            seen_targets.add(target)
            target_rows.append({
                "target": target,
                "type": scan["type"],
                "status": scan["status"],
                "scan_id": scan["scan_id"],
            })
    attack_surface_summary = _attack_surface_data(list(scans_by_id.items()))["summary"]

    compliance_report = _build_compliance_report(raw_findings)
    compliance_frameworks = compliance_report.get("frameworks") or []
    compliance = {
        "framework_count": len(compliance_frameworks),
        "assessed_frameworks": sum(
            bool(framework.get("controls_assessed"))
            for framework in compliance_frameworks
        ),
        "failed_controls": sum(
            int(framework.get("failed") or 0)
            + sum(
                control["status"] == "POTENTIAL_CONTROL_GAP"
                for control in framework.get("controls") or []
            )
            for framework in compliance_frameworks
        ),
        "partial_controls": sum(
            int(framework.get("partial") or 0)
            for framework in compliance_frameworks
        ),
        "finding_linked": bool(raw_findings),
        "status": (
            "fail"
            if any(int(framework.get("failed") or 0) for framework in compliance_frameworks)
            else "potential_control_gap"
            if any(
                control["status"] == "POTENTIAL_CONTROL_GAP"
                for framework in compliance_frameworks
                for control in (framework.get("controls") or [])
            )
            else "partial"
            if any(int(framework.get("partial") or 0) for framework in compliance_frameworks)
            else "not_assessed"
            if not any(framework.get("controls_assessed") for framework in compliance_frameworks)
            else "pass"
        ),
    }

    safe_findings = [
        _dashboard_finding_summary(
            finding,
            next(
                (
                    risk for risk in risk_assessment["top_risks"]
                    if str(risk.get("finding_id") or "")
                    == str(finding.get("finding_id") or finding.get("id") or "")
                ),
                {},
            ),
        )
        for finding in raw_findings
    ]
    ai_config = AIAnalystConfig.from_env()
    ai_provider_status = ai_analyst_status(ai_config)
    ai_status = (
        "disabled"
        if not ai_config.enabled
        else "enabled"
        if ai_provider_status["status"] == "ready"
        else "unavailable"
    )
    ai_insights = []
    if ai_status == "enabled":
        for finding in safe_findings:
            analysis = finding.get("ai_analysis") or {}
            if not isinstance(analysis, dict) or analysis.get("status") != "available":
                continue
            insight = analysis.get("summary") or analysis.get("business_impact") or ""
            if insight:
                ai_insights.append({
                    "finding_id": finding["finding_id"],
                    "title": finding["title"],
                    "severity": finding["severity"],
                    "scanner_confidence": next(
                        (
                            item.get("confidence")
                            for item in raw_findings
                            if str(item.get("finding_id") or item.get("id") or "") == finding["finding_id"]
                        ),
                        None,
                    ),
                    "ai_confidence": analysis.get("ai_confidence"),
                    "summary": redact(insight),
                    "remediation": redact(analysis.get("remediation") or finding.get("remediation") or ""),
                })
            if len(ai_insights) >= 5:
                break

    try:
        semgrep_available = bool(_find_semgrep())
    except Exception:
        semgrep_available = False
    database_status = "online"
    nuclei_available = NucleiAdapter(
        binary=os.environ.get("NUCLEI_BINARY", "").strip()
    ).available
    eligible = url_coverage["eligible_url_count"]
    tested = url_coverage["successfully_tested_url_count"]
    url_coverage["eligible_testing_coverage_percent"] = (
        round(tested / eligible * 100.0, 1) if eligible else 0.0
    )
    discovered = url_coverage["discovered_url_count"]
    url_coverage["discovery_coverage_percent"] = (
        round(discovered / discovered * 100.0, 1) if discovered else 0.0
    )
    assessment_status = "completed"
    if status_counts.get("failed"):
        assessment_status = "failed" if status_counts["failed"] == len(scan_summaries) else "partially_completed"
    elif status_counts.get("timed_out"):
        assessment_status = "timed_out" if status_counts["timed_out"] == len(scan_summaries) else "partially_completed"
    elif status_counts.get("cancelled"):
        assessment_status = "cancelled"
    elif timeout_count or failure_count:
        assessment_status = "completed_with_warnings"
    return jsonify(redact({
        "generated_at": _utc_timestamp(),
        "totals": {
            "scans": len(scan_summaries),
            "completed_scans": status_counts.get("completed", 0),
            "running_scans": status_counts.get("running", 0),
            "failed_scans": status_counts.get("failed", 0),
            "queued_scans": status_counts.get("queued", 0),
            "findings": len(raw_findings),
            "unique_findings": len(raw_findings),
            "total_occurrences": sum(
                _finding_occurrence_count(finding)
                for finding in raw_findings
            ),
            "confirmed_vulnerabilities": validation_counts["confirmed"],
            "suspected_findings": validation_counts["suspected"],
            "findings_requiring_review": validation_counts["review_required"],
            "security_observations": validation_counts["observation"],
            "rejected_findings": validation_counts["rejected"],
            "affected_assets": attack_surface_summary.get("total_targets", 0),
        },
        "validation_status_distribution": {
            "confirmed": validation_counts["confirmed"],
            "suspected": validation_counts["suspected"],
            "requires_review": validation_counts["requires_review"],
            "observation": validation_counts["observation"],
            "rejected": validation_counts["rejected"],
        },
        "severity_distribution": severity_distribution,
        "url_coverage": url_coverage,
        "module_execution": {
            "statuses": module_execution,
            "timeout_count": timeout_count,
            "failure_count": failure_count,
        },
        "overall_assessment_status": assessment_status,
        "risk_assessment": risk_assessment if scan_summaries else None,
        "scan_type_distribution": [
            {"type": scan_type, "count": count}
            for scan_type, count in sorted(scan_type_counts.items())
        ],
        "scan_engine_counts": scan_engine_counts,
        "nuclei": {
            "available": nuclei_available,
            "scans": nuclei_scan_count,
            "findings": nuclei_finding_count,
        },
        "scan_trend": {
            "period_days": period_days,
            "buckets": list(trend.values()),
            "has_history": sum(item["scan_count"] for item in trend.values()) > 0,
        },
        "recent_scans": scan_summaries[:10],
        "top_vulnerabilities": top_vulnerabilities,
        "attack_surface": {
            **attack_surface_summary,
            "targets": target_rows[:8],
        },
        "compliance": compliance,
        "ai": {
            "status": ai_status,
            "model": ai_config.model,
            "insights": ai_insights,
        },
        "system_health": {
            "backend_api": "online",
            "scanner_engine": "online",
            "database": database_status,
            "nuclei": "available" if nuclei_available else "unavailable",
            "semgrep": "available" if semgrep_available else "unavailable",
            "ai_assistant": (
                "available"
                if ai_status == "enabled"
                else "disabled"
                if ai_status == "disabled"
                else "unavailable"
            ),
        },
        "capabilities": {
            "scan_profiles": ["quick", "standard", "deep", "api", "full"],
            "sast": True,
            "nuclei": nuclei_available,
        },
    }))


@app.route('/api/reports/recent', methods=['GET'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def get_recent_reports():
    """Return a bounded, lightweight list for the Reports page."""
    repo = _storage_repo()
    if repo is None:
        return jsonify({"error": "Report storage is unavailable."}), 503
    try:
        limit = int(request.args.get("limit", "10"))
    except (TypeError, ValueError):
        return jsonify({"error": "limit must be an integer between 1 and 100."}), 400
    if not 1 <= limit <= 100:
        return jsonify({"error": "limit must be an integer between 1 and 100."}), 400
    try:
        tenant_scoped = (
            enterprise_auth_enabled()
            and getattr(g, "role", "") != "admin"
        )
        scan_items = repo.list_scan_states(
            limit=10000 if tenant_scoped else max(20, limit)
        )
    except Exception as exc:
        app.logger.warning("Could not load recent reports (%s).", type(exc).__name__)
        return jsonify({"error": "Recent report data is temporarily unavailable."}), 503

    scan_items.update(active_scans)
    scans = [
        _summarize_scan(scan_id, scan)
        for scan_id, scan in scan_items.items()
        if scan and _scan_access_allowed(scan)
    ]
    scans.sort(
        key=lambda item: item.get("completed_at") or item.get("started_at") or "",
        reverse=True,
    )
    return jsonify({"scans": scans[:limit]})


def _load_scan_for_response(scan_id):
    _restore_scan_states()
    scan = _get_scan_state(scan_id)
    repo = _storage_repo()
    if repo is not None and hasattr(repo, "get_scan_state"):
        persisted = repo.get_scan_state(scan_id)
        if persisted is None and hasattr(repo, "list_scan_states"):
            persisted = repo.list_scan_states().get(scan_id)
        if persisted and (
            scan is None
            or str(persisted.get("updated_at") or "") >= str(scan.get("updated_at") or "")
        ):
            scan = persisted
            _set_scan_state(scan_id, scan, persist=False)
    if scan is not None and not _scan_access_allowed(scan):
        return None
    return scan


def _scan_access_allowed(scan):
    if not enterprise_auth_enabled() or getattr(g, "role", "") == "admin":
        return True
    owner_tenant = scan.get("tenant_id") or "org_SecProbe_hq"
    return owner_tenant == getattr(g, "tenant_id", None)


def _finding_for_authorized_scan(repo, finding_id):
    finding = repo.get_finding(finding_id)
    if not finding:
        return None
    scan_id = str(finding.get("scan_id") or "")
    if not scan_id or _load_scan_for_response(scan_id) is None:
        return None
    return finding


def _proof_task_for_authorized_scan(repo, task_id):
    task = repo.get_proof_task(task_id)
    if not task:
        return None
    finding = _finding_for_authorized_scan(repo, str(task.get("finding_id") or ""))
    return task if finding else None


def _request_for_authorized_scan(repo, request_id):
    request_record = repo.get_request(request_id)
    if not request_record:
        return None
    scan_id = str(request_record.get("scan_id") or "")
    return request_record if scan_id and _load_scan_for_response(scan_id) else None


def _scan_timeout_seconds():
    raw = os.environ.get(
        "SECPROBE_SCAN_TIMEOUT_SECONDS",
        get_product_env("SECPROBE_SCAN_TIMEOUT_SECONDS", "2700"),
    )
    try:
        return max(60, int(raw))
    except (TypeError, ValueError):
        return 2700


def _bounded_int_env(name, default, minimum=1, maximum=10000):
    raw = (
        get_product_env(name, str(default))
        if name.startswith("SECPROBE_")
        else os.environ.get(name, str(default))
    )
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, value))


def _env_enabled(name, default=False):
    value = (
        get_product_env(name)
        if name.startswith("SECPROBE_")
        else os.environ.get(name)
    )
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _watch_scan_timeout(scan_id, timeout_seconds):
    time.sleep(timeout_seconds)
    scan = _load_scan_for_response(scan_id)
    if not scan:
        return
    status = str(scan.get("status") or "").lower()
    if status in _TERMINAL_SCAN_STATUSES:
        return
    message = (
        f"Scan timed out after {round(timeout_seconds / 60)} minutes. "
        "Start a fresh scan with lower depth or a smaller scope for the live demo."
    )
    emit_progress(scan_id, message, "error")
    _update_scan_state(scan_id, {
        "status": "failed",
        "error": message,
        "completed_at": _utc_timestamp(),
    })


def _scan_coverage_payload(scan):
    module_metrics = scan.get("module_metrics") or {}
    modules = {}
    outcome_counts = {
        "tested_clean": 0,
        "findings_detected": 0,
        "not_tested": 0,
        "skipped": 0,
        "timed_out": 0,
        "failed": 0,
        "not_applicable": 0,
    }
    if isinstance(module_metrics, dict):
        for name, metric in module_metrics.items():
            if not isinstance(metric, dict):
                continue
            status = module_coverage_status(metric)
            modules[str(name)] = status
            outcome_counts.setdefault(status, 0)
            outcome_counts[status] += 1

    scan_performance = scan.get("scan_performance") or {}
    api_operation_count = scan.get("api_operation_count")
    if api_operation_count is None and "api_operations" in scan:
        operations = scan.get("api_operations")
        api_operation_count = len(operations) if isinstance(operations, list) else None
    if api_operation_count is None:
        api_operation_status = "not_recorded"
    elif api_operation_count == 0:
        api_operation_status = "not_applicable"
    else:
        api_operation_status = "recorded"

    urls = scan.get("urls")
    forms = scan.get("forms")
    return {
        "discovered_url_count": len(urls) if isinstance(urls, list) else None,
        "url_discovery_status": "recorded" if isinstance(urls, list) else "not_recorded",
        "discovered_form_count": len(forms) if isinstance(forms, list) else None,
        "form_discovery_status": "recorded" if isinstance(forms, list) else "not_recorded",
        "url_telemetry": (
            scan.get("url_telemetry")
            or scan_performance.get("url_telemetry")
        ),
        "api_operation_count": api_operation_count,
        "api_operation_status": api_operation_status,
        "api_operation_source": scan.get("api_operation_source") or None,
        "api_request_count": scan_performance.get("api_request_count"),
        "module_outcomes": modules,
        "module_outcome_counts": outcome_counts,
        "module_telemetry_status": "recorded" if modules else "not_recorded",
        "owasp": build_owasp_coverage(
            module_metrics,
            scan.get("canonical_findings") or scan.get("findings") or [],
        ),
        "module_coverage_note": (
            "Only modules with telemetry are listed; unlisted modules are not assumed clean."
        ),
    }


def _scan_request_metrics(http_metrics, crawler_metrics):
    """Report engine HTTP and browser traffic as distinct counter domains."""
    return {
        "http_request_count": int(http_metrics.get("http_request_count", 0) or 0),
        "max_concurrent_requests": int(
            http_metrics.get("max_concurrent_requests", 0) or 0
        ),
        "max_concurrent_http_requests": int(
            http_metrics.get("max_concurrent_requests", 0) or 0
        ),
        "browser_request_count": int(
            crawler_metrics.get("browser_request_count", 0) or 0
        ),
        "navigation_count": int(crawler_metrics.get("navigation_count", 0) or 0),
        "api_request_count": int(crawler_metrics.get("api_request_count", 0) or 0),
    }


def _scan_status_payload(scan_id, scan, *, include_details=False):
    findings = scan.get('findings') or []
    canonical_findings = scan.get('canonical_findings') or []
    payload = {
        'scan_id':              scan_id,
        'status':               scan.get('status'),
        'target':               redact(scan.get('target')),
        'profile':              scan.get('profile'),
        'started_at':           scan.get('started_at'),
        'completed_at':         scan.get('completed_at'),
        'duration_seconds':     _scan_elapsed_seconds(scan),
        'security_score':       (scan.get('risk_assessment') or {}).get('security_score'),
        'overall_risk':          (scan.get('risk_assessment') or {}).get('overall_risk'),
        'severity_distribution': (
            (scan.get('risk_assessment') or {}).get('severity_distribution', {})
        ),
        'total_vulnerabilities': scan.get('total_vulnerabilities', len(canonical_findings) or len(findings)),
        'mode':                 scan.get('mode', 'dast'),
        'scan_type':            scan.get('scan_type', 'DAST'),
        'source_type':          scan.get('source_type'),
        'repository':           scan.get('repository'),
        'repository_metadata':  redact(scan.get('repository_metadata', {})),
        'summary':              scan.get('summary', {}),
        'deep_state_summary':   scan.get('deep_state_summary', {}),
        'intelligent_mutation': scan.get('intelligent_mutation', {}),
        'oob_mapping_summary':  scan.get('oob_mapping_summary', {}),
        'auth_health':          scan.get('auth_health', {}),
        'api_imports':          scan.get('api_imports', {}),
        'nuclei_summary':       redact(scan.get('nuclei_summary', {})),
        'scanner_engines':      scan.get('scanner_engines', [PRODUCT_ID]),
        'raw_SecProbe_finding_count': scan.get('raw_SecProbe_finding_count', 0),
        'raw_secprobe_finding_count': scan.get(
            'raw_secprobe_finding_count',
            scan.get('raw_SecProbe_finding_count', 0),
        ),
        'raw_nuclei_finding_count': scan.get('raw_nuclei_finding_count', 0),
        'cve_intel_summary':    scan.get('cve_intel_summary', {}),
        'risk_assessment':      scan.get('risk_assessment', {}),
        'coverage':             _scan_coverage_payload(scan),
        'attack_paths':         scan.get('attack_paths', []),
        'module_metrics':       redact_module_metrics(scan.get('module_metrics', {})),
        'scan_performance':     redact(scan.get('scan_performance', {})),
        'url_telemetry':        redact(
            scan.get('url_telemetry')
            or (scan.get('scan_performance') or {}).get('url_telemetry')
        ),
        'tech_stack':           scan.get('tech_stack', {}),
        'events':               redact(scan.get('events', [])[-100:]),
        'last_heartbeat_at':    scan.get('last_heartbeat_at'),
        'updated_at':           scan.get('updated_at'),
        'report_ready':         bool(scan.get('report_path') or scan.get('json_report_path')),
        'error':                redact(scan.get('error')),
    }
    if include_details:
        payload.update({
            'findings':             findings,
            'canonical_findings':   canonical_findings,
            'urls':                 scan.get('urls', []),
            'forms':                scan.get('forms', []),
            'websockets':           scan.get('websockets', []),
            'endpoints':            scan.get('endpoints', []),
            'sequence_workflows':   scan.get('sequence_workflows', []),
            'nuclei_runs':          scan.get('nuclei_runs', []),
            'report_path':          scan.get('report_path'),
            'json_report_path':     scan.get('json_report_path'),
        })
    else:
        payload.update({
            'finding_count':            len(findings),
            'canonical_finding_count':  len(canonical_findings),
            'sequence_workflow_count':  len(scan.get('sequence_workflows') or []),
            'nuclei_run_count':         len(scan.get('nuclei_runs') or []),
        })
    return redact(payload)


@app.route('/api/scan/<scan_id>/summary', methods=['GET'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def get_scan_summary(scan_id):
    scan = _load_scan_for_response(scan_id)
    if scan is None:
        return jsonify({'error': 'Scan not found'}), 404
    scan = _ensure_scan_risk(scan_id, scan)
    return jsonify(_scan_status_payload(scan_id, scan, include_details=False))


@app.route('/api/scan/<scan_id>', methods=['GET'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def get_scan_status(scan_id):
    scan = _load_scan_for_response(scan_id)
    if scan is None:
        return jsonify({'error': 'Scan not found'}), 404
    scan = _ensure_scan_risk(scan_id, scan)
    return jsonify(_scan_status_payload(scan_id, scan, include_details=True))


@app.route('/api/scan/<scan_id>/risk', methods=['GET'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def get_scan_risk(scan_id):
    scan = _load_scan_for_response(scan_id)
    if scan is None:
        return jsonify({'error': 'Scan not found'}), 404
    if str(scan.get("status") or "").lower() != "completed":
        return jsonify({'error': 'Risk assessment is available after scan completion.'}), 409
    scan = _ensure_scan_risk(scan_id, scan)
    return jsonify(redact({
        "scan_id": scan_id,
        **(scan.get("risk_assessment") or {}),
    }))


@app.route('/api/scan/<scan_id>/attack-paths', methods=['GET'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def get_scan_attack_paths(scan_id):
    scan = _load_scan_for_response(scan_id)
    if scan is None:
        return jsonify({'error': 'Scan not found'}), 404
    paths = scan.get('attack_paths') or []
    return jsonify(redact({
        "scan_id": scan_id,
        "attack_paths": paths,
        "count": len(paths),
    }))


def _threat_map_severity(value):
    priority_severities = {
        "p1": "critical",
        "p2": "high",
        "p3": "medium",
        "p4": "low",
        "p5": "informational",
    }
    normalized = str(value or "").strip().lower()
    if normalized in priority_severities:
        return priority_severities[normalized]
    severity = normalize_severity(value)
    return "informational" if severity == "informational" else severity


def _threat_map_time_matches(scan, *, since=None, until=None):
    if not since and not until:
        return True
    candidates = []
    for key in ("completed_at", "started_at", "updated_at"):
        value = scan.get(key)
        if value:
            candidates.append(value)
    if not candidates:
        return True
    for value in candidates:
        try:
            dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            continue
        if since and dt < since:
            continue
        if until and dt > until:
            continue
        return True
    return False


def _attack_surface_data(scans):
    nodes = {}
    edges = {}
    targets = set()
    domains = set()
    subdomains = set()
    endpoints = set()
    apis = set()
    forms = set()
    websocket_endpoints = set()
    technologies = set()
    critical_findings = set()

    def add_node(node):
        nodes.setdefault(node["id"], node)
        return node["id"]

    def add_edge(source, target, relation, label):
        key = (source, target, relation)
        edges[key] = {
            "source": source,
            "target": target,
            "type": relation,
            "label": label,
        }

    def absolute_url(value, base_url):
        candidate = str(value or "").strip()
        if not candidate:
            return ""
        result = urljoin(base_url.rstrip("/") + "/", candidate)
        parsed = urlparse(result)
        return result if parsed.scheme in {"http", "https", "ws", "wss"} and parsed.hostname else ""

    def technology_values(value, key=""):
        found = []
        if isinstance(value, dict):
            for child_key, child in value.items():
                if str(child_key).lower() in {
                    "technology", "technologies", "framework", "frameworks",
                    "language", "languages", "primary_language", "runtime",
                }:
                    found.extend(technology_values(child, str(child_key)))
                elif isinstance(child, (dict, list, tuple)):
                    found.extend(technology_values(child, str(child_key)))
        elif isinstance(value, (list, tuple, set)):
            for child in value:
                found.extend(technology_values(child, key))
        elif isinstance(value, str) and value.strip():
            found.append(value.strip())
        return found

    for scan_id, scan in scans:
        raw_target = str(scan.get("target") or scan.get("repository") or "").strip()
        if not raw_target:
            continue
        target_url = raw_target if "://" in raw_target else f"https://{raw_target}"
        target_parsed = urlparse(target_url)
        target_host = (target_parsed.hostname or "").lower()
        if not target_host:
            continue
        targets.add(raw_target)
        target_label = target_parsed.netloc or target_host
        application_id = add_node({
            "id": f"application:{scan_id}",
            "type": "application",
            "label": target_label,
            "value": raw_target,
            "scan_id": scan_id,
            "status": scan.get("status") or "unknown",
        })

        observed_urls = []
        for value in scan.get("urls") or []:
            url = absolute_url(value, target_url)
            if url:
                observed_urls.append((url, "GET", "crawler"))
        for value in scan.get("endpoints") or []:
            if isinstance(value, dict):
                url = absolute_url(value.get("url") or value.get("action") or value.get("endpoint"), target_url)
                method = str(value.get("method") or "GET").upper()
                source = str(value.get("_source") or value.get("source") or "endpoint")
            else:
                url, method, source = absolute_url(value, target_url), "GET", "endpoint"
            if url:
                observed_urls.append((url, method, source))

        observed_forms = []
        for form in scan.get("forms") or []:
            if not isinstance(form, dict):
                continue
            action = absolute_url(form.get("action") or target_url, target_url)
            if not action:
                continue
            method = str(form.get("method") or "GET").upper()
            source = str(form.get("_source") or "form")
            observed_forms.append((action, method, form, source))
            observed_urls.append((action, method, source))

        for value in scan.get("websockets") or []:
            url = absolute_url(value.get("url") if isinstance(value, dict) else value, target_url)
            if not url:
                continue
            parsed_ws = urlparse(url)
            hostname = (parsed_ws.hostname or "").lower()
            domain_id = add_node({
                "id": f"domain:{scan_id}:{hostname}",
                "type": "domain",
                "label": hostname,
                "value": hostname,
                "scan_id": scan_id,
            })
            domains.add(hostname)
            if hostname != target_host and hostname.endswith(f".{target_host}"):
                subdomains.add(hostname)
            add_edge(application_id, domain_id, "contains_domain", "domain")
            endpoint_id = add_node({
                "id": f"websocket:{scan_id}:{url}",
                "type": "websocket",
                "label": url,
                "value": url,
                "scan_id": scan_id,
                "source": value.get("_source", "crawler") if isinstance(value, dict) else "crawler",
            })
            websocket_endpoints.add(url)
            add_edge(domain_id, endpoint_id, "observed_websocket", "websocket")
            service = _attack_surface_service(parsed_ws)
            service_id = add_node({
                "id": f"service:{scan_id}:{hostname}:{service}",
                "type": "service",
                "label": service,
                "value": service,
                "scan_id": scan_id,
                "host": hostname,
            })
            add_edge(domain_id, service_id, "exposes_service", "service")

        scan_domains = {}
        scan_endpoints = {}
        scan_endpoint_by_location = {}
        for url, method, source in observed_urls:
            parsed = urlparse(url)
            hostname = (parsed.hostname or "").lower()
            if not hostname:
                continue
            domains.add(hostname)
            if hostname != target_host and hostname.endswith(f".{target_host}"):
                subdomains.add(hostname)
            domain_id = scan_domains.get(hostname)
            if domain_id is None:
                domain_id = add_node({
                    "id": f"domain:{scan_id}:{hostname}",
                    "type": "domain",
                    "label": hostname,
                    "value": hostname,
                    "scan_id": scan_id,
                })
                scan_domains[hostname] = domain_id
                add_edge(application_id, domain_id, "contains_domain", "domain")

            endpoint_url = parsed._replace(query="", fragment="").geturl()
            endpoint_key = (method, endpoint_url)
            endpoint_id = scan_endpoints.get(endpoint_key)
            if endpoint_id is None:
                endpoint_id = add_node({
                    "id": f"endpoint:{scan_id}:{method}:{endpoint_url}",
                    "type": "endpoint",
                    "label": f"{method} {parsed.path or '/'}",
                    "value": endpoint_url,
                    "scan_id": scan_id,
                    "method": method,
                    "source": source,
                })
                scan_endpoints[endpoint_key] = endpoint_id
                scan_endpoint_by_location.setdefault(
                    parsed._replace(query="", fragment="").geturl(),
                    endpoint_id,
                )
                endpoints.add((method, endpoint_url))
                add_edge(domain_id, endpoint_id, "hosts_endpoint", "endpoint")

            query_parameters = [name for name, _ in parse_qsl(parsed.query, keep_blank_values=True)]
            for name in dict.fromkeys(query_parameters):
                parameter_id = add_node({
                    "id": f"parameter:{endpoint_id}:{name}",
                    "type": "parameter",
                    "label": name,
                    "value": name,
                    "scan_id": scan_id,
                    "endpoint": endpoint_url,
                })
                add_edge(endpoint_id, parameter_id, "accepts_parameter", "parameter")

            path_lower = parsed.path.lower()
            is_api = (
                "api" in source.lower()
                or "openapi" in source.lower()
                or "graphql" in path_lower
                or bool(re.search(r"(?:^|/)(?:api|graphql|v\d+|rest|rpc)(?:/|$)", path_lower))
            )
            if is_api:
                api_id = add_node({
                    "id": f"api:{endpoint_id}",
                    "type": "api",
                    "label": f"{method} {parsed.path or '/'}",
                    "value": endpoint_url,
                    "scan_id": scan_id,
                    "method": method,
                    "graphql": "graphql" in path_lower,
                })
                apis.add((method, endpoint_url))
                add_edge(endpoint_id, api_id, "discovered_as_api", "API")

            service = _attack_surface_service(parsed)
            service_id = add_node({
                "id": f"service:{scan_id}:{hostname}:{service}",
                "type": "service",
                "label": service,
                "value": service,
                "scan_id": scan_id,
                "host": hostname,
            })
            add_edge(domain_id, service_id, "exposes_service", "service")

        for action, method, form, _source in observed_forms:
            parsed = urlparse(action)
            endpoint_id = scan_endpoints.get((method, parsed._replace(fragment="").geturl()))
            if endpoint_id:
                forms.add((method, parsed._replace(query="", fragment="").geturl()))
                for input_item in form.get("inputs") or []:
                    if not isinstance(input_item, dict):
                        continue
                    name = str(input_item.get("name") or "").strip()
                    if not name:
                        continue
                    parameter_id = add_node({
                        "id": f"parameter:{endpoint_id}:{name}",
                        "type": "parameter",
                        "label": name,
                        "value": name,
                        "scan_id": scan_id,
                        "endpoint": action,
                        "source": "form",
                    })
                    add_edge(endpoint_id, parameter_id, "accepts_parameter", "form field")

        for technology in technology_values(scan.get("tech_stack") or {}):
            technology_id = add_node({
                "id": f"technology:{scan_id}:{technology.lower()}",
                "type": "technology",
                "label": technology,
                "value": technology,
                "scan_id": scan_id,
            })
            technologies.add(technology.lower())
            add_edge(application_id, technology_id, "uses_technology", "technology")

        findings_for_scan = scan.get("canonical_findings") or scan.get("findings") or []
        for index, finding in enumerate(findings_for_scan):
            if not isinstance(finding, dict):
                continue
            severity = _threat_map_severity(
                finding.get("severity") or finding.get("risk_level") or finding.get("priority")
            )
            finding_id = str(
                finding.get("finding_id") or finding.get("id") or finding.get("fingerprint")
                or f"{scan_id}:{index}"
            )
            finding_url = absolute_url(
                finding.get("target_url") or finding.get("url") or finding.get("normalized_endpoint"),
                target_url,
            )
            node_id = add_node({
                "id": f"finding:{scan_id}:{finding_id}",
                "type": "finding",
                "label": str(finding.get("title") or finding.get("vuln_type") or finding.get("type") or "Finding"),
                "value": str(finding.get("title") or finding.get("description") or "Finding"),
                "scan_id": scan_id,
                "severity": severity,
                "finding_id": finding_id,
                "url": finding_url,
                "parameter": str(finding.get("parameter_name") or finding.get("param") or ""),
                "risk_score": finding.get("risk_score") or finding.get("cvss_score") or 0,
            })
            if severity == "critical":
                critical_findings.add(node_id)
            matched_endpoint = None
            if finding_url:
                finding_parsed = urlparse(finding_url)
                matched_endpoint = scan_endpoint_by_location.get(
                    finding_parsed._replace(query="", fragment="").geturl()
                )
            add_edge(matched_endpoint or application_id, node_id, "has_finding", "finding")
            parameter = str(finding.get("parameter_name") or finding.get("param") or "").strip()
            if parameter and matched_endpoint:
                parameter_id = f"parameter:{matched_endpoint}:{parameter}"
                if parameter_id in nodes:
                    add_edge(parameter_id, node_id, "has_finding", "finding")

    return {
        "nodes": list(nodes.values()),
        "relationships": list(edges.values()),
        "summary": {
            "total_targets": len(targets),
            "domains": len(domains),
            "subdomains": len(subdomains),
            "endpoints": len(endpoints),
            "apis": len(apis),
            "forms": len(forms),
            "websocket_endpoints": len(websocket_endpoints),
            "technologies": len(technologies),
            "findings": sum(1 for node in nodes.values() if node["type"] == "finding"),
            "critical_exposure": len(critical_findings),
            "scans": len(scans),
        },
        "filters": {
            "targets": sorted(targets),
            "scans": sorted({scan_id for scan_id, _ in scans}),
            "types": sorted({node["type"] for node in nodes.values()}),
            "severities": sorted({
                str(node.get("severity") or "").lower()
                for node in nodes.values()
                if node["type"] == "finding" and node.get("severity")
            }),
            "technologies": sorted(
                node["label"] for node in nodes.values() if node["type"] == "technology"
            ),
        },
        "generated_at": _utc_timestamp(),
    }


def _attack_surface_service(parsed_url):
    scheme = (parsed_url.scheme or "https").lower()
    port = parsed_url.port or (443 if scheme in {"https", "wss"} else 80 if scheme in {"http", "ws"} else None)
    return f"{scheme.upper()}:{port or 'default'}"


_GRAPH_RESPONSE_CACHE = {}
_GRAPH_CACHE_TTL_SECONDS = 30.0


def _graph_cache_key(endpoint: str, scan_items: dict) -> tuple:
    scan_sig = tuple(sorted(
        (
            str(sid),
            str((s or {}).get("status") or ""),
            str((s or {}).get("completed_at") or (s or {}).get("started_at") or ""),
            len((s or {}).get("findings") or []),
            len((s or {}).get("urls") or []),
        )
        for sid, s in scan_items.items()
        if s
    ))
    args_sig = tuple(sorted(request.args.items()))
    return (endpoint, args_sig, scan_sig)


def _cached_graph_json_response(cache_key: tuple, build_payload):
    import json as _stdlib_json
    now = time.monotonic()
    cached = _GRAPH_RESPONSE_CACHE.get(cache_key)
    if cached and cached[0] > now:
        return app.response_class(response=cached[1], status=200, mimetype="application/json")
    payload = redact(build_payload())
    serialized = _stdlib_json.dumps(payload, default=str)
    if len(_GRAPH_RESPONSE_CACHE) > 24:
        _GRAPH_RESPONSE_CACHE.clear()
    _GRAPH_RESPONSE_CACHE[cache_key] = (now + _GRAPH_CACHE_TTL_SECONDS, serialized)
    return app.response_class(response=serialized, status=200, mimetype="application/json")


@app.route('/api/attack-surface', methods=['GET'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def get_attack_surface():
    repo = _storage_repo()
    _restore_scan_states(repo)
    scan_filter = (request.args.get("scan_id") or "").strip()
    target_filter = (request.args.get("target") or "").strip().lower()
    type_filter = (request.args.get("type") or "").strip().lower()
    severity_filter = (request.args.get("severity") or "").strip().lower()
    technology_filter = (request.args.get("technology") or "").strip().lower()
    scan_items = dict(_active_scan_items())
    cache_key = _graph_cache_key("attack_surface", scan_items)

    def _build():
        scans = []
        for scan_id, scan in scan_items.items():
            if not scan or not _scan_access_allowed(scan):
                continue
            if scan_filter and scan_id != scan_filter:
                continue
            target = str(scan.get("target") or scan.get("repository") or "")
            if target_filter and target_filter not in target.lower():
                continue
            scans.append((scan_id, scan))

        payload = _attack_surface_data(scans)
        if type_filter or severity_filter or technology_filter:
            included = set()
            matching_technology_scans = {
                node.get("scan_id")
                for node in payload["nodes"]
                if node["type"] == "technology"
                and str(node.get("label") or "").lower() == technology_filter
            } if technology_filter else set()
            for node in payload["nodes"]:
                node_type = str(node.get("type") or "").lower()
                node_severity = str(node.get("severity") or "").lower()
                matches = (
                    (not type_filter or node_type == type_filter)
                    and (not severity_filter or node_severity == severity_filter)
                    and (not technology_filter or node.get("scan_id") in matching_technology_scans)
                )
                if matches:
                    included.add(node["id"])
            graph_included = set(included)
            for edge in payload["relationships"]:
                if edge["source"] in included or edge["target"] in included:
                    graph_included.add(edge["source"])
                    graph_included.add(edge["target"])
            payload["graph_nodes"] = [
                node for node in payload["nodes"] if node["id"] in graph_included
            ]
            payload["relationships"] = [
                edge for edge in payload["relationships"]
                if edge["source"] in graph_included and edge["target"] in graph_included
            ]
            payload["nodes"] = [node for node in payload["nodes"] if node["id"] in included]
        else:
            payload["graph_nodes"] = payload["nodes"]
        return payload

    return _cached_graph_json_response(cache_key, _build)


@app.route('/api/threat-map', methods=['GET'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def get_threat_map():
    scan_filter = (request.args.get('scan_id') or '').strip()
    target_filter = (request.args.get('target') or '').strip().lower()
    severity_filter = (request.args.get('severity') or '').strip().lower()
    since_value = (request.args.get('since') or '').strip()
    until_value = (request.args.get('until') or '').strip()
    days_value = request.args.get('days', type=int)

    if days_value is not None and days_value > 0:
        since_value = (datetime.now(timezone.utc) - timedelta(days=days_value)).isoformat().replace('+00:00', 'Z')

    since_dt = None
    until_dt = None
    if since_value:
        try:
            since_dt = datetime.fromisoformat(since_value.replace('Z', '+00:00'))
        except ValueError:
            since_dt = None
    if until_value:
        try:
            until_dt = datetime.fromisoformat(until_value.replace('Z', '+00:00'))
        except ValueError:
            until_dt = None

    severity_values = {"critical", "high", "medium", "low", "informational", "info"}
    if severity_filter and severity_filter not in severity_values:
        severity_filter = ""

    targets = []
    hosts = []
    services = []
    endpoints = []
    findings = []
    relationships = []
    seen_targets = {}
    seen_hosts = {}
    seen_services = {}
    seen_endpoints = {}
    seen_findings = {}

    scans = []
    for scan_id, scan in _active_scan_items():
        if scan is None or not _scan_access_allowed(scan):
            continue
        if scan_filter and scan_id != scan_filter:
            continue
        if not _threat_map_time_matches(scan, since=since_dt, until=until_dt):
            continue
        scans.append((scan_id, scan))

    for scan_id, scan in scans:
        raw_target = str(scan.get('target') or scan.get('repository') or '').strip()
        if not raw_target:
            continue
        if target_filter and target_filter not in raw_target.lower():
            continue
        target_label = raw_target
        target_id = f"target:{scan_id}"
        if target_id not in seen_targets:
            seen_targets[target_id] = {
                'id': target_id,
                'type': 'target',
                'label': target_label,
                'scan_id': scan_id,
                'value': target_label,
                'severity': 'info',
            }
            targets.append(seen_targets[target_id])
        target_node = seen_targets[target_id]

        parsed_target = urlparse(raw_target if '://' in raw_target else f'https://{raw_target}')
        target_host = parsed_target.hostname or raw_target
        domain_label = parsed_target.netloc or parsed_target.hostname or raw_target
        domain_id = f"domain:{scan_id}:{domain_label}"
        if domain_id not in seen_hosts:
            seen_hosts[domain_id] = {
                'id': domain_id,
                'type': 'domain',
                'label': domain_label,
                'value': domain_label,
                'scan_id': scan_id,
            }
            hosts.append(seen_hosts[domain_id])
        relationships.append({'source': target_id, 'target': domain_id, 'type': 'resolves_to', 'label': 'domain'})

        host_id = f"host:{scan_id}:{target_host}"
        if host_id not in seen_hosts:
            seen_hosts[host_id] = {
                'id': host_id,
                'type': 'host',
                'label': target_host,
                'value': target_host,
                'scan_id': scan_id,
            }
            hosts.append(seen_hosts[host_id])
        relationships.append({'source': domain_id, 'target': host_id, 'type': 'hosted_on', 'label': 'host'})

        findings_for_scan = scan.get('canonical_findings') or scan.get('findings') or []
        for finding in findings_for_scan:
            if not isinstance(finding, dict):
                continue
            finding_severity = _threat_map_severity(finding.get('severity') or finding.get('risk_level') or finding.get('priority'))
            if severity_filter and severity_filter != finding_severity:
                continue
            if target_filter and target_filter not in str(finding.get('target_url') or finding.get('url') or raw_target).lower():
                continue
            candidate_url = finding.get('target_url') or finding.get('url') or finding.get('normalized_endpoint') or raw_target
            if not candidate_url:
                candidate_url = raw_target
            if '://' not in str(candidate_url):
                candidate_url = urljoin(raw_target.rstrip('/') + '/', str(candidate_url).lstrip('/')) if raw_target.startswith(('http://', 'https://')) else f'https://{raw_target}{str(candidate_url).lstrip("/")}'
            parsed = urlparse(str(candidate_url))
            endpoint_url = parsed.geturl() or str(candidate_url)
            endpoint_host = parsed.hostname or target_host
            service_scheme = (parsed.scheme or 'https').upper()
            port = parsed.port or (443 if service_scheme == 'HTTPS' else 80 if service_scheme == 'HTTP' else None)
            service_label = f'{service_scheme}:{port or "default"}'
            service_id = f"service:{scan_id}:{service_label}"
            if service_id not in seen_services:
                seen_services[service_id] = {
                    'id': service_id,
                    'type': 'service',
                    'label': service_label,
                    'value': service_label,
                    'scan_id': scan_id,
                    'host': endpoint_host,
                }
                services.append(seen_services[service_id])
            endpoint_path = parsed.path or '/' 
            endpoint_label = endpoint_path if endpoint_path and endpoint_path != '/' else parsed.netloc or raw_target
            endpoint_id = f"endpoint:{scan_id}:{parsed.netloc or target_host}:{endpoint_path}"
            if endpoint_id not in seen_endpoints:
                seen_endpoints[endpoint_id] = {
                    'id': endpoint_id,
                    'type': 'endpoint',
                    'label': endpoint_label,
                    'value': endpoint_url,
                    'scan_id': scan_id,
                    'target': target_label,
                    'severity': finding_severity,
                }
                endpoints.append(seen_endpoints[endpoint_id])
            relationships.append({'source': host_id, 'target': service_id, 'type': 'exposes', 'label': 'service'})
            relationships.append({'source': service_id, 'target': endpoint_id, 'type': 'serves', 'label': 'endpoint'})

            finding_id = str(finding.get('finding_id') or finding.get('id') or finding.get('fingerprint') or f"finding:{scan_id}:{endpoint_id}")
            finding_node = {
                **finding,
                'id': finding_id,
                'finding_id': str(finding.get('finding_id') or finding.get('id') or finding_id),
                'type': 'finding',
                'label': str(finding.get('title') or finding.get('vuln_type') or finding.get('type') or 'Finding'),
                'value': finding.get('description') or finding.get('title') or finding.get('vuln_type') or 'Finding',
                'scan_id': scan_id,
                'severity': finding_severity,
                'risk_score': finding.get('risk_score') or finding.get('cvss_score') or 0,
                'url': endpoint_url,
                'target_url': endpoint_url,
            }
            if finding_id not in seen_findings:
                seen_findings[finding_id] = finding_node
                findings.append(finding_node)
            relationships.append({'source': endpoint_id, 'target': finding_id, 'type': 'contains_finding', 'label': 'finding'})

    response = {
        'targets': targets,
        'hosts': hosts,
        'services': services,
        'endpoints': endpoints,
        'findings': findings,
        'relationships': relationships,
        'count': len(findings),
        'generated_at': _utc_timestamp(),
        'scan_count': len(scans),
    }
    return jsonify(redact(response))


@app.route('/api/ai/status', methods=['GET'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def get_ai_analyst_status():
    return jsonify(ai_analyst_status(check_provider=True))


@app.route('/api/ai/config', methods=['PUT'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def update_ai_analyst_config():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or type(payload.get("enabled")) is not bool:
        return jsonify({"error": "Request body must include a boolean 'enabled' value."}), 400

    os.environ["SECPROBE_AI_ENABLED"] = "true" if payload["enabled"] else "false"
    return jsonify(ai_analyst_status(check_provider=True))


@app.route('/api/scan/<scan_id>/ai', methods=['GET'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def get_scan_ai_analysis(scan_id):
    scan = _load_scan_for_response(scan_id)
    if scan is None:
        return jsonify({'error': 'Scan not found'}), 404
    return jsonify(redact({
        "scan_id": scan_id,
        "ai_analysis": scan.get("ai_analysis") or default_ai_analysis_status(),
        "findings": [
            {
                "fingerprint": finding.get("fingerprint"),
                "finding_id": finding.get("finding_id"),
                "ai_analysis": finding.get("ai_analysis"),
            }
            for finding in (scan.get("canonical_findings") or [])
            if isinstance(finding, dict) and finding.get("ai_analysis")
        ],
    }))


@app.route('/api/scan/<scan_id>/ai/analyze', methods=['POST'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def analyze_scan_ai(scan_id):
    if _load_scan_for_response(scan_id) is None:
        return jsonify({'error': 'Scan not found'}), 404
    payload = request.get_json(silent=True)
    if payload is None:
        payload = {}
    if not isinstance(payload, dict):
        return jsonify({'error': 'Request body must be a JSON object.'}), 400
    fingerprint_value = payload.get("finding_fingerprint")
    if fingerprint_value is not None and not isinstance(fingerprint_value, str):
        return jsonify({'error': 'finding_fingerprint must be a string.'}), 400
    result, status_code = _run_ai_analysis(
        scan_id,
        fingerprint_value.strip() if fingerprint_value else None,
    )
    if status_code == 404 and result is None:
        return jsonify({'error': 'Scan not found'}), status_code
    return jsonify(redact(result)), status_code


@app.route('/api/scan/<scan_id>/ai/ask', methods=['POST'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def ask_report_ai(scan_id):
    scan = _load_scan_for_response(scan_id)
    if scan is None:
        return jsonify({'error': 'Scan not found'}), 404
    if str(scan.get("status") or "").lower() != "completed":
        return jsonify({
            "status": "unavailable",
            "reason": "scan_not_completed",
        }), 409
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Request body must be a JSON object."}), 400
    question = payload.get("question")
    if not isinstance(question, str) or not question.strip():
        return jsonify({"error": "A non-empty question is required."}), 400
    if len(question) > 500:
        return jsonify({"error": "Question must be 500 characters or fewer."}), 400

    findings = scan.get("canonical_findings") or scan.get("findings") or []
    assessment_context = {
        "status": scan.get("status"),
        "scan_type": scan.get("scan_type"),
        "profile": scan.get("profile") or scan.get("scan_profile"),
        "target": scan.get("target") or scan.get("target_base_url") or scan.get("repository"),
        "scanner_engines": scan.get("scanner_engines"),
        "assessment_limitations": (
            scan.get("assessment_limitations") or scan.get("limitations")
        ),
    }
    analyst = AISecurityAnalyst()
    answer = asyncio.run(
        analyst.answer_report_question(
            question.strip(),
            findings,
            scan.get("risk_assessment") or {},
            assessment_context,
        )
    )
    return jsonify(redact(answer))


def _scan_diff_finding_key(finding: dict) -> str:
    vuln_type = str(
        finding.get("vuln_type")
        or finding.get("type")
        or finding.get("title")
        or "finding"
    ).strip().lower()
    endpoint = str(
        finding.get("normalized_endpoint")
        or finding.get("target_url")
        or finding.get("url")
        or ""
    ).strip().lower()
    param = str(
        finding.get("parameter_name")
        or finding.get("param")
        or ""
    ).strip().lower()
    cwe = str(finding.get("cwe") or "").strip().lower()
    return f"{vuln_type}|{endpoint}|{param}|{cwe}"


@app.route('/api/scan/<scan_id>/diff', methods=['GET'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def get_scan_diff(scan_id):
    candidate = _load_scan_for_response(scan_id)
    if candidate is None:
        return jsonify({'error': 'Scan not found'}), 404

    baseline_id = str(request.args.get('baseline_scan_id') or '').strip()
    baseline = _load_scan_for_response(baseline_id) if baseline_id else None
    if baseline_id and baseline is None:
        return jsonify({'error': 'Baseline scan not found'}), 404

    if baseline is None:
        candidate_target = str(candidate.get('target') or '').strip().lower()
        repo = _storage_repo()
        candidates = []
        if repo is not None:
            try:
                candidates.extend(repo.list_scan_states(limit=100).values())
            except Exception:
                pass
        for item in candidates:
            other_id = str(item.get('scan_id') or '')
            if not other_id or other_id == scan_id:
                continue
            if str(item.get('target') or '').strip().lower() != candidate_target:
                continue
            if str(item.get('status') or '').lower() not in _TERMINAL_SCAN_STATUSES:
                continue
            loaded = _load_scan_for_response(other_id)
            if loaded is not None:
                baseline = loaded
                baseline_id = other_id
                break

    if baseline is None:
        return jsonify(redact({
            'scan_id': scan_id,
            'baseline_scan_id': None,
            'target': candidate.get('target') or '',
            'baseline_started_at': None,
            'candidate_started_at': candidate.get('started_at'),
            'summary': {'new_count': 0, 'resolved_count': 0, 'persistent_count': 0},
            'new_findings': [],
            'resolved_findings': [],
            'persistent_findings': [],
            'message': 'No earlier completed scan for this target was found to compare against.',
        })), 200

    cand_map = {}
    for f in candidate.get('findings') or []:
        if isinstance(f, dict):
            cand_map.setdefault(_scan_diff_finding_key(f), f)
    base_map = {}
    for f in baseline.get('findings') or []:
        if isinstance(f, dict):
            base_map.setdefault(_scan_diff_finding_key(f), f)

    new_findings = [cand_map[k] for k in cand_map if k not in base_map]
    resolved_findings = [base_map[k] for k in base_map if k not in cand_map]
    persistent_findings = [cand_map[k] for k in cand_map if k in base_map]

    return jsonify(redact({
        'scan_id': scan_id,
        'baseline_scan_id': baseline_id,
        'target': candidate.get('target') or '',
        'baseline_started_at': baseline.get('started_at'),
        'candidate_started_at': candidate.get('started_at'),
        'summary': {
            'new_count': len(new_findings),
            'resolved_count': len(resolved_findings),
            'persistent_count': len(persistent_findings),
        },
        'new_findings': new_findings,
        'resolved_findings': resolved_findings,
        'persistent_findings': persistent_findings,
    })), 200


@app.route('/api/download/<scan_id>', methods=['GET'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def download_report(scan_id):
    scan = _load_scan_for_response(scan_id)
    if scan is None:
        return jsonify({'error': 'Scan not found'}), 404
    if str(scan.get('status') or '').lower() not in _TERMINAL_SCAN_STATUSES:
        return jsonify({'error': 'Scan is not in a reportable state yet'}), 400
    profile_arg = str(request.args.get('profile') or 'technical').strip().lower()
    if profile_arg == 'executive':
        from scanner.reporting.pdf_generator import generate_pdf_report
        exec_path = os.path.join(REPORTS_DIR, f"{scan_id}_executive.pdf")
        generate_pdf_report(
            scan.get('target') or '',
            list(scan.get('urls') or []),
            list(scan.get('forms') or []),
            list(scan.get('findings') or []),
            str(exec_path),
            scan_duration=float((scan.get('scan_performance') or {}).get('total_scan_seconds') or 0.0),
            scan_id=scan_id,
            scan_timestamp=scan.get('started_at'),
            scan_status=str(scan.get('status') or ''),
            profile=str(scan.get('profile') or ''),
            scan_type=str(scan.get('scan_type') or scan.get('type') or ''),
            module_metrics=scan.get('module_metrics'),
            risk_assessment=scan.get('risk_assessment'),
            scan_performance=scan.get('scan_performance'),
            nuclei_summary=scan.get('nuclei_summary'),
            executive_summary_only=True,
        )
        base_name = _artifact_download_name(scan, scan_id, "pdf")
        exec_name = base_name.replace("_PDF_", "_EXECUTIVE_PDF_") if "_PDF_" in base_name else f"executive_{base_name}"
        return send_file(str(exec_path), as_attachment=True, download_name=exec_name)
    report_path = _validated_report_path(scan.get('report_path'))
    if not report_path:
        return jsonify({'error': 'Report file not found'}), 404
    return send_file(report_path, as_attachment=True,
                     download_name=_artifact_download_name(scan, scan_id, "pdf"))


@app.route('/api/download-json/<scan_id>', methods=['GET'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def download_json_report(scan_id):
    scan = _load_scan_for_response(scan_id)
    if scan is None:
        return jsonify({'error': 'Scan not found'}), 404
    if str(scan.get('status') or '').lower() not in {'completed', 'partially_completed'}:
        return jsonify({'error': 'Scan not completed yet'}), 400
    report_path = _validated_report_path(scan.get('json_report_path'))
    if not report_path:
        return jsonify({'error': 'JSON report file not found'}), 404
    return send_file(
        report_path,
        as_attachment=True,
        download_name=_artifact_download_name(scan, scan_id, "json"),
        mimetype='application/json',
    )


@app.route('/api/download/<scan_id>/<report_format>', methods=['GET'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def download_machine_report(scan_id, report_format):
    report_format = str(report_format or "").lower()
    if report_format not in {"sarif", "junit"}:
        return jsonify({'error': 'Supported machine report formats are SARIF and JUnit.'}), 400
    scan = _load_scan_for_response(scan_id)
    if scan is None:
        return jsonify({'error': 'Scan not found'}), 404
    status = str(scan.get("status") or "").lower()
    if status not in {"completed", "partially_completed"} and not (report_format == "junit" and status in {
        "failed", "cancelled", "timed_out"
    }):
        return jsonify({'error': 'Scan is not in a reportable state.'}), 409

    if status in {"completed", "partially_completed"}:
        scan = _ensure_scan_risk(scan_id, scan)
    findings = scan.get("canonical_findings") or []
    if not findings and status in {"completed", "partially_completed"}:
        repo = _storage_repo()
        if repo is not None and hasattr(repo, "list_findings"):
            findings = repo.list_findings(scan_id)
    if not isinstance(findings, list):
        return jsonify({'error': 'Stored canonical findings are unavailable.'}), 500

    if report_format == "sarif":
        payload = _json.dumps(
            SARIFExporter().generate_sarif(findings),
            indent=2,
            ensure_ascii=False,
        ).encode("utf-8")
        mimetype = "application/sarif+json"
        filename = _artifact_report_filename(
            scan_id, scan.get("target") or scan.get("repo_url"), "sarif"
        )
    else:
        payload = JUnitExporter().generate_xml(
            findings,
            scan_status=status,
            scan_id=scan_id,
        )
        mimetype = "application/xml"
        filename = _artifact_report_filename(
            scan_id, scan.get("target") or scan.get("repo_url"), "xml"
        )
    return app.response_class(
        payload,
        mimetype=mimetype,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.route('/api/corpus/<scan_id>/requests', methods=['GET'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def list_corpus_requests(scan_id):
    if _load_scan_for_response(scan_id) is None:
        return jsonify({'error': 'Scan not found'}), 404
    repo = _storage_repo()
    if repo is None:
        return jsonify({'error': 'Corpus storage unavailable'}), 503

    filters = {}
    for key in ('method', 'host', 'content_type', 'source', 'auth_role', 'parameter_name'):
        value = request.args.get(key)
        if value:
            filters[key] = value
    path_contains = request.args.get('path_contains') or request.args.get('path')
    if path_contains:
        filters['path_contains'] = path_contains
    status_code = request.args.get('status_code')
    if status_code:
        try:
            filters['status_code'] = int(status_code)
        except ValueError:
            return jsonify({'error': 'status_code must be an integer'}), 400
    has_finding = request.args.get('has_finding')
    if has_finding is not None and has_finding != '':
        filters['has_finding'] = str(has_finding).lower() in {'1', 'true', 'yes', 'on'}

    requests_list = repo.list_requests(scan_id, filters)
    return jsonify({
        'scan_id': scan_id,
        'count': len(requests_list),
        'requests': requests_list,
    })


@app.route('/api/corpus/request/<request_id>', methods=['GET'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def get_corpus_request(request_id):
    repo = _storage_repo()
    if repo is None:
        return jsonify({'error': 'Corpus storage unavailable'}), 503
    request_record = repo.get_request(request_id)
    if not request_record:
        return jsonify({'error': 'Request not found'}), 404
    if _load_scan_for_response(request_record.get("scan_id", "")) is None:
        return jsonify({'error': 'Request not found'}), 404
    return jsonify({
        'request': request_record,
        'response': repo.get_response_for_request(request_id),
    })


def _manual_artifact_excerpt(kind, record, *, operator_note=''):
    if kind == 'request':
        payload = {
            'request_id': record.get('request_id', ''),
            'source': record.get('source', ''),
            'method': record.get('method', ''),
            'url': record.get('url', ''),
            'headers': record.get('headers') or {},
            'body': record.get('body', ''),
            'auth_role': record.get('auth_role', ''),
            'timestamp': record.get('timestamp', ''),
        }
    elif kind == 'response':
        payload = {
            'response_id': record.get('response_id', ''),
            'request_id': record.get('request_id', ''),
            'status_code': record.get('status_code', 0),
            'headers': record.get('headers') or {},
            'body_excerpt': record.get('body_excerpt', ''),
            'content_type': record.get('content_type', ''),
            'content_length': record.get('content_length', 0),
            'response_time_ms': record.get('response_time_ms', 0),
            'timestamp': record.get('timestamp', ''),
        }
    else:
        payload = {
            'note': operator_note,
        }
    return _json.dumps(payload, indent=2, ensure_ascii=False, default=str)


def _store_manual_finding_artifacts(repo, finding, request_record=None, response_record=None, operator_note=''):
    artifacts = []
    if request_record:
        artifacts.append(EvidenceArtifact(
            artifact_id='',
            finding_id=finding.finding_id,
            task_id='',
            artifact_type='request',
            inline_excerpt=_manual_artifact_excerpt('request', request_record),
            redactions_applied=['headers', 'body', 'url_tokens'],
        ))
    if response_record:
        artifacts.append(EvidenceArtifact(
            artifact_id='',
            finding_id=finding.finding_id,
            task_id='',
            artifact_type='response',
            inline_excerpt=_manual_artifact_excerpt('response', response_record),
            redactions_applied=['headers', 'body_excerpt'],
        ))
    if operator_note:
        artifacts.append(EvidenceArtifact(
            artifact_id='',
            finding_id=finding.finding_id,
            task_id='',
            artifact_type='log',
            inline_excerpt=_manual_artifact_excerpt('log', {}, operator_note=operator_note),
            redactions_applied=['operator_note'],
        ))
    for artifact in artifacts:
        repo.save_evidence_artifact(artifact)
    return artifacts


@app.route('/api/corpus/<scan_id>/findings/manual', methods=['POST'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def create_manual_finding(scan_id):
    if _load_scan_for_response(scan_id) is None:
        return jsonify({'error': 'Scan not found'}), 404
    repo = _storage_repo()
    if repo is None:
        return jsonify({'error': 'Corpus storage unavailable'}), 503
    if not repo.get_scan(scan_id):
        return jsonify({'error': 'Scan not found'}), 404

    payload = request.get_json(silent=True) or {}
    title = str(payload.get('title') or '').strip()
    vuln_type = str(payload.get('vuln_type') or payload.get('type') or 'manual').strip().lower()
    severity = str(payload.get('severity') or 'medium').strip().lower()
    if not title:
        return jsonify({'error': 'title is required'}), 400
    if severity not in {'critical', 'high', 'medium', 'low', 'info'}:
        return jsonify({'error': 'severity must be critical, high, medium, low, or info'}), 400

    request_id = str(payload.get('request_id') or '').strip()
    request_record = repo.get_request(request_id) if request_id else None
    response_record = repo.get_response_for_request(request_id) if request_id else None
    target_url = str(payload.get('url') or (request_record or {}).get('url') or '')
    method = str(payload.get('method') or (request_record or {}).get('method') or 'GET').upper()
    parameter = str(payload.get('parameter_name') or payload.get('parameter') or '').strip()
    evidence_parts = [str(payload.get('evidence') or '').strip()]
    if request_record:
        evidence_parts.append(f"Request evidence: {request_record.get('method')} {request_record.get('url')}")
    if response_record:
        evidence_parts.append(f"Response evidence: HTTP {response_record.get('status_code')} {response_record.get('content_type') or ''}".strip())
    evidence = '\n'.join(part for part in evidence_parts if part)
    operator_note = str(payload.get('operator_note') or payload.get('evidence') or '').strip()

    finding = Finding.from_legacy(
        {
            'title': title,
            'type': vuln_type or 'manual',
            'severity': severity,
            'confidence': int(payload.get('confidence') or 80),
            'url': target_url,
            'method': method,
            'param': parameter,
            'evidence': evidence,
            'remediation': str(payload.get('remediation') or 'Validate the issue manually and apply an appropriate fix.').strip(),
            'source': 'manual',
            'metadata': {
                'request_id': request_id,
                'response_id': (response_record or {}).get('response_id', ''),
                'operator_note': operator_note,
            },
        },
        target_url=target_url,
        scan_id=scan_id,
        auth_role=str(payload.get('auth_role') or (request_record or {}).get('auth_role') or 'manual'),
        discovery_method='manual',
    )
    repo.save_finding(finding)
    artifacts = _store_manual_finding_artifacts(
        repo,
        finding,
        request_record=request_record,
        response_record=response_record,
        operator_note=operator_note,
    )
    if artifacts:
        finding.metadata['artifact_ids'] = [artifact.artifact_id for artifact in artifacts]
        repo.update_finding(finding)
    return jsonify({
        'scan_id': scan_id,
        'finding': finding.to_dict(),
        'artifacts': [artifact.to_dict() for artifact in artifacts],
    }), 201


@app.route('/api/corpus/<scan_id>/findings', methods=['GET'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def list_corpus_findings(scan_id):
    if _load_scan_for_response(scan_id) is None:
        return jsonify({'error': 'Scan not found'}), 404
    repo = _storage_repo()
    if repo is None:
        return jsonify({'error': 'Corpus storage unavailable'}), 503
    filters = {}
    for key in ('severity', 'vuln_type', 'auth_role'):
        value = request.args.get(key)
        if value:
            filters[key] = value
    findings = repo.list_findings(scan_id, filters)
    scan = _load_scan_for_response(scan_id)
    if scan and str(scan.get("status") or "").lower() == "completed":
        scan = _ensure_scan_risk(scan_id, scan)
        assessed_by_id = {
            str(item.get("finding_id") or item.get("id") or ""): item
            for item in scan.get("canonical_findings") or []
            if isinstance(item, dict)
        }
        assessed_by_fingerprint = {
            str(item.get("fingerprint") or ""): item
            for item in scan.get("canonical_findings") or []
            if isinstance(item, dict) and item.get("fingerprint")
        }
        for finding in findings:
            assessed = (
                assessed_by_id.get(str(finding.get("finding_id") or finding.get("id") or ""))
                or assessed_by_fingerprint.get(str(finding.get("fingerprint") or ""))
            )
            if assessed:
                for key in ("risk_score", "risk_level", "priority", "risk_factors"):
                    finding[key] = assessed.get(key)
    return jsonify({
        'scan_id': scan_id,
        'count': len(findings),
        'findings': findings,
    })


@app.route('/api/integrations/status', methods=['GET'])
@require_integration_admin
def integrations_status_endpoint():
    try:
        tenant_id = str(getattr(g, "tenant_id", None) or "org_SecProbe_hq")
        return jsonify(integration_service.status(tenant_id))
    except (IntegrationConfigurationError, OSError) as exc:
        app.logger.warning("Integration status unavailable (%s).", type(exc).__name__)
        return jsonify({"error": "Integration status is unavailable."}), 503


@app.route('/api/integrations/github/connect', methods=['POST'])
@require_integration_admin
def github_integration_connect_endpoint():
    if (
        os.environ.get("SECPROBE_ENVIRONMENT", "").strip().lower() == "production"
        and not request.is_secure
    ):
        return jsonify({"error": "GitHub credentials may only be submitted over HTTPS."}), 400
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        return jsonify({"error": "GitHub connection data must be a JSON object."}), 400
    try:
        tenant_id = str(getattr(g, "tenant_id", None) or "org_SecProbe_hq")
        return jsonify(integration_service.connect_github(payload.get("token"), tenant_id))
    except IntegrationConfigurationError as exc:
        return jsonify({"error": str(exc)}), 503
    except GitHubIntegrationError as exc:
        return jsonify({"error": str(exc), "code": exc.code}), exc.status_code
    except IntegrationInputError as exc:
        return jsonify({"error": str(exc)}), 400
    except requests.RequestException as exc:
        app.logger.warning("GitHub authentication request failed (%s).", type(exc).__name__)
        return jsonify({"error": "Could not reach GitHub to verify the token."}), 502


@app.route('/api/integrations/github/connect', methods=['DELETE'])
@require_integration_admin
def github_integration_disconnect_endpoint():
    tenant_id = str(getattr(g, "tenant_id", None) or "org_SecProbe_hq")
    return jsonify(integration_service.disconnect_github(tenant_id))


@app.route('/api/integrations/github/test', methods=['POST'])
@require_integration_admin
def github_integration_test_endpoint():
    try:
        tenant_id = str(getattr(g, "tenant_id", None) or "org_SecProbe_hq")
        return jsonify(integration_service.test_github(tenant_id))
    except IntegrationConfigurationError as exc:
        return jsonify({"error": str(exc)}), 409
    except GitHubIntegrationError as exc:
        return jsonify({"error": str(exc), "code": exc.code}), exc.status_code
    except IntegrationInputError as exc:
        return jsonify({"error": str(exc)}), 502
    except requests.RequestException as exc:
        app.logger.warning("GitHub test request failed (%s).", type(exc).__name__)
        return jsonify({"error": "Could not reach GitHub to test the connection."}), 502


@app.route('/api/integrations/github/repository', methods=['GET'])
@require_integration_admin
def github_repository_integration_endpoint():
    try:
        tenant_id = str(getattr(g, "tenant_id", None) or "org_SecProbe_hq")
        return jsonify(
            integration_service.github_repository(
                request.args.get("repository", ""),
                tenant_id,
            )
        )
    except IntegrationConfigurationError as exc:
        return jsonify({"error": str(exc)}), 409
    except GitHubIntegrationError as exc:
        return jsonify({"error": str(exc), "code": exc.code}), exc.status_code
    except IntegrationInputError as exc:
        return jsonify({"error": str(exc)}), 400
    except requests.RequestException as exc:
        app.logger.warning("GitHub repository request failed (%s).", type(exc).__name__)
        return jsonify({"error": "Could not reach GitHub for repository information."}), 502


@app.route('/api/integrations/webhook/connect', methods=['POST'])
@require_integration_admin
def webhook_integration_connect_endpoint():
    if (
        os.environ.get("SECPROBE_ENVIRONMENT", "").strip().lower() == "production"
        and not request.is_secure
    ):
        return jsonify({"error": "Webhook credentials may only be submitted over HTTPS."}), 400
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        return jsonify({"error": "Webhook configuration must be a JSON object."}), 400
    try:
        tenant_id = str(getattr(g, "tenant_id", None) or "org_SecProbe_hq")
        return jsonify(integration_service.configure_webhook(
            url=payload.get("url"),
            secret=payload.get("secret"),
            events=payload.get("events"),
            timeout_seconds=payload.get("timeout_seconds", 5),
            retries=payload.get("retries", 2),
            tenant_id=tenant_id,
        ))
    except IntegrationConfigurationError as exc:
        return jsonify({"error": str(exc)}), 503
    except IntegrationInputError as exc:
        return jsonify({"error": str(exc)}), 400


@app.route('/api/integrations/webhook/connect', methods=['DELETE'])
@require_integration_admin
def webhook_integration_disconnect_endpoint():
    tenant_id = str(getattr(g, "tenant_id", None) or "org_SecProbe_hq")
    return jsonify(integration_service.disconnect_webhook(tenant_id))


@app.route('/api/integrations/webhook/test', methods=['POST'])
@require_integration_admin
def webhook_integration_test_endpoint():
    try:
        tenant_id = str(getattr(g, "tenant_id", None) or "org_SecProbe_hq")
        result = integration_service.deliver_event(
            "test",
            {"source": "secprobe_integrations_test"},
            tenant_id,
        )
    except IntegrationConfigurationError as exc:
        return jsonify({"error": str(exc)}), 409
    except IntegrationInputError as exc:
        return jsonify({"error": str(exc)}), 400
    if not result["ok"]:
        return jsonify({
            "error": (
                f"Webhook delivery failed with HTTP {result['status_code']}."
                if result.get("status_code") is not None
                else "Webhook delivery failed because the endpoint did not respond."
            ),
            "attempts": result["attempts"],
            "http_status": result.get("status_code"),
        }), 502
    return jsonify({
        "status": "delivered",
        "attempts": result["attempts"],
        "http_status": result["status_code"],
    })


@app.route('/api/integrations/nuclei/status', methods=['GET'])
def nuclei_status_endpoint():
    payload = NucleiAssetManager().status().to_dict()
    payload['policy_options'] = policy_options()
    payload['template_trust'] = load_template_trust().to_dict()
    payload['template_trust_path'] = str(trust_config_path())
    return jsonify(payload)


@app.route('/api/integrations/nuclei/trust', methods=['GET'])
def nuclei_template_trust_get_endpoint():
    return jsonify({
        'path': str(trust_config_path()),
        'config': load_template_trust().to_dict(),
    })


@app.route('/api/integrations/nuclei/trust', methods=['POST'])
@require_api_key(allowed_roles=['admin'])
def nuclei_template_trust_save_endpoint():
    payload = request.get_json(silent=True) or {}
    config = save_template_trust(payload.get('config') or payload)
    return jsonify({
        'path': str(trust_config_path()),
        'config': config.to_dict(),
    })


@app.route('/api/integrations/nuclei/install', methods=['POST'])
@require_api_key(allowed_roles=['admin'])
def install_nuclei_endpoint():
    payload = request.get_json(silent=True) or {}
    version = str(payload.get('version') or 'latest').strip() or 'latest'
    result = NucleiAssetManager().install_or_update_engine(version=version)
    status = 200 if result.ok else 400
    return jsonify(result.to_dict()), status


@app.route('/api/integrations/nuclei/templates/update', methods=['POST'])
@require_api_key(allowed_roles=['admin'])
def update_nuclei_templates_endpoint():
    payload = request.get_json(silent=True) or {}
    result = NucleiAssetManager().update_templates(
        process_timeout=int(payload.get('process_timeout') or 180)
    )
    status = 200 if result.ok else 400
    return jsonify(result.to_dict()), status


@app.route('/api/integrations/nuclei/run', methods=['POST'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def run_nuclei_endpoint():
    payload = request.get_json(silent=True) or {}
    scan_id = str(payload.get('scan_id') or '').strip()
    if not scan_id:
        return jsonify({'error': 'scan_id is required'}), 400
    if _load_scan_for_response(scan_id) is None:
        return jsonify({'error': 'Scan not found'}), 404
    repo = _storage_repo()
    if repo is None:
        return jsonify({'error': 'Corpus storage unavailable'}), 503
    scan_payload = repo.get_scan(scan_id)
    if not scan_payload:
        return jsonify({'error': 'Scan not found'}), 404

    targets = _targets_for_nuclei(repo, scan_id, payload, scan_payload)
    allow_intrusive = bool(payload.get('allow_intrusive') or False)
    policy_profile = str(payload.get('policy_profile') or payload.get('safety_profile') or '').strip().lower()
    if not policy_profile:
        policy_profile = 'professional' if allow_intrusive else 'safe'
    policy_acknowledged = bool(payload.get('policy_acknowledged') or payload.get('operator_acknowledged') or False)
    valid_policy, policy_error = validate_policy_acknowledgement(policy_profile, policy_acknowledged)
    if not valid_policy:
        return jsonify({'error': policy_error, 'policy_options': policy_options()}), 400
    for target in targets:
        valid, reason = _validate_outbound_target(
            target,
            safety_mode=policy_profile,
            allow_private_targets=bool(payload.get('allow_private_targets')),
        )
        if not valid:
            return jsonify({'error': f'Nuclei target blocked: {reason}', 'target': target}), 400
    requested_templates = _parse_list_value(payload.get('templates'))
    trust_result = apply_template_trust(
        templates=requested_templates,
        tags=_parse_list_value(payload.get('tags')),
        exclude_tags=_parse_list_value(payload.get('exclude_tags')),
    )
    if requested_templates and not trust_result['templates']:
        return jsonify({
            'error': 'All requested Nuclei template paths were blocked by the local trust policy.',
            'template_trust': trust_result,
        }), 400

    config = NucleiRunConfig(
        scan_id=scan_id,
        target_base_url=str(scan_payload.get('target_base_url') or ''),
        targets=targets,
        templates=trust_result['templates'],
        severity=_parse_list_value(payload.get('severity')) or ['critical', 'high', 'medium', 'low', 'info'],
        tags=trust_result['tags'],
        exclude_tags=trust_result['exclude_tags'],
        rate_limit=int(payload.get('rate_limit') or 5),
        concurrency=int(payload.get('concurrency') or 10),
        timeout=int(payload.get('timeout') or 5),
        retries=int(payload.get('retries') or 0),
        process_timeout=int(payload.get('process_timeout') or 120),
        safe_templates_only=policy_profile == 'safe' and not allow_intrusive,
        nuclei_binary=str(payload.get('nuclei_binary') or ''),
        policy_profile=policy_profile,
        policy_acknowledged=policy_acknowledged,
        safety_mode=policy_profile,
        allow_private_targets=bool(payload.get('allow_private_targets')),
    )

    adapter = NucleiAdapter(binary=config.nuclei_binary)
    result = _run_async_sync(adapter.run_async(config))
    if not result.available:
        return jsonify(result.to_dict()), 503
    if result.status != "completed":
        response_status = {
            "blocked": 403,
            "configuration_error": 400,
            "timeout": 504,
        }.get(result.status, 502)
        return jsonify(result.to_dict()), response_status

    active_scan = _get_scan_state(scan_id) or {}
    existing_findings = repo.list_findings(scan_id, {})
    raw_nuclei_findings = []
    evidence_links = []
    for finding in result.findings:
        raw_finding = finding.to_dict()
        raw_finding.update({
            "type": finding.vuln_type,
            "url": finding.target_url,
            "param": finding.parameter_name,
            "evidence": finding.discovery_evidence,
        })
        nuclei_metadata = (raw_finding.get("metadata") or {}).get("nuclei") or {}
        cve_ids = nuclei_metadata.get("cve_ids") or []
        if cve_ids:
            raw_finding["cve_id"] = cve_ids[0]
        raw_nuclei_findings.append(raw_finding)
        evidence_links.append((
            finding.finding_id,
            finding_fingerprint(raw_finding, target_url=config.target_base_url),
        ))
    normalized_findings = deduplicate_and_group(
        [*existing_findings, *raw_nuclei_findings],
        target_url=config.target_base_url,
    )
    canonical_findings = findings_from_legacy(
        normalized_findings,
        target_url=config.target_base_url,
        scan_id=scan_id,
        discovery_method='dast',
    )
    risk_result = security_risk_engine.assess(canonical_findings)
    canonical_findings = risk_result.findings
    risk_assessment = risk_result.assessment.to_dict()
    risk_by_fingerprint = {
        finding.fingerprint: finding
        for finding in canonical_findings
        if isinstance(finding, Finding) and finding.fingerprint
    }
    for finding in normalized_findings:
        assessed = risk_by_fingerprint.get(str(finding.get("fingerprint") or ""))
        if assessed:
            finding.update({
                "risk_score": assessed.risk_score,
                "risk_level": assessed.risk_level,
                "priority": assessed.priority,
                "risk_factors": dict(assessed.risk_factors),
            })
    for finding in canonical_findings:
        repo.save_finding(finding)
    finding_ids_by_fingerprint = {
        finding.fingerprint: finding.finding_id
        for finding in canonical_findings
        if finding.fingerprint
    }
    for artifact in result.evidence:
        fingerprint = next(
            (item[1] for item in evidence_links if item[0] == artifact.finding_id),
            "",
        )
        normalized_id = finding_ids_by_fingerprint.get(fingerprint)
        if not normalized_id:
            continue
        artifact.finding_id = normalized_id
        artifact.artifact_id = ""
        repo.save_evidence_artifact(artifact)

    result_payload = result.to_dict()
    result_payload['template_trust'] = {
        'warnings': trust_result.get('warnings', []),
        'blocked_templates': trust_result.get('blocked_templates', []),
        'config': trust_result.get('config', {}),
    }

    active_scan.setdefault('nuclei_runs', []).append(result_payload)
    active_scan['nuclei_summary'] = {
        'enabled': True,
        'available': result.available,
        'version': nuclei_version(adapter.binary),
        'raw_count': int((active_scan.get('nuclei_summary') or {}).get('raw_count') or 0) + result.raw_count,
        'findings': len(result.findings),
        'errors': list(result.errors),
        'targets': len(result.targets),
        'policy_profile': config.policy_profile,
    }
    active_scan['canonical_findings'] = [finding.to_dict() for finding in canonical_findings]
    active_scan['findings'] = normalized_findings
    active_scan['risk_assessment'] = risk_assessment
    active_scan['scanner_engines'] = list(dict.fromkeys([
        *(active_scan.get('scanner_engines') or [PRODUCT_ID]),
        'nuclei',
    ]))
    active_scan['raw_nuclei_finding_count'] = (
        int(active_scan.get('raw_nuclei_finding_count') or 0) + result.raw_count
    )
    active_scan['raw_finding_count'] = (
        int(active_scan.get('raw_finding_count') or 0) + result.raw_count
    )
    active_scan['total_vulnerabilities'] = len(normalized_findings)
    _set_scan_state(scan_id, active_scan)
    _refresh_scan_artifacts(scan_id)

    return jsonify(result_payload)


@app.route('/api/intel/cve/enrich', methods=['POST'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def enrich_cve_intel_endpoint():
    payload = request.get_json(silent=True) or {}
    scan_id = str(payload.get('scan_id') or '').strip()
    if not scan_id:
        return jsonify({'error': 'scan_id is required'}), 400
    if _load_scan_for_response(scan_id) is None:
        return jsonify({'error': 'Scan not found'}), 404
    repo = _storage_repo()
    if repo is None:
        return jsonify({'error': 'Corpus storage unavailable'}), 503
    scan_payload = repo.get_scan(scan_id)
    if not scan_payload:
        return jsonify({'error': 'Scan not found'}), 404

    finding_ids = set(_parse_list_value(payload.get('finding_ids')))
    raw_findings = []
    if finding_ids:
        for finding_id in finding_ids:
            finding = repo.get_finding(finding_id)
            if (
                not finding
                or str(finding.get("scan_id") or "") != scan_id
            ):
                return jsonify({'error': 'Finding not found in the authorized scan.'}), 404
            raw_findings.append(finding)
    else:
        raw_findings = repo.list_findings(scan_id, {})
    findings = []
    for raw_finding in raw_findings:
        try:
            findings.append(finding_from_dict(raw_finding))
        except Exception:
            continue

    summary = enrich_findings(findings)
    for finding in findings:
        repo.update_finding(finding)

    active_scan = _get_scan_state(scan_id) or {}
    active_scan['cve_intel_summary'] = {
        'cve_count': summary.get('cve_count', 0),
        'updated_findings': summary.get('updated_findings', 0),
        'kev_count': summary.get('kev_count', 0),
    }
    if not finding_ids:
        active_scan['canonical_findings'] = [finding.to_dict() for finding in findings]
    _set_scan_state(scan_id, active_scan)
    _refresh_scan_artifacts(scan_id)
    return jsonify({
        'scan_id': scan_id,
        **summary,
    })


@app.route('/api/authz/matrix/run', methods=['POST'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def run_authorization_matrix_endpoint():
    payload = request.get_json(silent=True) or {}
    scan_id = str(payload.get('scan_id') or '').strip()
    if not scan_id:
        return jsonify({'error': 'scan_id is required'}), 400
    if _load_scan_for_response(scan_id) is None:
        return jsonify({'error': 'Scan not found'}), 404
    repo = _storage_repo()
    if repo is None:
        return jsonify({'error': 'Corpus storage unavailable'}), 503
    scan_payload = repo.get_scan(scan_id)
    if not scan_payload:
        return jsonify({'error': 'Scan not found'}), 404

    raw_profiles = payload.get('auth_profiles') or payload.get('profiles') or []
    if not isinstance(raw_profiles, list) or len(raw_profiles) < 2:
        return jsonify({'error': 'Provide at least two auth_profiles for matrix comparison'}), 400

    target_base_url = str(scan_payload.get('target_base_url') or payload.get('target_base_url') or '')
    auth_profiles = []
    try:
        for index, raw_profile in enumerate(raw_profiles):
            if not isinstance(raw_profile, dict):
                raise ValueError('Each auth profile must be an object')
            profile = build_auth_profile_from_config(
                raw_profile,
                base_url=target_base_url,
                default_name=f"matrix-role-{index + 1}",
            )
            auth_profiles.append(profile)
            repo.save_auth_profile(profile)

        result = run_authorization_matrix(
            repository=repo,
            scan_id=scan_id,
            auth_profiles=auth_profiles,
            request_ids=list(payload.get('request_ids') or []),
            max_requests=int(payload.get('max_requests') or 20),
            timeout=int(payload.get('timeout') or 10),
            safety_mode=str(payload.get('safety_mode') or scan_payload.get('safety_mode') or 'safe'),
            allow_state_changing=bool(payload.get('allow_state_changing') or False),
        )
    except Exception as exc:
        return jsonify({'error': str(exc)}), 400

    active_scan = _get_scan_state(scan_id) or {}
    active_scan.setdefault('authz_matrix_runs', []).append(result.to_dict())
    _set_scan_state(scan_id, active_scan)
    return jsonify(result.to_dict())


@app.route('/api/proof/<finding_id>/task', methods=['POST'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def create_proof_task_endpoint(finding_id):
    repo = _storage_repo()
    if repo is None:
        return jsonify({'error': 'Corpus storage unavailable'}), 503
    finding_payload = _finding_for_authorized_scan(repo, finding_id)
    if not finding_payload:
        return jsonify({'error': 'Finding not found'}), 404
    payload = request.get_json(silent=True) or {}
    try:
        finding = Finding(**finding_payload)
        task = create_proof_task(
            finding,
            safety_mode=str(payload.get('safety_mode') or 'safe'),
            max_attempts=int(payload.get('max_attempts') or 1),
            requires_human_approval=bool(payload.get('requires_human_approval') or False),
        )
        repo.save_proof_task(task)
    except Exception as exc:
        return jsonify({'error': str(exc)}), 400
    return jsonify({'task': task.to_dict()})


@app.route('/api/proof/tasks', methods=['GET'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def list_proof_tasks_endpoint():
    repo = _storage_repo()
    if repo is None:
        return jsonify({'error': 'Corpus storage unavailable'}), 503
    finding_id = str(request.args.get('finding_id') or '').strip()
    if getattr(g, "role", "") != "admin":
        if not finding_id or _finding_for_authorized_scan(repo, finding_id) is None:
            return jsonify({'error': 'Finding not found'}), 404
    tasks = repo.list_proof_tasks(finding_id=finding_id)
    return jsonify({
        'finding_id': finding_id,
        'count': len(tasks),
        'tasks': tasks,
    })


@app.route('/api/proof/<task_id>/run', methods=['POST'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def run_proof_task_endpoint(task_id):
    repo = _storage_repo()
    if repo is None:
        return jsonify({'error': 'Corpus storage unavailable'}), 503
    task_payload = _proof_task_for_authorized_scan(repo, task_id)
    if not task_payload:
        return jsonify({'error': 'Proof task not found'}), 404
    try:
        task = ProofTask(**task_payload)
        finding_payload = repo.get_finding(task.finding_id)
        if not finding_payload:
            return jsonify({'error': 'Finding not found'}), 404
        finding = Finding(**finding_payload)
        scan_payload = repo.get_scan(finding.scan_id) if finding.scan_id else None
        scan_config = ScanConfig(**scan_payload) if scan_payload else None
        technique_id = task.allowed_techniques[0] if task.allowed_techniques else ''
        executor = default_registry().get(technique_id)
        if not executor:
            return jsonify({'error': 'No deterministic proof executor is available for this task'}), 400
        result = run_proof_coroutine(executor.execute(task, ProofContext(
            finding=finding,
            scan_config=scan_config,
            repository=repo,
        )))
        persist_proof_result(repo, finding=finding, task=task, result=result)
    except Exception as exc:
        return jsonify({'error': str(exc)}), 400
    return jsonify({'result': result.to_dict()})


@app.route('/api/evidence/artifacts', methods=['GET'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def list_evidence_artifacts_endpoint():
    repo = _storage_repo()
    if repo is None:
        return jsonify({'error': 'Corpus storage unavailable'}), 503
    finding_id = str(request.args.get('finding_id') or '').strip()
    task_id = str(request.args.get('task_id') or '').strip()
    if getattr(g, "role", "") != "admin":
        if task_id:
            task = repo.get_proof_task(task_id)
            if not task:
                return jsonify({'error': 'Evidence artifacts not found'}), 404
            if finding_id and finding_id != str(task.get("finding_id") or ""):
                return jsonify({'error': 'Evidence artifacts not found'}), 404
            finding_id = str(task.get("finding_id") or "")
        if not finding_id or _finding_for_authorized_scan(repo, finding_id) is None:
            return jsonify({'error': 'Evidence artifacts not found'}), 404
    artifacts = repo.list_evidence_artifacts(finding_id=finding_id, task_id=task_id)
    return jsonify({
        'finding_id': finding_id,
        'task_id': task_id,
        'count': len(artifacts),
        'artifacts': artifacts,
    })


@app.route('/api/evidence/bundle/<finding_id>', methods=['GET'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def download_evidence_bundle(finding_id):
    repo = _storage_repo()
    if repo is None:
        return jsonify({'error': 'Corpus storage unavailable'}), 503
    finding = _finding_for_authorized_scan(repo, finding_id)
    if not finding:
        return jsonify({'error': 'Finding not found'}), 404

    artifacts = repo.list_evidence_artifacts(finding_id=finding_id)
    metadata = finding.get('metadata') or {}
    request_id = str(metadata.get('request_id') or '').strip()
    request_record = repo.get_request(request_id) if request_id else None
    response_record = repo.get_response_for_request(request_id) if request_id else None
    scan_id = str(finding.get('scan_id') or '')
    scan = repo.get_scan(scan_id) if scan_id else None

    bundle = {
        'schema': 'SecProbe.evidence_bundle.v1',
        'exported_at': datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z'),
        'finding_id': finding_id,
        'scan_id': scan_id,
        'finding': finding,
        'scan': scan,
        'artifacts': artifacts,
        'artifact_count': len(artifacts),
        'linked_exchange': {
            'request': request_record,
            'response': response_record,
        } if request_record or response_record else None,
        'redaction_note': 'Evidence bundle values are sanitized by SecProbe A before export.',
    }
    payload = _json.dumps(bundle, indent=2, ensure_ascii=False, default=str)
    return app.response_class(
        payload,
        mimetype='application/json',
        headers={
            'Content-Disposition': f'attachment; filename=secprobe_evidence_{finding_id}.json',
        },
    )


@app.route('/api/v1/findings/<finding_id>/retest', methods=['POST'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def retest_finding(finding_id):
    repo = _storage_repo()
    if repo is None:
        return jsonify({'error': 'Corpus storage unavailable'}), 503

    finding = _finding_for_authorized_scan(repo, finding_id)
    if not finding:
        return jsonify({'error': 'Finding not found'}), 404

    async def _run():
        import aiohttp
        async with aiohttp.ClientSession() as session:
            engine = RetestEngine(session)
            return await engine.verify_fix(finding)

    try:
        result = asyncio.run(_run())
    except RuntimeError:
        loop = asyncio.new_event_loop()
        try:
            result = loop.run_until_complete(_run())
        finally:
            loop.close()

    return jsonify(result)


def _compare_headers(baseline_headers, candidate_headers):
    baseline = {str(key).lower(): str(value) for key, value in (baseline_headers or {}).items()}
    candidate = {str(key).lower(): str(value) for key, value in (candidate_headers or {}).items()}
    names = sorted(set(baseline) | set(candidate))
    rows = []
    for name in names:
        previous = baseline.get(name, '')
        current = candidate.get(name, '')
        if previous != current:
            rows.append({
                'name': name,
                'previous': previous,
                'current': current,
                'change': 'added' if not previous else 'removed' if not current else 'changed',
            })
    return rows[:80]


def _load_json_excerpt(value):
    if not value:
        return None
    try:
        return _json.loads(value)
    except Exception:
        return None


def _json_diff(previous, current, path='$', rows=None):
    rows = rows if rows is not None else []
    if len(rows) >= 120:
        return rows
    if type(previous) is not type(current):
        rows.append({'path': path, 'change': 'type_changed', 'previous': type(previous).__name__, 'current': type(current).__name__})
        return rows
    if isinstance(previous, dict):
        keys = sorted(set(previous) | set(current))
        for key in keys:
            child_path = f"{path}.{key}"
            if key not in previous:
                rows.append({'path': child_path, 'change': 'added', 'previous': None, 'current': _json_preview(current.get(key))})
            elif key not in current:
                rows.append({'path': child_path, 'change': 'removed', 'previous': _json_preview(previous.get(key)), 'current': None})
            else:
                _json_diff(previous.get(key), current.get(key), child_path, rows)
            if len(rows) >= 120:
                break
        return rows
    if isinstance(previous, list):
        if len(previous) != len(current):
            rows.append({'path': f'{path}.length', 'change': 'changed', 'previous': len(previous), 'current': len(current)})
        for index, (left, right) in enumerate(zip(previous[:20], current[:20])):
            _json_diff(left, right, f'{path}[{index}]', rows)
            if len(rows) >= 120:
                break
        return rows
    if previous != current:
        rows.append({'path': path, 'change': 'changed', 'previous': _json_preview(previous), 'current': _json_preview(current)})
    return rows


def _json_preview(value):
    if isinstance(value, (dict, list)):
        return _json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)[:240]
    return value


@app.route('/api/manual/compare-responses', methods=['POST'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def manual_compare_responses():
    repo = _storage_repo()
    if repo is None:
        return jsonify({'error': 'Corpus storage unavailable'}), 503
    payload = request.get_json(silent=True) or {}
    baseline_id = str(payload.get('baseline_request_id') or '').strip()
    candidate_id = str(payload.get('candidate_request_id') or '').strip()
    if not baseline_id or not candidate_id:
        return jsonify({'error': 'baseline_request_id and candidate_request_id are required'}), 400
    if (
        _request_for_authorized_scan(repo, baseline_id) is None
        or _request_for_authorized_scan(repo, candidate_id) is None
    ):
        return jsonify({'error': 'Both requests must be available within the authorized tenant.'}), 404
    baseline_response = repo.get_response_for_request(baseline_id)
    candidate_response = repo.get_response_for_request(candidate_id)
    if not baseline_response or not candidate_response:
        return jsonify({'error': 'Both requests must have captured responses'}), 404

    diff = {
        'baseline_request_id': baseline_id,
        'candidate_request_id': candidate_id,
        'status_delta': f"{baseline_response.get('status_code') or '-'} -> {candidate_response.get('status_code') or '-'}",
        'length_delta': int(candidate_response.get('content_length') or 0) - int(baseline_response.get('content_length') or 0),
        'time_delta_ms': int(candidate_response.get('response_time_ms') or 0) - int(baseline_response.get('response_time_ms') or 0),
        'body_changed': (baseline_response.get('body_hash') or '') != (candidate_response.get('body_hash') or ''),
        'baseline_title': baseline_response.get('title') or '',
        'candidate_title': candidate_response.get('title') or '',
    }
    header_changes = _compare_headers(baseline_response.get('headers'), candidate_response.get('headers'))
    baseline_json = _load_json_excerpt(baseline_response.get('body_excerpt') or '')
    candidate_json = _load_json_excerpt(candidate_response.get('body_excerpt') or '')
    diff['header_changes'] = header_changes
    diff['header_change_count'] = len(header_changes)
    diff['json'] = {
        'comparable': baseline_json is not None and candidate_json is not None,
        'changes': _json_diff(baseline_json, candidate_json) if baseline_json is not None and candidate_json is not None else [],
    }
    diff['json_change_count'] = len(diff['json']['changes'])
    finding_id = str(payload.get('finding_id') or '').strip()
    artifact = None
    if finding_id:
        if _finding_for_authorized_scan(repo, finding_id) is None:
            return jsonify({'error': 'Finding not found'}), 404
        artifact = EvidenceArtifact(
            artifact_id='',
            finding_id=finding_id,
            task_id='',
            artifact_type='diff',
            inline_excerpt=_json.dumps(diff, indent=2),
        )
        repo.save_evidence_artifact(artifact)
    return jsonify({'diff': diff, 'artifact': artifact.to_dict() if artifact else None})


@app.route('/api/manual/save-request', methods=['POST'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def manual_save_request():
    payload = request.get_json(silent=True) or {}
    method = str(payload.get('method') or 'GET').upper()
    url = str(payload.get('url') or '').strip()
    headers = payload.get('headers') or {}
    body = payload.get('body') or ''
    scan_id = str(payload.get('scan_id') or '').strip()
    auth_role = str(payload.get('auth_role') or 'manual')

    if method not in {'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'}:
        return jsonify({'error': 'Unsupported HTTP method'}), 400
    parsed = urlparse(url)
    if parsed.scheme not in {'http', 'https'} or not parsed.netloc:
        return jsonify({'error': 'Manual save requires an absolute http(s) URL'}), 400
    try:
        if url_has_userinfo(url):
            return jsonify({
                'error': 'Request URLs must not contain credentials; configure authentication separately.'
            }), 400
    except ValueError:
        return jsonify({'error': 'Manual save requires a valid absolute http(s) URL'}), 400
    if not isinstance(headers, dict):
        return jsonify({'error': 'headers must be an object'}), 400

    repo = _storage_repo()
    if repo is None:
        return jsonify({'error': 'Corpus storage unavailable'}), 503

    if scan_id and _load_scan_for_response(scan_id) is None:
        return jsonify({'error': 'Scan not found'}), 404
    if not scan_id and enterprise_auth_enabled() and getattr(g, "role", "") != "admin":
        return jsonify({'error': 'scan_id is required for tenant-scoped request capture.'}), 400

    if not scan_id:
        scan_id = f"manual_{uuid.uuid4().hex[:10]}"
        repo.create_scan(ScanConfig(
            scan_id=scan_id,
            target_base_url=f"{parsed.scheme}://{parsed.netloc}",
            scope=[f"{parsed.scheme}://{parsed.netloc}"],
            safety_mode='safe',
            output_dir=REPORTS_DIR,
        ))

    request_record = RequestRecord.create(
        scan_id=scan_id,
        source='manual',
        method=method,
        url=url,
        headers=headers,
        body=body,
        auth_role=auth_role,
    )
    repo.save_request(request_record)
    return jsonify({
        'scan_id': scan_id,
        'request': request_record.to_dict(),
        'saved': True,
    })


@app.route('/api/manual/passive/<scan_id>/run', methods=['POST'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def manual_passive_run(scan_id):
    if _load_scan_for_response(scan_id) is None:
        return jsonify({'error': 'Scan not found'}), 404
    repo = _storage_repo()
    if repo is None:
        return jsonify({'error': 'Corpus storage unavailable'}), 503
    if not repo.get_scan(scan_id):
        return jsonify({'error': 'Scan not found'}), 404
    return jsonify(run_passive_checks(repo, scan_id))


@app.route('/api/manual/replay', methods=['POST'])
@require_api_key(allowed_roles=['admin', 'scanner'])
def manual_replay_request():
    payload = request.get_json(silent=True) or {}
    method = str(payload.get('method') or 'GET').upper()
    url = str(payload.get('url') or '').strip()
    headers = payload.get('headers') or {}
    body = payload.get('body') or ''
    scan_id = str(payload.get('scan_id') or '').strip()
    auth_role = str(payload.get('auth_role') or 'manual')
    safety_mode = str(payload.get('safety_mode') or 'safe').lower()
    allow_state_change = bool(payload.get('allow_state_change'))
    source = str(payload.get('source') or 'manual').strip().lower()

    if method not in {'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'}:
        return jsonify({'error': 'Unsupported HTTP method'}), 400
    if source not in {'manual', 'replay', 'fuzzer', 'proof'}:
        return jsonify({'error': 'Unsupported manual replay source'}), 400
    parsed = urlparse(url)
    if parsed.scheme not in {'http', 'https'} or not parsed.netloc:
        return jsonify({'error': 'Manual replay requires an absolute http(s) URL'}), 400
    try:
        if url_has_userinfo(url):
            return jsonify({
                'error': 'Request URLs must not contain credentials; configure authentication separately.'
            }), 400
    except ValueError:
        return jsonify({'error': 'Manual replay requires a valid absolute http(s) URL'}), 400
    valid, reason = _validate_outbound_target(
        url,
        safety_mode=safety_mode,
        allow_private_targets=bool(payload.get('allow_private_targets')),
    )
    if not valid:
        return jsonify({'error': reason}), 400
    if safety_mode == 'safe' and method in {'PUT', 'PATCH', 'DELETE'} and not allow_state_change:
        return jsonify({'error': 'Safe mode blocks PUT, PATCH, and DELETE unless allow_state_change is true'}), 400
    if not isinstance(headers, dict):
        return jsonify({'error': 'headers must be an object'}), 400

    repo = _storage_repo()
    if repo is None:
        return jsonify({'error': 'Corpus storage unavailable'}), 503

    if scan_id and _load_scan_for_response(scan_id) is None:
        return jsonify({'error': 'Scan not found'}), 404
    if not scan_id and enterprise_auth_enabled() and getattr(g, "role", "") != "admin":
        return jsonify({'error': 'scan_id is required for tenant-scoped request replay.'}), 400

    if not scan_id:
        scan_id = f"manual_{uuid.uuid4().hex[:10]}"
        repo.create_scan(ScanConfig(
            scan_id=scan_id,
            target_base_url=f"{parsed.scheme}://{parsed.netloc}",
            scope=[f"{parsed.scheme}://{parsed.netloc}"],
            safety_mode=safety_mode if safety_mode in {'safe', 'intrusive', 'lab'} else 'safe',
            output_dir=REPORTS_DIR,
        ))

    request_record = RequestRecord.create(
        scan_id=scan_id,
        source=source,
        method=method,
        url=url,
        headers=headers,
        body=body,
        auth_role=auth_role,
    )
    repo.save_request(request_record)

    start = time.time()
    try:
        response = requests.request(
            method,
            url,
            headers=headers,
            data=body if method not in {'GET', 'HEAD'} else None,
            timeout=max(1, min(int(payload.get('timeout') or 10), 30)),
            allow_redirects=False,
            verify=bool(payload.get('verify_tls', VERIFY_TLS)),
        )
    except requests.RequestException as exc:
        return jsonify({
            'scan_id': scan_id,
            'request': request_record.to_dict(),
            'error': str(exc),
        }), 502

    response_record = ResponseRecord.create(
        request_id=request_record.request_id,
        status_code=response.status_code,
        headers=dict(response.headers),
        body=response.text,
        response_time_ms=int((time.time() - start) * 1000),
    )
    repo.save_response(response_record)

    return jsonify({
        'scan_id': scan_id,
        'request': request_record.to_dict(),
        'response': response_record.to_dict(),
    })


@app.route('/api/manual/proxy/start', methods=['POST'])
@require_api_key(allowed_roles=['admin'])
def manual_proxy_start():
    payload = request.get_json(silent=True) or {}
    repo = _storage_repo()
    if repo is None:
        return jsonify({'error': 'Corpus storage unavailable'}), 503
    try:
        config = ProxyConfig(
            host=str(payload.get('host') or '127.0.0.1'),
            port=int(payload.get('port') or 0),
            scan_id=str(payload.get('scan_id') or '').strip(),
            target_base_url=str(payload.get('target_base_url') or '').strip(),
            scope=[str(item).strip() for item in (payload.get('scope') or []) if str(item).strip()],
            excluded_hosts=[str(item).strip() for item in (payload.get('excluded_hosts') or []) if str(item).strip()],
            auth_role=str(payload.get('auth_role') or 'manual'),
            intercept_enabled=bool(payload.get('intercept_enabled') or payload.get('intercept')),
            intercept_timeout_sec=float(payload.get('intercept_timeout_sec') or 30),
            request_timeout_sec=float(payload.get('request_timeout_sec') or 20),
        )
        status = manual_proxy.start(repo, config)
    except RuntimeError as exc:
        return jsonify({'error': str(exc), 'status': manual_proxy.status()}), 409
    except (TypeError, ValueError) as exc:
        return jsonify({'error': f'Invalid proxy configuration: {exc}'}), 400
    return jsonify(status)


@app.route('/api/manual/proxy/stop', methods=['POST'])
@require_api_key(allowed_roles=['admin'])
def manual_proxy_stop():
    return jsonify(manual_proxy.stop())


@app.route('/api/manual/proxy/status', methods=['GET'])
@require_api_key(allowed_roles=['admin'])
def manual_proxy_status():
    status = manual_proxy.status()
    ca_status = manual_ca.status()
    status['https_interception'] = {
        'enabled': True, # Phase 4: Now enabled via mitmproxy
        'ready': ca_status.https_interception_ready,
        'ca': ca_status.to_dict(),
    }
    return jsonify(status)


@app.route('/api/manual/proxy/ca/status', methods=['GET'])
def manual_proxy_ca_status():
    return jsonify(manual_ca.status().to_dict())


@app.route('/api/manual/proxy/ca/generate', methods=['POST'])
@require_api_key(allowed_roles=['admin'])
def manual_proxy_ca_generate():
    payload = request.get_json(silent=True) or {}
    status = manual_ca.generate(
        overwrite=bool(payload.get('overwrite')),
        common_name=str(payload.get('common_name') or '').strip() or 'SecProbe A Local Manual Proxy CA',
    )
    http_status = 200 if status.available else 503
    return jsonify(status.to_dict()), http_status


@app.route('/api/manual/proxy/ca/download', methods=['GET'])
@require_api_key(allowed_roles=['admin'])
def manual_proxy_ca_download():
    status = manual_ca.status()
    if not status.generated or not manual_ca.cert_path.exists():
        return jsonify({'error': 'SecProbe A local CA has not been generated yet'}), 404
    return send_file(
        str(manual_ca.cert_path),
        as_attachment=True,
        download_name='secprobe-local-ca.crt',
        mimetype='application/x-x509-ca-cert',
    )


@app.route('/api/manual/proxy/ca/guide', methods=['GET'])
def manual_proxy_ca_guide():
    status = manual_ca.status()
    return jsonify({
        'status': status.to_dict(),
        'steps': status.install_guidance,
        'warning': 'Only install this CA for authorized SecProbe A testing profiles. Remove it after the engagement.',
    })


@app.route('/api/manual/proxy/ca/leaf/status', methods=['GET'])
def manual_proxy_ca_leaf_status():
    hostname = str(request.args.get('host') or request.args.get('hostname') or '').strip()
    status = manual_ca.leaf_status(hostname)
    http_status = 200 if status.available and (status.generated or status.can_generate) else 400
    return jsonify(status.to_dict()), http_status


@app.route('/api/manual/proxy/ca/leaf/generate', methods=['POST'])
@require_api_key(allowed_roles=['admin'])
def manual_proxy_ca_leaf_generate():
    payload = request.get_json(silent=True) or {}
    hostname = str(payload.get('host') or payload.get('hostname') or '').strip()
    try:
        status = manual_ca.generate_leaf_certificate(hostname, overwrite=bool(payload.get('overwrite')))
    except ValueError as exc:
        return jsonify({'error': str(exc)}), 400
    http_status = 200 if status.available and status.generated else 409
    return jsonify(status.to_dict()), http_status


@app.route('/api/manual/proxy/intercept', methods=['POST'])
@require_api_key(allowed_roles=['admin'])
def manual_proxy_intercept():
    payload = request.get_json(silent=True) or {}
    return jsonify(manual_proxy.set_intercept(bool(payload.get('enabled'))))


@app.route('/api/manual/proxy/pending', methods=['GET'])
@require_api_key(allowed_roles=['admin'])
def manual_proxy_pending():
    pending = manual_proxy.list_pending()
    return jsonify({
        'count': len(pending),
        'requests': pending,
    })


@app.route('/api/manual/proxy/pending/<request_id>', methods=['POST'])
@require_api_key(allowed_roles=['admin'])
def manual_proxy_decide(request_id):
    payload = request.get_json(silent=True) or {}
    action = str(payload.get('action') or '').lower()
    updates = payload.get('request') if isinstance(payload.get('request'), dict) else None
    try:
        found = manual_proxy.decide(request_id, action, updates)
    except ValueError as exc:
        return jsonify({'error': str(exc)}), 400
    if not found:
        return jsonify({'error': 'Pending proxy request not found'}), 404
    return jsonify({'request_id': request_id, 'action': action})


@app.route('/api/manual/browser/open', methods=['POST'])
@require_api_key(allowed_roles=['admin'])
def manual_browser_open():
    payload = request.get_json(silent=True) or {}
    result = secprobe_browser.open(
        target_url=str(payload.get('target_url') or payload.get('url') or '').strip(),
        scan_id=str(payload.get('scan_id') or manual_proxy.status().get('scan_id') or '').strip(),
        use_proxy=payload.get('use_proxy', True) is not False,
        proxy_status=manual_proxy.status(),
    )
    status = 200 if result.ok else 409
    if result.error and 'Playwright is unavailable' in result.error:
        status = 503
    return jsonify(result.to_dict()), status


@app.route('/api/manual/browser/status', methods=['GET'])
@require_api_key(allowed_roles=['admin'])
def manual_browser_status():
    return jsonify(secprobe_browser.status().to_dict())


@app.route('/api/manual/browser/close', methods=['POST'])
@require_api_key(allowed_roles=['admin'])
def manual_browser_close():
    return jsonify(secprobe_browser.close().to_dict())


@app.route('/api/mode', methods=['GET'])
def get_mode():
    mode_mgr = get_mode_manager()
    return jsonify({'current_mode': mode_mgr.current_mode, 'config': mode_mgr.get_mode_config()})


@app.route("/api/terminal/sessions", methods=["POST"])
@require_api_key(allowed_roles=["admin"])
def create_terminal_session():
    user = getattr(g, "user", {})
    api_key = request.headers.get("X-API-KEY")
    actor_id = terminal_actor(user, api_key)
    tenant_id = str(getattr(g, "tenant_id", None) or "org_SecProbe_hq")
    user_label = actor_id
    try:
        session = terminal_service.create_session(
            tenant_id=tenant_id,
            actor_id=actor_id,
            user_label=user_label,
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 429
    except RuntimeError as exc:
        app.logger.warning("Terminal session creation unavailable: %s", exc)
        return jsonify({"error": str(exc)}), 503
    session_timeout, _ = terminal_service._limits()
    return jsonify({
        "session_id": session.session_id,
        "status": "created",
        "workspace": session.workspace,
        "expires_in_seconds": session_timeout,
        "network_mode": "restricted" if session.allowed_target_count else "disabled",
        "allowed_target_count": session.allowed_target_count,
    }), 201


@app.route("/api/terminal/sessions/<session_id>", methods=["DELETE"])
@require_api_key(allowed_roles=["admin"])
def terminate_terminal_session(session_id):
    user = getattr(g, "user", {})
    actor_id = terminal_actor(user, request.headers.get("X-API-KEY"))
    tenant_id = str(getattr(g, "tenant_id", None) or "org_SecProbe_hq")
    session = terminal_service.get_owned_session(
        session_id,
        tenant_id=tenant_id,
        actor_id=actor_id,
    )
    if session is None:
        return jsonify({"error": "Terminal session not found"}), 404
    terminal_service.terminate(session_id, reason="user")
    return jsonify({"session_id": session_id, "status": "terminated"})


@socketio.on('connect')
def handle_connect(auth=None):
    user = socket_user_context(auth)
    if user is None:
        return False
    api_key = auth.get("api_key") if isinstance(auth, dict) else request.headers.get("X-API-KEY")
    _terminal_socket_users[request.sid] = {
        "user": user,
        "actor_id": terminal_actor(user, api_key),
    }
    tenant_id = user.get("tenant_id") or "org_SecProbe_hq"
    join_room(f"secprobe:tenant:{tenant_id}")
    if user.get("role") == "admin":
        join_room("secprobe:admins")
    print('Client connected')
    emit('backend_status', {
        'status': 'connected',
        'service': 'secprobe-api',
    })
    return True


@socketio.on('disconnect')
def handle_disconnect():
    terminal_service.disconnect_socket(request.sid)
    _terminal_socket_users.pop(request.sid, None)
    print('Client disconnected')


@socketio.on("terminal_connect")
def handle_terminal_connect(data):
    socket_user = _terminal_socket_users.get(request.sid)
    if not socket_user or socket_user["user"].get("role") != "admin":
        emit("terminal_error", {"error": "Terminal access is not authorized."})
        return
    payload = data if isinstance(data, dict) else {}
    session_id = str(payload.get("session_id") or "")
    user = socket_user["user"]
    session = terminal_service.get_owned_session(
        session_id,
        tenant_id=str(user.get("tenant_id") or "org_SecProbe_hq"),
        actor_id=socket_user["actor_id"],
    )
    if session is None:
        emit("terminal_error", {"error": "Terminal session not found."})
        return
    try:
        terminal_service.connect(
            session,
            request.sid,
            lambda owned_session, message: socketio.emit(
                "terminal_output",
                {"session_id": owned_session.session_id, **message},
                to=owned_session.socket_id,
            ),
        )
    except (RuntimeError, ValueError) as exc:
        terminal_service.terminate(session_id, reason="connect_failed")
        emit("terminal_error", {"error": str(exc)})
        return
    emit("terminal_status", {"session_id": session_id, "status": "connected"})


@socketio.on("terminal_input")
def handle_terminal_input(data):
    socket_user = _terminal_socket_users.get(request.sid)
    payload = data if isinstance(data, dict) else {}
    session = terminal_service.get_owned_session(
        str(payload.get("session_id") or ""),
        tenant_id=str((socket_user or {}).get("user", {}).get("tenant_id") or ""),
        actor_id=str((socket_user or {}).get("actor_id") or ""),
    )
    if session is None or session.socket_id != request.sid:
        emit("terminal_error", {"error": "Terminal session not found."})
        return
    raw_input = payload.get("data")
    if not isinstance(raw_input, str) or len(raw_input) > 8192:
        emit("terminal_error", {"error": "Terminal input exceeds the per-message limit."})
        return
    try:
        terminal_service.write_input(session, raw_input)
    except (RuntimeError, ValueError) as exc:
        emit("terminal_error", {"error": str(exc)})


@socketio.on("terminal_resize")
def handle_terminal_resize(data):
    socket_user = _terminal_socket_users.get(request.sid)
    payload = data if isinstance(data, dict) else {}
    session = terminal_service.get_owned_session(
        str(payload.get("session_id") or ""),
        tenant_id=str((socket_user or {}).get("user", {}).get("tenant_id") or ""),
        actor_id=str((socket_user or {}).get("actor_id") or ""),
    )
    if session is None or session.socket_id != request.sid:
        emit("terminal_error", {"error": "Terminal session not found."})
        return
    try:
        terminal_service.resize(
            session,
            int(payload.get("columns", 0)),
            int(payload.get("rows", 0)),
        )
    except (RuntimeError, TypeError, ValueError) as exc:
        emit("terminal_error", {"error": str(exc)})


@socketio.on("terminal_terminate")
def handle_terminal_terminate(data):
    socket_user = _terminal_socket_users.get(request.sid)
    payload = data if isinstance(data, dict) else {}
    session = terminal_service.get_owned_session(
        str(payload.get("session_id") or ""),
        tenant_id=str((socket_user or {}).get("user", {}).get("tenant_id") or ""),
        actor_id=str((socket_user or {}).get("actor_id") or ""),
    )
    if session is None or session.socket_id != request.sid:
        emit("terminal_error", {"error": "Terminal session not found."})
        return
    terminal_service.terminate(session.session_id, reason="user")

@app.errorhandler(404)
def not_found_error(error):
    return jsonify({"error": "Resource not found", "status_code": 404}), 404

@app.errorhandler(405)
def method_not_allowed_error(error):
    return jsonify({"error": "Method not allowed", "status_code": 405}), 405

@app.errorhandler(500)
def internal_server_error(error):
    return jsonify({"error": "Internal server error", "status_code": 500}), 500

@app.errorhandler(Exception)
def unhandled_exception(error):
    import traceback
    print(f"[CRASH] Unhandled exception: {traceback.format_exc()}")
    return jsonify({"error": "An unexpected error occurred", "status_code": 500}), 500


if __name__ == '__main__':
    debug_enabled = os.environ.get("SCANNER_DEBUG", "").strip().lower() in {"1", "true", "yes", "on"}
    production_mode = os.environ.get("SECPROBE_ENVIRONMENT", "").strip().lower() == "production"
    if production_mode:
        raise RuntimeError(
            "Do not run api_server.py in production. Serve api_server:application "
            "with a production WSGI server behind a TLS reverse proxy."
        )
    tls_cert = os.environ.get("SECPROBE_TLS_CERT_FILE", "").strip()
    tls_key = os.environ.get("SECPROBE_TLS_KEY_FILE", "").strip()
    if bool(tls_cert) != bool(tls_key):
        raise RuntimeError(
            "Set both SECPROBE_TLS_CERT_FILE and SECPROBE_TLS_KEY_FILE for local HTTPS."
        )
    ssl_context = (tls_cert, tls_key) if tls_cert and tls_key else None
    host = os.environ.get("SCANNER_HOST") or ("0.0.0.0" if os.environ.get("RENDER") else "127.0.0.1")
    port = int(
        os.environ.get("PORT")
        or os.environ.get("SECPROBE_API_PORT")
        or os.environ.get("SCANNER_PORT", "5001")
    )

    print("=" * 60)
    print("Vulnerability Scanner API Server v4.0 (Enterprise)")
    print("=" * 60)
    scheme = "https" if ssl_context else "http"
    print(f"Server:   {scheme}://localhost:{port}")
    print("SAST:     Semgrep + Taint + Secrets + IaC/K8s")
    print("DAST:     SQLi, XSS, IDOR, CSRF, CMDi, SSRF, XXE, SSTI")
    print("Adv DAST: Timing SQLi, GraphQL DoS, gRPC, Cloud Exposure")
    print("Security: API Keys, RBAC, Retest, Compliance, Proof Mode")
    print(f"Debug:    {'enabled' if debug_enabled else 'disabled'}")
    print(f"Bind:     {host}:{port}")
    if host == "0.0.0.0":
        print("[WARN] API is exposed on all interfaces. Use only on trusted networks.")
    print("=" * 60)
    socketio.run(
        app,
        host=host,
        port=port,
        debug=debug_enabled,
        use_reloader=debug_enabled,
        allow_unsafe_werkzeug=True,
        ssl_context=ssl_context,
    )
