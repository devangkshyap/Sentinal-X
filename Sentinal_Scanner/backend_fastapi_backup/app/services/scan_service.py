from __future__ import annotations

import importlib
import logging
import sys
import threading
import uuid
from functools import lru_cache
from pathlib import Path
from typing import Any

from backend.app.schemas.scan import ScanCreate, ScanResponse, ScanStatus

logger = logging.getLogger(__name__)


class ScannerUnavailableError(RuntimeError):
    pass


class InvalidTargetError(ValueError):
    pass


class ScanStartupError(RuntimeError):
    pass


class ScanNotFoundError(LookupError):
    pass


class ScanCancellationUnsupported(RuntimeError):
    pass


class ScanCancellationConflict(RuntimeError):
    pass


def _project_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _secprobe_root() -> Path:
    project_root = _project_root()
    candidates = (
        project_root / "scanner",
        project_root / "secprobe" / "scanner",
    )
    for candidate in candidates:
        if (candidate / "api_server.py").is_file() and (
            candidate / "scanner" / "core" / "async_engine.py"
        ).is_file():
            return candidate
    raise ScannerUnavailableError("The secprobe scanner entry point could not be located.")


@lru_cache(maxsize=1)
def _secprobe_api() -> Any:
    engine_root = _secprobe_root()
    engine_path = str(engine_root)
    if engine_path not in sys.path:
        sys.path.insert(0, engine_path)
    try:
        return importlib.import_module("api_server")
    except Exception as exc:
        logger.exception("Failed to load the existing secprobe API module.")
        raise ScannerUnavailableError("The secprobe scanner could not be loaded.") from exc


def _response(scan_id: str, state: dict[str, Any]) -> ScanResponse:
    raw_status = str(state.get("status") or "unknown").lower()
    try:
        scan_status = ScanStatus(raw_status)
    except ValueError:
        scan_status = ScanStatus.unknown
    failure_message = (
        "Scanner failed. Check the backend logs."
        if scan_status == ScanStatus.failed
        else None
    )
    return ScanResponse(
        scan_id=scan_id,
        status=scan_status,
        target=str(state.get("target") or state.get("target_base_url") or ""),
        scan_type=str(state.get("scan_type") or state.get("mode") or "dast").lower(),
        depth=state.get("depth"),
        timeout=state.get("timeout"),
        total_vulnerabilities=state.get("total_vulnerabilities"),
        created_at=state.get("started_at") or state.get("created_at"),
        updated_at=state.get("updated_at"),
        report_ready=bool(state.get("report_path") or state.get("json_report_path")),
        error=failure_message,
    )


class ScanService:
    def create_scan(self, request: ScanCreate) -> ScanResponse:
        secprobe = _secprobe_api()
        valid, reason = secprobe._validate_outbound_target(
            str(request.target),
            safety_mode="safe",
            allow_private_targets=request.allow_private_targets,
        )
        if not valid:
            raise InvalidTargetError(reason)

        scan_id = str(uuid.uuid4())
        state = {
            "status": "queued",
            "target": str(request.target),
            "mode": "dast",
            "scan_type": "DAST",
            "depth": request.depth,
            "timeout": request.timeout,
            "started_at": secprobe._utc_timestamp(),
        }
        try:
            secprobe._set_scan_state(scan_id, state)
            secprobe._update_scan_state(scan_id, {"status": "running"})
            worker = threading.Thread(
                target=self._run_scan,
                args=(secprobe, scan_id, request),
                daemon=True,
                name=f"secprobe-scan-{scan_id}",
            )
            worker.start()
            watchdog = threading.Thread(
                target=secprobe._watch_scan_timeout,
                args=(scan_id, secprobe._scan_timeout_seconds()),
                daemon=True,
                name=f"secprobe-watchdog-{scan_id}",
            )
            watchdog.start()
        except Exception as exc:
            logger.exception("Failed to start secprobe scan %s.", scan_id)
            try:
                secprobe._update_scan_state(
                    scan_id,
                    {
                        "status": "failed",
                        "error": "Scanner failed to start.",
                        "completed_at": secprobe._utc_timestamp(),
                    },
                )
            except Exception:
                logger.exception("Failed to persist startup failure for scan %s.", scan_id)
            raise ScanStartupError from exc

        return _response(scan_id, secprobe._get_scan_state(scan_id) or state)

    @staticmethod
    def _run_scan(secprobe: Any, scan_id: str, request: ScanCreate) -> None:
        try:
            secprobe.run_scan(
                scan_id,
                str(request.target),
                request.depth,
                request.timeout,
            )
        except Exception:
            logger.exception("secprobe scan %s terminated unexpectedly.", scan_id)
            try:
                secprobe._update_scan_state(
                    scan_id,
                    {
                        "status": "failed",
                        "error": "Scanner failed. Check the backend logs.",
                        "completed_at": secprobe._utc_timestamp(),
                    },
                )
            except Exception:
                logger.exception("Failed to persist unexpected scan failure for %s.", scan_id)

    def get_scan(self, scan_id: str) -> ScanResponse | None:
        secprobe = _secprobe_api()
        state = secprobe._load_scan_for_response(scan_id)
        return _response(scan_id, state) if state is not None else None

    def list_scans(self, limit: int = 50) -> list[ScanResponse]:
        secprobe = _secprobe_api()
        secprobe._restore_scan_states()
        scans = secprobe._active_scan_items()
        scans.sort(
            key=lambda item: str(item[1].get("updated_at") or item[1].get("started_at") or ""),
            reverse=True,
        )
        return [_response(scan_id, state) for scan_id, state in scans[:limit]]

    def cancel_scan(self, scan_id: str) -> None:
        scan = self.get_scan(scan_id)
        if scan is None:
            raise ScanNotFoundError(scan_id)
        if scan.status in {
            ScanStatus.completed,
            ScanStatus.failed,
            ScanStatus.cancelled,
            ScanStatus.timed_out,
        }:
            raise ScanCancellationConflict("The scan is already terminal.")
        raise ScanCancellationUnsupported("The secprobe scanner has no cancellation interface.")
