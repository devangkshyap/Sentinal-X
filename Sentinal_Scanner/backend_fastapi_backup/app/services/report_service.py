from __future__ import annotations

from pathlib import Path

from backend.app.schemas.report import ReportResponse
from backend.app.services.scan_service import (
    ScanNotFoundError,
    ScanService,
    _secprobe_api,
)


class ReportService:
    def __init__(self) -> None:
        self.scan_service = ScanService()

    def get_report(self, scan_id: str) -> ReportResponse:
        scan = self.scan_service.get_scan(scan_id)
        if scan is None:
            raise ScanNotFoundError(scan_id)
        pdf_path = self._report_path(scan_id, "pdf")
        json_path = self._report_path(scan_id, "json")
        return ReportResponse(
            scan_id=scan_id,
            status=scan.status,
            available=pdf_path is not None or json_path is not None,
            pdf_available=pdf_path is not None,
            json_available=json_path is not None,
        )

    def get_report_file(self, scan_id: str, report_type: str) -> Path | None:
        scan = self.scan_service.get_scan(scan_id)
        if scan is None:
            raise ScanNotFoundError(scan_id)
        return self._report_path(scan_id, report_type)

    @staticmethod
    def _report_path(scan_id: str, report_type: str) -> Path | None:
        secprobe = _secprobe_api()
        scan = secprobe._load_scan_for_response(scan_id)
        if scan is None:
            raise ScanNotFoundError(scan_id)
        if scan.get("status") != "completed":
            return None
        state_key = "report_path" if report_type == "pdf" else "json_report_path"
        raw_path = scan.get(state_key)
        if not raw_path:
            return None
        validated = secprobe._validated_report_path(raw_path)
        if not validated:
            return None
        path = Path(validated)
        if not path.is_file():
            return None
        return path
