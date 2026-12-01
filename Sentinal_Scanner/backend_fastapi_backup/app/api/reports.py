from fastapi import APIRouter, HTTPException, status
from fastapi.responses import FileResponse

from backend.app.schemas.report import ReportResponse
from backend.app.services.report_service import ReportService
from backend.app.services.scan_service import ScanNotFoundError, ScannerUnavailableError

router = APIRouter()
report_service = ReportService()


@router.get("/scans/{scan_id}/report", response_model=ReportResponse)
def get_report(scan_id: str) -> ReportResponse:
    try:
        report = report_service.get_report(scan_id)
    except ScanNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.") from exc
    except ScannerUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The secprobe scanner is unavailable.",
        ) from exc
    return report


@router.get("/scans/{scan_id}/report/pdf")
def get_pdf_report(scan_id: str) -> FileResponse:
    try:
        path = report_service.get_report_file(scan_id, "pdf")
    except ScanNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.") from exc
    except ScannerUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The secprobe scanner is unavailable.",
        ) from exc
    if path is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="PDF report is not available.",
        )
    return FileResponse(path, media_type="application/pdf", filename=path.name)


@router.get("/scans/{scan_id}/report/json")
def get_json_report(scan_id: str) -> FileResponse:
    try:
        path = report_service.get_report_file(scan_id, "json")
    except ScanNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.") from exc
    except ScannerUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The secprobe scanner is unavailable.",
        ) from exc
    if path is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="JSON report is not available.",
        )
    return FileResponse(path, media_type="application/json", filename=path.name)
