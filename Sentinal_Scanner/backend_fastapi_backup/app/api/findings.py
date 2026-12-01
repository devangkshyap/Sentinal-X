from fastapi import APIRouter, HTTPException, status

from backend.app.schemas.finding import FindingResponse
from backend.app.services.finding_service import FindingService
from backend.app.services.scan_service import ScanService, ScannerUnavailableError

router = APIRouter()
finding_service = FindingService()
scan_service = ScanService()


@router.get("/scans/{scan_id}/findings", response_model=list[FindingResponse])
def list_scan_findings(scan_id: str) -> list[FindingResponse]:
    try:
        if scan_service.get_scan(scan_id) is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
        return finding_service.list_findings(scan_id)
    except ScannerUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The secprobebe scanner is unavailable.",
        ) from exc


@router.get("/findings/{finding_id}", response_model=FindingResponse)
def get_finding(finding_id: str) -> FindingResponse:
    try:
        finding = finding_service.get_finding(finding_id)
    except ScannerUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The secprobe scanner is unavailable.",
        ) from exc
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")
    return finding
