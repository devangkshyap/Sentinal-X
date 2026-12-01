from fastapi import APIRouter, HTTPException, Query, status

from backend.app.schemas.scan import ScanCreate, ScanResponse
from backend.app.services.scan_service import (
    InvalidTargetError,
    ScanCancellationConflict,
    ScanCancellationUnsupported,
    ScanNotFoundError,
    ScanService,
    ScannerUnavailableError,
    ScanStartupError,
)

router = APIRouter()
scan_service = ScanService()


@router.post("/scans", response_model=ScanResponse, status_code=status.HTTP_202_ACCEPTED)
def create_scan(request: ScanCreate) -> ScanResponse:
    try:
        return scan_service.create_scan(request)
    except InvalidTargetError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except ScannerUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The secprobe scanner is unavailable.",
        ) from exc
    except ScanStartupError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="The scanner could not start the scan.",
        ) from exc


@router.get("/scans", response_model=list[ScanResponse])
def list_scans(limit: int = Query(default=50, ge=1, le=100)) -> list[ScanResponse]:
    try:
        return scan_service.list_scans(limit=limit)
    except ScannerUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The secprobe scanner is unavailable.",
        ) from exc


@router.get("/scans/{scan_id}", response_model=ScanResponse)
def get_scan(scan_id: str) -> ScanResponse:
    try:
        scan = scan_service.get_scan(scan_id)
    except ScannerUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The secprobe scanner is unavailable.",
        ) from exc
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    return scan


@router.post("/scans/{scan_id}/cancel", status_code=status.HTTP_501_NOT_IMPLEMENTED)
def cancel_scan(scan_id: str) -> dict[str, str]:
    try:
        scan_service.cancel_scan(scan_id)
    except ScannerUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The secprobe scanner is unavailable.",
        ) from exc
    except ScanNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.") from exc
    except ScanCancellationConflict as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A terminal scan cannot be canceled.",
        ) from exc
    except ScanCancellationUnsupported as exc:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="The existing secprobe scanner does not support scan cancellation.",
        ) from exc
