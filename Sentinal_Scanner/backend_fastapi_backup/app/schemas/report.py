from pydantic import BaseModel

from backend.app.schemas.scan import ScanStatus


class ReportResponse(BaseModel):
    scan_id: str
    status: ScanStatus
    available: bool
    pdf_available: bool
    json_available: bool
