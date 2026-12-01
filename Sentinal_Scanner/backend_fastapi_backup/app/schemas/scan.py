from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, HttpUrl


class ScanStatus(str, Enum):
    queued = "queued"
    running = "running"
    completed = "completed"
    failed = "failed"
    timed_out = "timed_out"
    cancelled = "cancelled"
    unknown = "unknown"


class ScanCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: HttpUrl
    scan_type: Literal["dast"] = "dast"
    depth: int = Field(default=3, ge=0, le=10)
    timeout: int = Field(default=10, ge=1, le=60)
    allow_private_targets: bool = False


class ScanResponse(BaseModel):
    scan_id: str
    status: ScanStatus
    target: str
    scan_type: str
    depth: int | None = None
    timeout: int | None = None
    total_vulnerabilities: int | None = None
    created_at: datetime | str | None = None
    updated_at: datetime | str | None = None
    report_ready: bool = False
    error: str | None = None
