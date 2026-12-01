from pydantic import BaseModel, HttpUrl, Field, ValidationError, field_validator
from typing import Optional, List, Dict, Any
from enum import Enum
from urllib.parse import urlsplit

class SafetyMode(str, Enum):
    SAFE = "safe"
    INTRUSIVE = "intrusive"
    LAB = "lab"

class ScanProfile(str, Enum):
    QUICK = "quick"
    STANDARD = "standard"
    DEEP = "deep"
    API = "api"
    FULL = "full"


def url_has_userinfo(value: str) -> bool:
    parsed_url = urlsplit(value)
    return bool(parsed_url.username or parsed_url.password)


PROFILE_DEPTHS = {
    ScanProfile.QUICK: 1,
    ScanProfile.STANDARD: 3,
    ScanProfile.DEEP: 5,
    ScanProfile.API: 3,
    ScanProfile.FULL: 9,
}

PROFILE_MAX_CRAWL_PAGES = {
    ScanProfile.QUICK: 4,
    ScanProfile.STANDARD: 12,
    ScanProfile.DEEP: 24,
    ScanProfile.API: 16,
    ScanProfile.FULL: 40,
}

PROFILE_MAX_HASH_ROUTES = {
    ScanProfile.QUICK: 3,
    ScanProfile.STANDARD: 8,
    ScanProfile.DEEP: 15,
    ScanProfile.API: 8,
    ScanProfile.FULL: 15,
}


PROFILE_DEFAULT_NUCLEI = {
    ScanProfile.QUICK: False,
    ScanProfile.STANDARD: True,
    ScanProfile.DEEP: False,
    ScanProfile.API: False,
    ScanProfile.FULL: True,
}


class ScanRequestSchema(BaseModel):
    url: HttpUrl  # Automatically validates that it's a real http/https URL
    depth: Optional[int] = Field(default=3, ge=0, le=10)  # Must be between 0 and 10
    profile: Optional[ScanProfile] = None
    timeout: Optional[int] = Field(default=10, ge=1, le=60) # Must be between 1 and 60
    safety_mode: Optional[SafetyMode] = SafetyMode.SAFE
    allow_private_targets: Optional[bool] = False
    auth: Optional[Dict[str, Any]] = None
    imports: Optional[Dict[str, Any]] = None
    sequence_workflows: Optional[List[Dict[str, Any]]] = None
    nuclei: Optional[bool] = None

    @field_validator("url", mode="before")
    @classmethod
    def reject_url_credentials(cls, value):
        if isinstance(value, str):
            try:
                contains_userinfo = url_has_userinfo(value)
            except ValueError:
                return value
            if contains_userinfo:
                raise ValueError(
                    "Target URLs must not contain credentials; configure authentication separately."
                )
        return value

class FindingRetestSchema(BaseModel):
    finding_id: str = Field(..., min_length=1)
