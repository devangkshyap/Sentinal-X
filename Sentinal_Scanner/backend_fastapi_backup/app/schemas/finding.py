from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class FindingResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    finding_id: str
    title: str = ""
    vuln_type: str = "unknown"
    severity: str = "unknown"
    confidence: int = 0
    target_url: str = ""
    normalized_endpoint: str = ""
    method: str = "GET"
    parameter_name: str = ""
    parameter_location: str = "unknown"
    auth_role: str = "anonymous"
    discovery_method: str = ""
    discovery_evidence: str = ""
    proof_status: str = "not_attempted"
    cwe: str = ""
    owasp_category: str = ""
    cvss_score: float = 0.0
    cvss_vector: str = ""
    remediation: str = ""
    references: list[str] = Field(default_factory=list)
    created_at: str = ""
    updated_at: str = ""
    scan_id: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)
