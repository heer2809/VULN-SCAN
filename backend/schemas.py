"""Pydantic request and response models for the VULN-SCAN API."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class ScanCreateRequest(BaseModel):
    """Payload to initiate an authorized vulnerability scan."""

    target: str = Field(..., min_length=1, max_length=500, description="Authorized URL, hostname, or IP.")
    authorized_confirmed: bool = Field(
        ...,
        description="Explicit confirmation that the user is authorized to scan the target.",
    )
    scan_profile: Literal["quick", "standard", "deep"] = Field(
        default="standard",
        description="Scan depth preset.",
    )
    modules: list[str] | None = Field(
        default=None,
        description="Optional explicit list of modules (nmap, headers, tls, config, zap).",
    )


class PayloadAnalysisRequest(BaseModel):
    """Payload submitted to the optional HTTP parameter classifier."""

    payload: str = Field(..., min_length=1, max_length=20_000)


class ScanEventResponse(BaseModel):
    id: int
    scan_id: str
    timestamp: str
    stage: str
    status: str
    message: str


class ScanResponse(BaseModel):
    id: str
    target: str
    normalized_url: str
    hostname: str
    port: int | None
    scheme: str
    authorized_confirmed: bool
    scan_profile: str
    modules_requested: list[str]
    module_statuses: dict[str, Any]
    status: str
    progress: int
    current_stage: str
    created_at: str
    started_at: str | None
    completed_at: str | None
    error_message: str | None
    summary_stats: dict[str, Any]


class ScanDetailResponse(ScanResponse):
    events: list[ScanEventResponse] = Field(default_factory=list)


class FindingResponse(BaseModel):
    id: str
    scan_id: str
    rule_id: str
    title: str
    category: str
    owasp_category: str
    scanner_source: str
    confidence: str
    severity: str
    cvss_score: float | None
    cvss_vector: str | None
    affected_asset: str
    evidence: str
    description: str
    why_it_matters: str
    possible_impact: str
    recommended_fix: str
    references: list[str]
    discovered_at: str


class ReportResponse(BaseModel):
    id: str
    scan_id: str
    filename: str
    file_path: str
    format: str
    file_size_bytes: int
    generated_at: str
