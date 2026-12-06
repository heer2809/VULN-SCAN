"""FastAPI application entrypoint for the VULN-SCAN platform."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from backend.scanner_orchestrator import resolve_modules, submit_scan_async
from backend.ml_payload import payload_classifier
from backend.schemas import (
    FindingResponse,
    PayloadAnalysisRequest,
    ReportResponse,
    ScanCreateRequest,
    ScanDetailResponse,
    ScanResponse,
)
from database.db import Database, get_database, utc_now_iso
from reports.pdf_generator import generate_scan_pdf_report
from scanners.base import parse_target
from scanners.nmap_scanner import check_nmap_status
from scanners.zap_scanner import check_zap_status

app = FastAPI(
    title="VULN-SCAN API",
    description="Authorized Automated Vulnerability Assessment & Security Posture Platform",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def get_db() -> Database:
    return get_database()


@app.get("/api/health")
def health_check() -> dict[str, str]:
    """Return service health status."""
    return {"status": "ok", "service": "VULN-SCAN"}


@app.get("/api/tools/status")
def tools_status() -> dict[str, Any]:
    """Check runtime availability of Nmap, OWASP ZAP, and built-in Python scanners."""
    return {
        "nmap": check_nmap_status(),
        "zap": check_zap_status(),
        "headers": {"available": True, "message": "HTTP Security Header Analyzer ready."},
        "tls": {"available": True, "message": "SSL/TLS Inspector ready."},
        "config": {"available": True, "message": "Passive Web Config Checker ready."},
    }


@app.get("/api/ml/status")
def payload_ml_status() -> dict[str, Any]:
    """Return payload classifier availability and held-out dataset metrics."""
    return payload_classifier.status()


@app.post("/api/ml/analyze")
def analyze_payload(payload_request: PayloadAnalysisRequest) -> dict[str, Any]:
    """Classify an HTTP parameter value without sending any data to an external service."""
    try:
        return payload_classifier.predict(payload_request.payload)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc



@app.get("/api/stats")
def dashboard_stats(db: Database = Depends(get_db)) -> dict[str, Any]:
    """Return aggregate vulnerability and scan statistics for the dashboard."""
    return db.get_dashboard_stats()


@app.post("/api/scans", response_model=ScanResponse, status_code=201)
def create_scan(
    payload: ScanCreateRequest,
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    """Validate authorization and target, create a scan record, and start scanning."""
    if not payload.authorized_confirmed:
        raise HTTPException(
            status_code=400,
            detail=(
                "Explicit authorization confirmation is required. "
                "VULN-SCAN only scans explicitly authorized targets."
            ),
        )

    try:
        parsed = parse_target(payload.target)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    modules = resolve_modules(payload.scan_profile, payload.modules)
    scan_id = str(uuid.uuid4())
    scan_record = db.create_scan(
        {
            "id": scan_id,
            "target": parsed.raw_target,
            "normalized_url": parsed.normalized_url,
            "hostname": parsed.hostname,
            "port": parsed.port,
            "scheme": parsed.scheme,
            "authorized_confirmed": True,
            "scan_profile": payload.scan_profile,
            "modules_requested": modules,
            "module_statuses": {m: {"status": "queued"} for m in modules},
            "status": "queued",
            "progress": 0,
            "current_stage": "queued",
            "created_at": utc_now_iso(),
            "summary_stats": {
                "total_findings": 0,
                "severity_counts": {
                    "Critical": 0,
                    "High": 0,
                    "Medium": 0,
                    "Low": 0,
                    "Informational": 0,
                },
                "confirmed_count": 0,
                "potential_count": 0,
                "max_cvss": 0.0,
                "avg_cvss": 0.0,
                "risk_index": 0,
            },
        }
    )
    db.add_scan_event(
        scan_id,
        "queued",
        "info",
        f"Scan queued for authorized target {parsed.normalized_url} ({len(modules)} modules).",
    )
    submit_scan_async(scan_id, db)
    return scan_record


@app.get("/api/scans", response_model=list[ScanResponse])
def list_scans(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Database = Depends(get_db),
) -> list[dict[str, Any]]:
    """Return scan history ordered by creation time descending."""
    return db.list_scans(limit=limit, offset=offset)


@app.get("/api/scans/{scan_id}", response_model=ScanDetailResponse)
def get_scan(scan_id: str, db: Database = Depends(get_db)) -> dict[str, Any]:
    """Return full scan details, module statuses, and timeline events."""
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    scan["events"] = db.get_scan_events(scan_id)
    return scan


@app.delete("/api/scans/{scan_id}")
def delete_scan(scan_id: str, db: Database = Depends(get_db)) -> dict[str, str]:
    """Delete a scan and its associated findings, events, and report metadata."""
    reports = db.list_reports(scan_id=scan_id)
    for report in reports:
        file_path = Path(report["file_path"])
        if file_path.is_file():
            file_path.unlink()
    deleted = db.delete_scan(scan_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return {"status": "deleted", "scan_id": scan_id}


@app.get("/api/scans/{scan_id}/findings", response_model=list[FindingResponse])
def get_scan_findings(
    scan_id: str,
    severity: str | None = Query(default=None),
    confidence: str | None = Query(default=None),
    scanner_source: str | None = Query(default=None),
    db: Database = Depends(get_db),
) -> list[dict[str, Any]]:
    """Retrieve vulnerability findings for a specific scan."""
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return db.get_findings(
        scan_id=scan_id,
        severity=severity,
        confidence=confidence,
        scanner_source=scanner_source,
    )


@app.get("/api/findings", response_model=list[FindingResponse])
def list_all_findings(
    severity: str | None = Query(default=None),
    confidence: str | None = Query(default=None),
    scanner_source: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=500),
    db: Database = Depends(get_db),
) -> list[dict[str, Any]]:
    """Query findings across all scans."""
    return db.get_findings(
        severity=severity,
        confidence=confidence,
        scanner_source=scanner_source,
        limit=limit,
    )


@app.post("/api/scans/{scan_id}/report", response_model=ReportResponse, status_code=201)
def generate_report(
    scan_id: str,
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    """Generate a downloadable PDF security report for a scan."""
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    if scan["status"] in ("queued", "running"):
        raise HTTPException(
            status_code=409,
            detail="Scan is still in progress. Wait until completion to generate a report.",
        )

    existing_reports = db.list_reports(scan_id=scan_id)
    if existing_reports:
        existing = existing_reports[0]
        if Path(existing["file_path"]).is_file():
            return existing
        db.delete_report(existing["id"])

    findings = db.get_findings(scan_id=scan_id)
    pdf_meta = generate_scan_pdf_report(scan=scan, findings=findings)
    report_record = db.add_report(
        {
            "id": str(uuid.uuid4()),
            "scan_id": scan_id,
            "filename": pdf_meta["filename"],
            "file_path": pdf_meta["file_path"],
            "format": pdf_meta["format"],
            "file_size_bytes": pdf_meta["file_size_bytes"],
            "generated_at": utc_now_iso(),
        }
    )
    return report_record


@app.get("/api/reports", response_model=list[ReportResponse])
def list_reports(
    scan_id: str | None = Query(default=None),
    db: Database = Depends(get_db),
) -> list[dict[str, Any]]:
    """List generated PDF reports."""
    return db.list_reports(scan_id=scan_id)


@app.get("/api/reports/{report_id}/download")
def download_report(
    report_id: str,
    db: Database = Depends(get_db),
) -> FileResponse:
    """Download a generated PDF report by report ID."""
    report = db.get_report(report_id)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found.")
    file_path = Path(report["file_path"])
    if not file_path.is_file():
        raise HTTPException(status_code=404, detail="Report PDF file missing on disk.")
    return FileResponse(
        path=str(file_path),
        media_type="application/pdf",
        filename=report["filename"],
    )


@app.delete("/api/reports/{report_id}")
def delete_report(
    report_id: str,
    db: Database = Depends(get_db),
) -> dict[str, str]:
    """Delete a generated PDF report and its metadata."""
    report = db.delete_report(report_id)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found.")
    file_path = Path(report["file_path"])
    if file_path.is_file():
        file_path.unlink()
    return {"status": "deleted", "report_id": report_id}
