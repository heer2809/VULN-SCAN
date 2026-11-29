"""Isolated, time-limited scan orchestration across modular VULN-SCAN scanners."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Any

from database.db import Database, utc_now_iso
from scanners.base import BaseScanner, ScanTarget, ScannerResult, parse_target
from scanners.config_scanner import ConfigScanner
from scanners.header_scanner import HeaderScanner
from scanners.nmap_scanner import NmapScanner
from scanners.tls_scanner import TLSScanner
from scanners.zap_scanner import ZapScanner
from security_analysis.analyzer import RawObservation, analyze_observations
from security_analysis.risk_engine import compute_scan_risk_summary

SUPPORTED_MODULES = ("nmap", "headers", "tls", "config", "zap")

PROFILE_MODULES: dict[str, list[str]] = {
    "quick": ["headers", "config"],
    "standard": ["nmap", "headers", "tls", "config"],
    "deep": ["nmap", "headers", "tls", "config", "zap"],
}

_EXECUTOR = ThreadPoolExecutor(max_workers=4, thread_name_prefix="vuln-scan-worker")


def resolve_modules(scan_profile: str, requested: list[str] | None) -> list[str]:
    """Resolve and validate the ordered list of scanner modules to execute."""
    if requested:
        filtered = [m.strip().lower() for m in requested if m.strip().lower() in SUPPORTED_MODULES]
        if filtered:
            # Preserve canonical ordering without duplicates
            return [m for m in SUPPORTED_MODULES if m in filtered]
    return list(PROFILE_MODULES.get(scan_profile, PROFILE_MODULES["standard"]))


def _build_scanner(module_name: str) -> BaseScanner:
    scanners: dict[str, BaseScanner] = {
        "nmap": NmapScanner(timeout_seconds=35.0),
        "headers": HeaderScanner(timeout_seconds=12.0),
        "tls": TLSScanner(timeout_seconds=10.0),
        "config": ConfigScanner(timeout_seconds=12.0),
        "zap": ZapScanner(timeout_seconds=45.0),
    }
    return scanners[module_name]


def execute_scan(scan_id: str, db: Database) -> None:
    """Run all requested scanner modules for a scan, analyze findings, and persist results."""
    scan = db.get_scan(scan_id)
    if not scan:
        return

    try:
        target: ScanTarget = parse_target(scan["target"])
    except ValueError as exc:
        db.update_scan(
            scan_id,
            status="failed",
            progress=100,
            current_stage="validation_failed",
            completed_at=utc_now_iso(),
            error_message=str(exc),
        )
        db.add_scan_event(scan_id, "validation", "error", str(exc))
        return

    modules: list[str] = scan["modules_requested"]
    module_statuses: dict[str, Any] = {m: {"status": "pending"} for m in modules}

    db.update_scan(
        scan_id,
        status="running",
        progress=5,
        current_stage="initializing",
        started_at=utc_now_iso(),
        module_statuses=module_statuses,
    )
    db.add_scan_event(
        scan_id,
        "initializing",
        "running",
        f"Starting authorized {scan['scan_profile']} assessment against {target.normalized_url}.",
    )

    all_observations: list[RawObservation] = []
    total_modules = max(len(modules), 1)

    for idx, mod_name in enumerate(modules):
        base_progress = 10 + int((idx / total_modules) * 75)
        module_statuses[mod_name] = {"status": "running"}
        db.update_scan(
            scan_id,
            progress=base_progress,
            current_stage=f"scanning:{mod_name}",
            module_statuses=module_statuses,
        )
        db.add_scan_event(
            scan_id,
            mod_name,
            "running",
            f"Executing {mod_name.upper()} module...",
        )

        scanner = _build_scanner(mod_name)
        try:
            result: ScannerResult = scanner.run(target)
        except Exception as exc:
            result = ScannerResult(
                module=mod_name,
                status="failed",
                error=f"Unexpected module error: {exc}",
            )

        all_observations.extend(result.observations)
        module_statuses[mod_name] = {
            "status": result.status,
            "observations_count": len(result.observations),
            "note": result.metadata.get("note") or result.metadata.get("mode"),
            "error": result.error,
            "metadata": result.metadata,
        }

        event_status = "completed"
        if result.status == "unavailable":
            event_status = "warning"
            msg = result.error or f"{mod_name.upper()} unavailable."
        elif result.status == "failed":
            event_status = "error"
            msg = result.error or f"{mod_name.upper()} failed."
        else:
            msg = f"{mod_name.upper()} finished with {len(result.observations)} observation(s)."

        db.update_scan(scan_id, module_statuses=module_statuses)
        db.add_scan_event(scan_id, mod_name, event_status, msg)

    # Vulnerability Analysis & Risk Scoring
    db.update_scan(scan_id, progress=90, current_stage="analyzing")
    db.add_scan_event(
        scan_id,
        "analyzing",
        "running",
        "Correlating evidence, calculating CVSS v3.1 scores, and mapping remediation guidance.",
    )

    findings = analyze_observations(scan_id, all_observations)
    db.add_findings(findings)
    summary_stats = compute_scan_risk_summary(findings)

    # Mark failed only if every single module failed hard
    all_failed = all(
        info.get("status") == "failed" for info in module_statuses.values()
    )
    final_status = "failed" if all_failed and modules else "completed"
    error_message = (
        "All selected scanner modules failed to reach or assess the target."
        if final_status == "failed"
        else None
    )

    db.update_scan(
        scan_id,
        status=final_status,
        progress=100,
        current_stage="completed" if final_status == "completed" else "failed",
        completed_at=utc_now_iso(),
        error_message=error_message,
        summary_stats=summary_stats,
        module_statuses=module_statuses,
    )
    db.add_scan_event(
        scan_id,
        "completed",
        "completed" if final_status == "completed" else "error",
        (
            f"Assessment completed: {summary_stats['total_findings']} finding(s) recorded "
            f"(Risk Index: {summary_stats['risk_index']}/100)."
            if final_status == "completed"
            else "Assessment failed across all modules."
        ),
    )


def submit_scan_async(scan_id: str, db: Database) -> None:
    """Schedule scan execution on the bounded background worker pool."""
    _EXECUTOR.submit(execute_scan, scan_id, db)
