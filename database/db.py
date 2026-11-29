"""SQLite persistence layer for VULN-SCAN."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "vuln_scan.db"

SEVERITY_ORDER = {
    "Critical": 5,
    "High": 4,
    "Medium": 3,
    "Low": 2,
    "Informational": 1,
}


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


class Database:
    """Thread-safe SQLite repository for scans, findings, timeline events, and reports."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        resolved = db_path or os.environ.get("VULN_SCAN_DB_PATH") or DEFAULT_DB_PATH
        self.db_path = Path(resolved)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.init_db()

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_db(self) -> None:
        """Create required tables and indexes if they do not exist."""
        with self._lock, self._connection() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    target TEXT NOT NULL,
                    normalized_url TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    port INTEGER,
                    scheme TEXT NOT NULL,
                    authorized_confirmed INTEGER NOT NULL DEFAULT 0,
                    scan_profile TEXT NOT NULL DEFAULT 'standard',
                    modules_requested TEXT NOT NULL,
                    module_statuses TEXT NOT NULL,
                    status TEXT NOT NULL,
                    progress INTEGER NOT NULL DEFAULT 0,
                    current_stage TEXT NOT NULL DEFAULT 'queued',
                    created_at TEXT NOT NULL,
                    started_at TEXT,
                    completed_at TEXT,
                    error_message TEXT,
                    summary_stats TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS findings (
                    id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    category TEXT NOT NULL,
                    owasp_category TEXT NOT NULL,
                    scanner_source TEXT NOT NULL,
                    confidence TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    cvss_score REAL,
                    cvss_vector TEXT,
                    affected_asset TEXT NOT NULL,
                    evidence TEXT NOT NULL,
                    description TEXT NOT NULL,
                    why_it_matters TEXT NOT NULL,
                    possible_impact TEXT NOT NULL,
                    recommended_fix TEXT NOT NULL,
                    references_json TEXT NOT NULL,
                    discovered_at TEXT NOT NULL,
                    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS scan_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    status TEXT NOT NULL,
                    message TEXT NOT NULL,
                    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS reports (
                    id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    format TEXT NOT NULL DEFAULT 'pdf',
                    file_size_bytes INTEGER NOT NULL DEFAULT 0,
                    generated_at TEXT NOT NULL,
                    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
                CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
                CREATE INDEX IF NOT EXISTS idx_events_scan_id ON scan_events(scan_id);
                CREATE INDEX IF NOT EXISTS idx_reports_scan_id ON reports(scan_id);
                """
            )

    @staticmethod
    def _deserialize_scan(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        data["authorized_confirmed"] = bool(data["authorized_confirmed"])
        data["modules_requested"] = json.loads(data["modules_requested"])
        data["module_statuses"] = json.loads(data["module_statuses"])
        data["summary_stats"] = json.loads(data["summary_stats"])
        return data

    @staticmethod
    def _deserialize_finding(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        data["references"] = json.loads(data.pop("references_json"))
        return data

    def create_scan(self, scan_data: dict[str, Any]) -> dict[str, Any]:
        """Insert a new scan record."""
        with self._lock, self._connection() as conn:
            conn.execute(
                """
                INSERT INTO scans (
                    id, target, normalized_url, hostname, port, scheme,
                    authorized_confirmed, scan_profile, modules_requested,
                    module_statuses, status, progress, current_stage,
                    created_at, started_at, completed_at, error_message, summary_stats
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_data["id"],
                    scan_data["target"],
                    scan_data["normalized_url"],
                    scan_data["hostname"],
                    scan_data.get("port"),
                    scan_data["scheme"],
                    1 if scan_data.get("authorized_confirmed") else 0,
                    scan_data.get("scan_profile", "standard"),
                    json.dumps(scan_data.get("modules_requested", [])),
                    json.dumps(scan_data.get("module_statuses", {})),
                    scan_data.get("status", "queued"),
                    scan_data.get("progress", 0),
                    scan_data.get("current_stage", "queued"),
                    scan_data.get("created_at", utc_now_iso()),
                    scan_data.get("started_at"),
                    scan_data.get("completed_at"),
                    scan_data.get("error_message"),
                    json.dumps(scan_data.get("summary_stats", {})),
                ),
            )
        return self.get_scan(scan_data["id"])  # type: ignore[return-value]

    def update_scan(self, scan_id: str, **updates: Any) -> dict[str, Any] | None:
        """Update specific fields of an existing scan."""
        if not updates:
            return self.get_scan(scan_id)

        json_fields = {"modules_requested", "module_statuses", "summary_stats"}
        columns: list[str] = []
        values: list[Any] = []
        for key, value in updates.items():
            if key in json_fields:
                columns.append(f"{key} = ?")
                values.append(json.dumps(value))
            elif key == "authorized_confirmed":
                columns.append(f"{key} = ?")
                values.append(1 if value else 0)
            else:
                columns.append(f"{key} = ?")
                values.append(value)
        values.append(scan_id)

        with self._lock, self._connection() as conn:
            conn.execute(
                f"UPDATE scans SET {', '.join(columns)} WHERE id = ?",
                tuple(values),
            )
        return self.get_scan(scan_id)

    def get_scan(self, scan_id: str) -> dict[str, Any] | None:
        """Fetch a single scan by ID."""
        with self._connection() as conn:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return self._deserialize_scan(row) if row else None

    def list_scans(self, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        """List scans ordered by newest first."""
        with self._connection() as conn:
            rows = conn.execute(
                "SELECT * FROM scans ORDER BY created_at DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        return [self._deserialize_scan(r) for r in rows]

    def delete_scan(self, scan_id: str) -> bool:
        """Delete a scan and cascade its findings, events, and reports."""
        with self._lock, self._connection() as conn:
            cursor = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        return cursor.rowcount > 0

    def delete_report(self, report_id: str) -> dict[str, Any] | None:
        """Delete report metadata and return its metadata for file cleanup."""
        report = self.get_report(report_id)
        if not report:
            return None
        with self._lock, self._connection() as conn:
            conn.execute("DELETE FROM reports WHERE id = ?", (report_id,))
        return report

    def add_scan_event(
        self, scan_id: str, stage: str, status: str, message: str
    ) -> dict[str, Any]:
        """Append a timeline event to a scan."""
        timestamp = utc_now_iso()
        with self._lock, self._connection() as conn:
            cursor = conn.execute(
                """
                INSERT INTO scan_events (scan_id, timestamp, stage, status, message)
                VALUES (?, ?, ?, ?, ?)
                """,
                (scan_id, timestamp, stage, status, message),
            )
            event_id = cursor.lastrowid
        return {
            "id": event_id,
            "scan_id": scan_id,
            "timestamp": timestamp,
            "stage": stage,
            "status": status,
            "message": message,
        }

    def get_scan_events(self, scan_id: str) -> list[dict[str, Any]]:
        """Return ordered timeline events for a scan."""
        with self._connection() as conn:
            rows = conn.execute(
                "SELECT * FROM scan_events WHERE scan_id = ? ORDER BY id ASC",
                (scan_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def add_findings(self, findings: list[dict[str, Any]]) -> None:
        """Bulk insert findings for a scan."""
        if not findings:
            return
        with self._lock, self._connection() as conn:
            conn.executemany(
                """
                INSERT INTO findings (
                    id, scan_id, rule_id, title, category, owasp_category,
                    scanner_source, confidence, severity, cvss_score, cvss_vector,
                    affected_asset, evidence, description, why_it_matters,
                    possible_impact, recommended_fix, references_json, discovered_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        item["id"],
                        item["scan_id"],
                        item["rule_id"],
                        item["title"],
                        item["category"],
                        item["owasp_category"],
                        item["scanner_source"],
                        item["confidence"],
                        item["severity"],
                        item.get("cvss_score"),
                        item.get("cvss_vector"),
                        item["affected_asset"],
                        item["evidence"],
                        item["description"],
                        item["why_it_matters"],
                        item["possible_impact"],
                        item["recommended_fix"],
                        json.dumps(item.get("references", [])),
                        item.get("discovered_at", utc_now_iso()),
                    )
                    for item in findings
                ],
            )

    def get_findings(
        self,
        scan_id: str | None = None,
        severity: str | None = None,
        confidence: str | None = None,
        scanner_source: str | None = None,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        """Query findings with optional filters, sorted by severity descending."""
        clauses: list[str] = []
        params: list[Any] = []
        if scan_id:
            clauses.append("scan_id = ?")
            params.append(scan_id)
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if confidence:
            clauses.append("confidence = ?")
            params.append(confidence)
        if scanner_source:
            clauses.append("scanner_source = ?")
            params.append(scanner_source)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self._connection() as conn:
            rows = conn.execute(
                f"SELECT * FROM findings {where_sql} ORDER BY discovered_at DESC LIMIT ?",
                tuple(params),
            ).fetchall()

        results = [self._deserialize_finding(r) for r in rows]
        results.sort(
            key=lambda f: (
                -SEVERITY_ORDER.get(f["severity"], 0),
                -(f["cvss_score"] or 0.0),
                f["title"],
            )
        )
        return results

    def add_report(self, report_data: dict[str, Any]) -> dict[str, Any]:
        """Store metadata for a generated report."""
        with self._lock, self._connection() as conn:
            conn.execute(
                """
                INSERT INTO reports (id, scan_id, filename, file_path, format, file_size_bytes, generated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report_data["id"],
                    report_data["scan_id"],
                    report_data["filename"],
                    report_data["file_path"],
                    report_data.get("format", "pdf"),
                    report_data.get("file_size_bytes", 0),
                    report_data.get("generated_at", utc_now_iso()),
                ),
            )
        return self.get_report(report_data["id"])  # type: ignore[return-value]

    def get_report(self, report_id: str) -> dict[str, Any] | None:
        """Fetch report metadata by ID."""
        with self._connection() as conn:
            row = conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
        return dict(row) if row else None

    def list_reports(self, scan_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        """List generated reports, optionally filtered by scan_id."""
        with self._connection() as conn:
            if scan_id:
                rows = conn.execute(
                    "SELECT * FROM reports WHERE scan_id = ? ORDER BY generated_at DESC LIMIT ?",
                    (scan_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM reports ORDER BY generated_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [dict(r) for r in rows]

    def get_dashboard_stats(self) -> dict[str, Any]:
        """Compute aggregate statistics across scans, findings, and reports."""
        with self._connection() as conn:
            total_scans = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
            active_scans = conn.execute(
                "SELECT COUNT(*) FROM scans WHERE status IN ('queued', 'running')"
            ).fetchone()[0]
            completed_scans = conn.execute(
                "SELECT COUNT(*) FROM scans WHERE status = 'completed'"
            ).fetchone()[0]
            total_findings = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
            total_reports = conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0]

            severity_rows = conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM findings GROUP BY severity"
            ).fetchall()
            confidence_rows = conn.execute(
                "SELECT confidence, COUNT(*) AS cnt FROM findings GROUP BY confidence"
            ).fetchall()
            category_rows = conn.execute(
                "SELECT owasp_category, COUNT(*) AS cnt FROM findings GROUP BY owasp_category ORDER BY cnt DESC LIMIT 6"
            ).fetchall()

        severity_counts = {
            "Critical": 0,
            "High": 0,
            "Medium": 0,
            "Low": 0,
            "Informational": 0,
        }
        for row in severity_rows:
            if row["severity"] in severity_counts:
                severity_counts[row["severity"]] = row["cnt"]

        confidence_counts = {"Confirmed": 0, "Potential": 0, "Informational": 0}
        for row in confidence_rows:
            if row["confidence"] in confidence_counts:
                confidence_counts[row["confidence"]] = row["cnt"]

        return {
            "total_scans": total_scans,
            "active_scans": active_scans,
            "completed_scans": completed_scans,
            "total_findings": total_findings,
            "total_reports": total_reports,
            "severity_distribution": severity_counts,
            "confidence_distribution": confidence_counts,
            "top_owasp_categories": [
                {"category": r["owasp_category"], "count": r["cnt"]} for r in category_rows
            ],
        }


_db_instance: Database | None = None
_db_lock = threading.Lock()


def get_database() -> Database:
    """Return singleton Database instance."""
    global _db_instance
    with _db_lock:
        if _db_instance is None:
            _db_instance = Database()
        return _db_instance
