"""Integration tests for FastAPI backend endpoints, SQLite persistence, and PDF reports."""

from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.main import app, get_db
from database.db import Database


class _SimpleLabHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "DemoLab/0.1")
        self.end_headers()
        self.wfile.write(b"<html><body>Hello VULN-SCAN Lab</body></html>")


@pytest.fixture(scope="module")
def local_target_url():
    server = HTTPServer(("127.0.0.1", 0), _SimpleLabHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture()
def api_client(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "test_vuln_scan.db"
    reports_dir = tmp_path / "reports"
    monkeypatch.setenv("VULN_SCAN_REPORTS_DIR", str(reports_dir))
    test_db = Database(db_path=db_file)
    app.dependency_overrides[get_db] = lambda: test_db
    with TestClient(app) as client:
        yield client
    app.dependency_overrides.clear()


def test_health_and_tools_endpoints(api_client: TestClient) -> None:
    health = api_client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    tools = api_client.get("/api/tools/status")
    assert tools.status_code == 200
    body = tools.json()
    assert "nmap" in body
    assert "zap" in body
    assert body["headers"]["available"] is True


def test_payload_ml_endpoints(api_client: TestClient) -> None:
    status = api_client.get("/api/ml/status")
    assert status.status_code == 200
    assert status.json()["available"] is True

    result = api_client.post(
        "/api/ml/analyze",
        json={"payload": "' OR 1=1 --"},
    )
    assert result.status_code == 200
    body = result.json()
    assert body["classification"] in ("anomaly", "benign")
    assert 0.0 <= body["anomaly_probability"] <= 1.0


def test_authorization_and_target_guards(api_client: TestClient) -> None:
    unauth = api_client.post(
        "/api/scans",
        json={
            "target": "http://127.0.0.1:8000",
            "authorized_confirmed": False,
            "scan_profile": "quick",
        },
    )
    assert unauth.status_code == 400

    bad_target = api_client.post(
        "/api/scans",
        json={
            "target": "http://localhost;whoami",
            "authorized_confirmed": True,
            "scan_profile": "quick",
        },
    )
    assert bad_target.status_code == 422


def test_end_to_end_scan_findings_and_pdf_report(
    api_client: TestClient, local_target_url: str
) -> None:
    create_resp = api_client.post(
        "/api/scans",
        json={
            "target": local_target_url,
            "authorized_confirmed": True,
            "scan_profile": "quick",
            "modules": ["headers", "config"],
        },
    )
    assert create_resp.status_code == 201
    scan_id = create_resp.json()["id"]

    # Poll until background worker completes
    deadline = time.monotonic() + 15.0
    scan_detail = None
    while time.monotonic() < deadline:
        detail_resp = api_client.get(f"/api/scans/{scan_id}")
        assert detail_resp.status_code == 200
        scan_detail = detail_resp.json()
        if scan_detail["status"] in ("completed", "failed"):
            break
        time.sleep(0.25)

    assert scan_detail is not None
    assert scan_detail["status"] == "completed"
    assert scan_detail["progress"] == 100
    assert len(scan_detail["events"]) >= 3

    findings_resp = api_client.get(f"/api/scans/{scan_id}/findings")
    assert findings_resp.status_code == 200
    findings = findings_resp.json()
    assert len(findings) >= 3
    assert any(f["rule_id"] == "HDR_MISSING_CSP" for f in findings)

    # Generate PDF report
    report_resp = api_client.post(f"/api/scans/{scan_id}/report")
    assert report_resp.status_code == 201
    report_meta = report_resp.json()
    assert report_meta["file_size_bytes"] > 500

    # Download PDF report
    dl_resp = api_client.get(f"/api/reports/{report_meta['id']}/download")
    assert dl_resp.status_code == 200
    assert dl_resp.headers["content-type"] == "application/pdf"
    assert dl_resp.content.startswith(b"%PDF-")

    # Report generation is idempotent while the existing PDF is available.
    repeat_resp = api_client.post(f"/api/scans/{scan_id}/report")
    assert repeat_resp.status_code == 201
    assert repeat_resp.json()["id"] == report_meta["id"]

    # Report deletion removes both metadata and download availability.
    report_delete_resp = api_client.delete(f"/api/reports/{report_meta['id']}")
    assert report_delete_resp.status_code == 200
    assert api_client.get(f"/api/reports/{report_meta['id']}/download").status_code == 404

    # Recreate a report before checking dashboard/report integration.
    report_resp = api_client.post(f"/api/scans/{scan_id}/report")
    assert report_resp.status_code == 201
    report_meta = report_resp.json()

    # Dashboard stats & history
    stats_resp = api_client.get("/api/stats")
    assert stats_resp.status_code == 200
    assert stats_resp.json()["total_scans"] == 1
    assert stats_resp.json()["total_reports"] == 1

    # Delete scan
    del_resp = api_client.delete(f"/api/scans/{scan_id}")
    assert del_resp.status_code == 200
    assert api_client.get(f"/api/scans/{scan_id}").status_code == 404
