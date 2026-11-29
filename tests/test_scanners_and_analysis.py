"""Unit and module tests for VULN-SCAN scanners, analyzer, CVSS engine, and remediation."""

from __future__ import annotations

import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from scanners.base import parse_target
from scanners.config_scanner import ConfigScanner
from scanners.header_scanner import HeaderScanner
from scanners.nmap_scanner import NmapScanner
from scanners.tls_scanner import TLSScanner
from scanners.zap_scanner import ZapScanner
from security_analysis.analyzer import RawObservation, analyze_observations
from security_analysis.risk_engine import calculate_cvss_v31_base, severity_from_cvss


class _LabHTTPHandler(BaseHTTPRequestHandler):
    """Intentionally misconfigured local HTTP test server for safe scanner verification."""

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/robots.txt":
            body = b"User-agent: *\nDisallow: /admin\nDisallow: /.env\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(body)
            return

        origin = self.headers.get("Origin")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Server", "LabServer/1.2.3")
        self.send_header("Set-Cookie", "sessionid=demo123; Path=/")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.end_headers()
        self.wfile.write(
            b"<html><body><h1>Test Lab</h1><form action='/login'><input type='password' name='pw'/></form></body></html>"
        )

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        self.send_header("Allow", "GET, HEAD, OPTIONS")
        self.end_headers()


@pytest.fixture(scope="module")
def lab_server_url():
    server = HTTPServer(("127.0.0.1", 0), _LabHTTPHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", port
    finally:
        server.shutdown()
        server.server_close()


def test_parse_target_validation() -> None:
    parsed = parse_target("https://localhost:8443/app")
    assert parsed.scheme == "https"
    assert parsed.hostname == "localhost"
    assert parsed.port == 8443
    assert parsed.normalized_url == "https://localhost:8443/app"

    parsed_host = parse_target("127.0.0.1")
    assert parsed_host.scheme == "http"
    assert parsed_host.port == 80

    with pytest.raises(ValueError):
        parse_target("")
    with pytest.raises(ValueError):
        parse_target("http://localhost;rm -rf /")
    with pytest.raises(ValueError):
        parse_target("ftp://localhost")
    with pytest.raises(ValueError, match="embedded credentials"):
        parse_target("https://user:secret@localhost/")


def test_cvss_v31_calculation_and_severity() -> None:
    sqli_score = calculate_cvss_v31_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L")
    assert sqli_score == 9.4
    assert severity_from_cvss(sqli_score) == "Critical"

    xss_score = calculate_cvss_v31_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")
    assert xss_score == 6.1
    assert severity_from_cvss(xss_score) == "Medium"

    assert calculate_cvss_v31_base(None) is None


def test_analyzer_requires_evidence_and_deduplicates() -> None:
    obs = [
        RawObservation(
            rule_id="HDR_MISSING_CSP",
            title="Missing CSP",
            category="HTTP Security Headers",
            scanner_source="headers",
            confidence="Confirmed",
            affected_asset="http://127.0.0.1",
            evidence="",  # Should be dropped
        ),
        RawObservation(
            rule_id="HDR_MISSING_CSP",
            title="Missing CSP",
            category="HTTP Security Headers",
            scanner_source="headers",
            confidence="Confirmed",
            affected_asset="http://127.0.0.1",
            evidence="CSP header omitted.",
        ),
        RawObservation(
            rule_id="HDR_MISSING_CSP",
            title="Missing CSP",
            category="HTTP Security Headers",
            scanner_source="headers",
            confidence="Confirmed",
            affected_asset="http://127.0.0.1",
            evidence="Duplicate observation.",
        ),
    ]
    findings = analyze_observations("scan-1", obs)
    assert len(findings) == 1
    assert findings[0]["confidence"] == "Confirmed"
    assert findings[0]["recommended_fix"]
    assert len(findings[0]["references"]) >= 1


def test_header_config_tls_nmap_and_zap_scanners(lab_server_url, monkeypatch) -> None:
    url, port = lab_server_url
    target = parse_target(url)

    # HeaderScanner
    hdr_res = HeaderScanner().run(target)
    assert hdr_res.status == "completed"
    hdr_rules = {o.rule_id for o in hdr_res.observations}
    assert "HDR_MISSING_CSP" in hdr_rules
    assert "HDR_MISSING_XCTO" in hdr_rules
    assert "COOKIE_MISSING_HTTPONLY" in hdr_rules
    assert "HDR_INFO_DISCLOSURE" in hdr_rules

    # ConfigScanner
    cfg_res = ConfigScanner().run(target)
    assert cfg_res.status == "completed"
    cfg_rules = {o.rule_id for o in cfg_res.observations}
    assert "CFG_PERMISSIVE_CORS" in cfg_rules
    assert "CFG_ROBOTS_SENSITIVE_PATHS" in cfg_rules
    assert "CFG_INSECURE_FORM_ACTION" in cfg_rules

    # TLSScanner against HTTP-only lab server
    tls_res = TLSScanner(timeout_seconds=1.5).run(target)
    assert tls_res.status in ("completed", "failed")
    if tls_res.status == "completed":
        assert any(o.rule_id == "TLS_UNAVAILABLE" for o in tls_res.observations)

    # NmapScanner (works with nmap binary or socket fallback)
    nmap_res = NmapScanner(timeout_seconds=15.0).run(target)
    assert nmap_res.status == "completed"
    assert any(str(port) in o.affected_asset for o in nmap_res.observations)

    # ZapScanner graceful handling when ZAP daemon is unavailable
    monkeypatch.setenv("ZAP_API_URL", "http://127.0.0.1:59999")
    zap_res = ZapScanner(timeout_seconds=3.0).run(target)
    assert zap_res.status == "unavailable"
    assert zap_res.observations == []
