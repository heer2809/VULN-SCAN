"""OWASP ZAP REST API integration for authorized web vulnerability scanning."""

from __future__ import annotations

import os
import time
from typing import Any

import httpx

from scanners.base import BaseScanner, ScanTarget, ScannerResult
from security_analysis.analyzer import RawObservation

DEFAULT_ZAP_URL = "http://127.0.0.1:8080"


def _zap_config() -> tuple[str, str]:
    url = os.environ.get("ZAP_API_URL", DEFAULT_ZAP_URL).rstrip("/")
    api_key = os.environ.get("ZAP_API_KEY", "")
    return url, api_key


def check_zap_status() -> dict[str, Any]:
    """Check whether a local/configured OWASP ZAP daemon is reachable."""
    zap_url, api_key = _zap_config()
    params = {"apikey": api_key} if api_key else {}
    try:
        with httpx.Client(timeout=2.0) as client:
            resp = client.get(f"{zap_url}/JSON/core/view/version/", params=params)
            if resp.status_code == 200:
                data = resp.json()
                return {
                    "available": True,
                    "url": zap_url,
                    "version": data.get("version", "Connected"),
                    "message": "OWASP ZAP daemon connected.",
                }
            return {
                "available": False,
                "url": zap_url,
                "version": None,
                "message": f"ZAP endpoint returned HTTP {resp.status_code}.",
            }
    except Exception:
        return {
            "available": False,
            "url": zap_url,
            "version": None,
            "message": f"OWASP ZAP daemon not reachable at {zap_url}.",
        }


class ZapScanner(BaseScanner):
    """Integrates with an authorized OWASP ZAP instance for spider + passive alerts."""

    name = "zap"

    def __init__(self, timeout_seconds: float = 45.0) -> None:
        super().__init__(timeout_seconds=timeout_seconds)

    def run(self, target: ScanTarget) -> ScannerResult:
        status = check_zap_status()
        if not status["available"]:
            return ScannerResult(
                module=self.name,
                status="unavailable",
                metadata={"zap_available": False, "zap_url": status["url"]},
                error=status["message"],
            )

        zap_url, api_key = _zap_config()
        base_params: dict[str, str] = {"apikey": api_key} if api_key else {}

        try:
            with httpx.Client(timeout=10.0) as client:
                # Access target via ZAP core so passive scanner inspects initial response
                client.get(
                    f"{zap_url}/JSON/core/action/accessUrl/",
                    params={**base_params, "url": target.normalized_url, "followRedirects": "true"},
                )

                # Run a bounded spider scan
                spider_resp = client.get(
                    f"{zap_url}/JSON/spider/action/scan/",
                    params={
                        **base_params,
                        "url": target.normalized_url,
                        "maxChildren": "25",
                        "recurse": "true",
                    },
                )
                scan_id = spider_resp.json().get("scan")
                deadline = time.monotonic() + min(self.timeout_seconds, 30.0)
                while scan_id is not None and time.monotonic() < deadline:
                    prog = client.get(
                        f"{zap_url}/JSON/spider/view/status/",
                        params={**base_params, "scanId": str(scan_id)},
                    ).json()
                    if int(prog.get("status", 100)) >= 100:
                        break
                    time.sleep(1.0)

                # Wait briefly for passive scan queue to drain
                pscan_deadline = time.monotonic() + 10.0
                while time.monotonic() < pscan_deadline:
                    rem = client.get(
                        f"{zap_url}/JSON/pscan/view/recordsToScan/",
                        params=base_params,
                    ).json()
                    if int(rem.get("recordsToScan", 0)) == 0:
                        break
                    time.sleep(0.5)

                alerts_resp = client.get(
                    f"{zap_url}/JSON/core/view/alerts/",
                    params={**base_params, "baseurl": target.normalized_url, "start": "0", "count": "100"},
                )
                alerts = alerts_resp.json().get("alerts", [])
        except Exception as exc:
            return ScannerResult(
                module=self.name,
                status="failed",
                metadata={"zap_available": True, "zap_url": zap_url},
                error=f"OWASP ZAP API communication failed: {exc}",
            )

        observations = [self._alert_to_observation(alert) for alert in alerts if alert.get("alert")]
        return ScannerResult(
            module=self.name,
            status="completed",
            observations=observations,
            metadata={
                "zap_available": True,
                "zap_url": zap_url,
                "zap_version": status.get("version"),
                "alerts_fetched": len(alerts),
            },
        )

    def _alert_to_observation(self, alert: dict[str, Any]) -> RawObservation:
        title = str(alert.get("alert") or alert.get("name") or "ZAP Alert")
        risk = str(alert.get("risk") or "Medium").capitalize()
        if risk == "Informational":
            severity = "Informational"
        elif risk in ("High", "Medium", "Low"):
            severity = risk
        else:
            severity = "Medium"

        zap_conf = str(alert.get("confidence") or "").lower()
        confidence = "Confirmed" if zap_conf == "high" else "Potential"
        if severity == "Informational":
            confidence = "Informational"

        rule_id = "ZAP_GENERIC_FINDING"
        lower_title = title.lower()
        if "sql injection" in lower_title:
            rule_id = "WEB_SQLI_INDICATOR"
        elif "cross site scripting" in lower_title or "xss" in lower_title:
            rule_id = "WEB_XSS_INDICATOR"

        evidence = str(alert.get("evidence") or "").strip()
        if not evidence:
            param = alert.get("param") or ""
            other = alert.get("other") or alert.get("description") or ""
            evidence = f"ZAP reported '{title}' on {alert.get('url', 'target')}"
            if param:
                evidence += f" (parameter: {param})"
            if other:
                evidence += f". Detail: {str(other)[:240]}"

        refs = [
            r.strip()
            for r in str(alert.get("reference") or "").splitlines()
            if r.strip().startswith("http")
        ]

        return RawObservation(
            rule_id=rule_id,
            title=f"[ZAP] {title}",
            category="OWASP ZAP Web Vulnerability",
            scanner_source=self.name,
            confidence=confidence,
            affected_asset=str(alert.get("url") or "target"),
            evidence=evidence,
            severity_override=severity,
            description_override=str(alert.get("description") or "") or None,
            recommended_fix_override=str(alert.get("solution") or "") or None,
            references_override=refs,
        )
