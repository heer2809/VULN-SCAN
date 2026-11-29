"""HTTP security headers and cookie attribute inspection scanner."""

from __future__ import annotations

import re

import httpx

from scanners.base import BaseScanner, ScanTarget, ScannerResult
from security_analysis.analyzer import RawObservation

VERSION_PATTERN = re.compile(r"\d+\.\d+")


def _fetch_http_response(url: str, timeout: float) -> tuple[httpx.Response, bool]:
    """Perform a safe GET request; falls back to verify=False only to inspect headers on lab certs."""
    headers = {"User-Agent": "VULN-SCAN/1.0 (Authorized Security Assessment)"}
    try:
        with httpx.Client(
            timeout=timeout, follow_redirects=True, verify=True, headers=headers
        ) as client:
            return client.get(url), True
    except httpx.ConnectError as exc:
        if "CERTIFICATE_VERIFY_FAILED" in str(exc) or "SSL" in str(exc).upper():
            with httpx.Client(
                timeout=timeout, follow_redirects=True, verify=False, headers=headers
            ) as client:
                return client.get(url), False
        raise


class HeaderScanner(BaseScanner):
    """Analyzes HTTP security response headers, server banners, and Set-Cookie flags."""

    name = "headers"

    def __init__(self, timeout_seconds: float = 12.0) -> None:
        super().__init__(timeout_seconds=timeout_seconds)

    def run(self, target: ScanTarget) -> ScannerResult:
        try:
            response, tls_verified = _fetch_http_response(
                target.normalized_url, self.timeout_seconds
            )
        except Exception as exc:
            return ScannerResult(
                module=self.name,
                status="failed",
                error=f"HTTP request to {target.normalized_url} failed: {exc}",
            )

        final_url = str(response.url)
        headers = {k.lower(): v for k, v in response.headers.items()}
        observations: list[RawObservation] = []

        csp = headers.get("content-security-policy", "")
        if not csp:
            observations.append(
                RawObservation(
                    rule_id="HDR_MISSING_CSP",
                    title="Missing Content-Security-Policy (CSP) Header",
                    category="HTTP Security Headers",
                    scanner_source=self.name,
                    confidence="Confirmed",
                    affected_asset=final_url,
                    evidence=f"HTTP {response.status_code} response from {final_url} omitted the Content-Security-Policy header.",
                )
            )

        if final_url.startswith("https://") and "strict-transport-security" not in headers:
            observations.append(
                RawObservation(
                    rule_id="HDR_MISSING_HSTS",
                    title="Missing Strict-Transport-Security (HSTS) Header",
                    category="HTTP Security Headers",
                    scanner_source=self.name,
                    confidence="Confirmed",
                    affected_asset=final_url,
                    evidence=f"HTTPS response from {final_url} did not include a Strict-Transport-Security header.",
                )
            )

        has_frame_ancestors = "frame-ancestors" in csp.lower()
        if "x-frame-options" not in headers and not has_frame_ancestors:
            observations.append(
                RawObservation(
                    rule_id="HDR_MISSING_XFO",
                    title="Missing Clickjacking Protection (X-Frame-Options / CSP frame-ancestors)",
                    category="HTTP Security Headers",
                    scanner_source=self.name,
                    confidence="Confirmed",
                    affected_asset=final_url,
                    evidence=f"Response from {final_url} has neither X-Frame-Options nor a CSP frame-ancestors directive.",
                )
            )

        xcto = headers.get("x-content-type-options", "").lower()
        if xcto != "nosniff":
            observations.append(
                RawObservation(
                    rule_id="HDR_MISSING_XCTO",
                    title="Missing X-Content-Type-Options: nosniff Header",
                    category="HTTP Security Headers",
                    scanner_source=self.name,
                    confidence="Confirmed",
                    affected_asset=final_url,
                    evidence=(
                        f"Expected 'X-Content-Type-Options: nosniff', observed: "
                        f"{headers.get('x-content-type-options', '<missing>')!r}."
                    ),
                )
            )

        if "referrer-policy" not in headers:
            observations.append(
                RawObservation(
                    rule_id="HDR_MISSING_REFERRER",
                    title="Missing Referrer-Policy Header",
                    category="HTTP Security Headers",
                    scanner_source=self.name,
                    confidence="Confirmed",
                    affected_asset=final_url,
                    evidence=f"HTTP response from {final_url} omitted the Referrer-Policy header.",
                )
            )

        if "permissions-policy" not in headers:
            observations.append(
                RawObservation(
                    rule_id="HDR_MISSING_PERMISSIONS",
                    title="Missing Permissions-Policy Header",
                    category="HTTP Security Headers",
                    scanner_source=self.name,
                    confidence="Informational",
                    affected_asset=final_url,
                    evidence=f"HTTP response from {final_url} omitted the Permissions-Policy header.",
                )
            )

        # Server / Technology banner disclosure
        disclosed: list[str] = []
        for h_name in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
            val = headers.get(h_name)
            if val and (h_name != "server" or VERSION_PATTERN.search(val) or len(val) > 0):
                disclosed.append(f"{h_name}: {val}")
        if disclosed:
            observations.append(
                RawObservation(
                    rule_id="HDR_INFO_DISCLOSURE",
                    title="Server / Technology Banner Disclosure in HTTP Headers",
                    category="Information Disclosure",
                    scanner_source=self.name,
                    confidence="Informational",
                    affected_asset=final_url,
                    evidence="Observed response header(s): " + "; ".join(disclosed),
                )
            )

        # Inspect Set-Cookie flags without exposing raw cookie values
        raw_cookies = response.headers.get_list("set-cookie")
        for cookie_header in raw_cookies:
            parts = [p.strip() for p in cookie_header.split(";")]
            name_val = parts[0] if parts else "cookie"
            cookie_name = name_val.split("=", 1)[0].strip() or "<unnamed>"
            attr_names = {p.split("=", 1)[0].strip().lower() for p in parts[1:] if p}

            if "httponly" not in attr_names:
                observations.append(
                    RawObservation(
                        rule_id="COOKIE_MISSING_HTTPONLY",
                        title=f"Cookie '{cookie_name}' Missing HttpOnly Attribute",
                        category="Session & Cookie Security",
                        scanner_source=self.name,
                        confidence="Confirmed",
                        affected_asset=final_url,
                        evidence=f"Set-Cookie header for '{cookie_name}' lacks the HttpOnly flag (flags present: {sorted(attr_names) or ['none']}).",
                    )
                )
            if final_url.startswith("https://") and "secure" not in attr_names:
                observations.append(
                    RawObservation(
                        rule_id="COOKIE_MISSING_SECURE",
                        title=f"Cookie '{cookie_name}' Missing Secure Attribute",
                        category="Session & Cookie Security",
                        scanner_source=self.name,
                        confidence="Confirmed",
                        affected_asset=final_url,
                        evidence=f"Set-Cookie header for '{cookie_name}' over HTTPS lacks the Secure flag.",
                    )
                )
            if "samesite" not in attr_names:
                observations.append(
                    RawObservation(
                        rule_id="COOKIE_MISSING_SAMESITE",
                        title=f"Cookie '{cookie_name}' Missing SameSite Attribute",
                        category="Session & Cookie Security",
                        scanner_source=self.name,
                        confidence="Confirmed",
                        affected_asset=final_url,
                        evidence=f"Set-Cookie header for '{cookie_name}' does not specify a SameSite attribute.",
                    )
                )

        return ScannerResult(
            module=self.name,
            status="completed",
            observations=observations,
            metadata={
                "status_code": response.status_code,
                "final_url": final_url,
                "tls_verified": tls_verified,
                "headers_observed": dict(response.headers),
            },
        )
