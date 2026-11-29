"""Basic non-destructive website configuration and passive content checks."""

from __future__ import annotations

import re
from urllib.parse import urljoin

import httpx

from scanners.base import BaseScanner, ScanTarget, ScannerResult
from security_analysis.analyzer import RawObservation

SENSITIVE_ROBOTS_TOKENS = (
    "/admin",
    "/administrator",
    "/backup",
    "/backups",
    "/config",
    "/database",
    "/db",
    "/internal",
    "/private",
    "/.env",
    "/.git",
    "/phpmyadmin",
)

SQL_ERROR_PATTERNS = (
    re.compile(r"you have an error in your sql syntax", re.IGNORECASE),
    re.compile(r"warning:\s*mysql_", re.IGNORECASE),
    re.compile(r"unclosed quotation mark after the character string", re.IGNORECASE),
    re.compile(r"pg::syntaxerror|postgresql.*error", re.IGNORECASE),
    re.compile(r"sqlite3\.operationalerror|sqlite error", re.IGNORECASE),
    re.compile(r"ora-\d{5}:", re.IGNORECASE),
)

DIR_LISTING_RE = re.compile(r"<title>\s*Index of\s*/", re.IGNORECASE)
PASSWORD_INPUT_RE = re.compile(r'<input[^>]+type=["\']?password["\']?', re.IGNORECASE)
HTTP_FORM_ACTION_RE = re.compile(
    r'<form[^>]+action=["\']http://[^"\']+["\']', re.IGNORECASE
)


class ConfigScanner(BaseScanner):
    """Performs passive, non-destructive web configuration checks."""

    name = "config"

    def __init__(self, timeout_seconds: float = 12.0) -> None:
        super().__init__(timeout_seconds=timeout_seconds)

    def run(self, target: ScanTarget) -> ScannerResult:
        observations: list[RawObservation] = []
        metadata: dict[str, object] = {}
        headers = {"User-Agent": "VULN-SCAN/1.0 (Authorized Security Assessment)"}

        try:
            with httpx.Client(
                timeout=self.timeout_seconds,
                follow_redirects=True,
                verify=False,
                headers=headers,
            ) as client:
                # 1. Root page passive inspection + CORS check
                cors_resp = client.get(
                    target.normalized_url,
                    headers={"Origin": "https://untrusted-origin.example.invalid"},
                )
                self._check_cors(cors_resp, observations)
                self._check_html_content(cors_resp, observations)

                # 2. HTTP OPTIONS / TRACE check
                self._check_http_methods(client, target.normalized_url, observations, metadata)

                # 3. robots.txt check
                self._check_robots_txt(client, target.normalized_url, observations, metadata)

                # 4. security.txt check (informational metadata)
                sec_url = urljoin(target.normalized_url + "/", ".well-known/security.txt")
                try:
                    sec_resp = client.get(sec_url)
                    metadata["security_txt_present"] = sec_resp.status_code == 200
                except Exception:
                    metadata["security_txt_present"] = False

        except Exception as exc:
            return ScannerResult(
                module=self.name,
                status="failed",
                error=f"Configuration scan failed for {target.normalized_url}: {exc}",
            )

        return ScannerResult(
            module=self.name,
            status="completed",
            observations=observations,
            metadata=metadata,
        )

    def _check_cors(
        self, response: httpx.Response, observations: list[RawObservation]
    ) -> None:
        acao = response.headers.get("access-control-allow-origin", "").strip()
        acac = response.headers.get("access-control-allow-credentials", "").strip().lower()
        asset = str(response.url)

        if acao == "https://untrusted-origin.example.invalid":
            if acac == "true":
                observations.append(
                    RawObservation(
                        rule_id="CFG_PERMISSIVE_CORS",
                        title="Arbitrary Origin Reflection with Credentials Allowed (CORS)",
                        category="Access Control & CORS",
                        scanner_source=self.name,
                        confidence="Confirmed",
                        affected_asset=asset,
                        evidence=(
                            "Sent benign Origin 'https://untrusted-origin.example.invalid'; "
                            "server responded with Access-Control-Allow-Origin reflecting that origin "
                            "and Access-Control-Allow-Credentials: true."
                        ),
                    )
                )
            else:
                observations.append(
                    RawObservation(
                        rule_id="CFG_PERMISSIVE_CORS",
                        title="Arbitrary Origin Reflected in Access-Control-Allow-Origin",
                        category="Access Control & CORS",
                        scanner_source=self.name,
                        confidence="Confirmed",
                        severity_override="Medium",
                        cvss_vector_override="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
                        affected_asset=asset,
                        evidence=(
                            "Sent Origin 'https://untrusted-origin.example.invalid'; "
                            "server reflected the untrusted origin in Access-Control-Allow-Origin."
                        ),
                    )
                )
        elif acao == "*":
            observations.append(
                RawObservation(
                    rule_id="CFG_CORS_WILDCARD",
                    title="Wildcard CORS Policy (Access-Control-Allow-Origin: *)",
                    category="Access Control & CORS",
                    scanner_source=self.name,
                    confidence="Informational",
                    affected_asset=asset,
                    evidence=f"Response from {asset} included 'Access-Control-Allow-Origin: *'.",
                )
            )

    def _check_html_content(
        self, response: httpx.Response, observations: list[RawObservation]
    ) -> None:
        content_type = response.headers.get("content-type", "").lower()
        if "html" not in content_type and "text" not in content_type:
            return
        body = response.text[:100_000]
        asset = str(response.url)

        if DIR_LISTING_RE.search(body):
            observations.append(
                RawObservation(
                    rule_id="CFG_DIRECTORY_LISTING",
                    title="Directory Listing Enabled",
                    category="Web Configuration",
                    scanner_source=self.name,
                    confidence="Confirmed",
                    affected_asset=asset,
                    evidence="HTML title matched directory index listing pattern ('Index of /').",
                )
            )

        if PASSWORD_INPUT_RE.search(body):
            if asset.startswith("http://") or HTTP_FORM_ACTION_RE.search(body):
                observations.append(
                    RawObservation(
                        rule_id="CFG_INSECURE_FORM_ACTION",
                        title="Password Form Served or Submitted Over Unencrypted HTTP",
                        category="Cryptographic Failures",
                        scanner_source=self.name,
                        confidence="Confirmed",
                        affected_asset=asset,
                        evidence=f"Detected <input type='password'> on plaintext HTTP endpoint or http:// form action at {asset}.",
                    )
                )

        for pattern in SQL_ERROR_PATTERNS:
            match = pattern.search(body)
            if match:
                observations.append(
                    RawObservation(
                        rule_id="WEB_SQLI_INDICATOR",
                        title="Database Error Signature Observed in HTTP Response",
                        category="Injection Indicators",
                        scanner_source=self.name,
                        confidence="Potential",
                        affected_asset=asset,
                        evidence=f"Observed database error signature in page body: {match.group(0)!r}",
                    )
                )
                break

    def _check_http_methods(
        self,
        client: httpx.Client,
        base_url: str,
        observations: list[RawObservation],
        metadata: dict[str, object],
    ) -> None:
        try:
            opt_resp = client.options(base_url)
            allow_hdr = opt_resp.headers.get("allow", "")
            if allow_hdr:
                metadata["allowed_methods"] = allow_hdr
        except Exception:
            pass

        try:
            trace_resp = client.request("TRACE", base_url)
            if trace_resp.status_code == 200 and "TRACE" in trace_resp.text.upper():
                observations.append(
                    RawObservation(
                        rule_id="CFG_HTTP_TRACE_ENABLED",
                        title="HTTP TRACE Method Enabled",
                        category="Web Configuration",
                        scanner_source=self.name,
                        confidence="Confirmed",
                        affected_asset=base_url,
                        evidence=f"HTTP TRACE {base_url} returned status 200 and echoed the request.",
                    )
                )
        except Exception:
            pass

    def _check_robots_txt(
        self,
        client: httpx.Client,
        base_url: str,
        observations: list[RawObservation],
        metadata: dict[str, object],
    ) -> None:
        robots_url = urljoin(base_url + "/", "robots.txt")
        try:
            resp = client.get(robots_url)
        except Exception:
            return
        if resp.status_code != 200:
            metadata["robots_txt_present"] = False
            return

        metadata["robots_txt_present"] = True
        sensitive_hits: list[str] = []
        for line in resp.text.splitlines():
            stripped = line.strip()
            if stripped.lower().startswith("disallow:"):
                path_val = stripped.split(":", 1)[1].strip()
                if any(tok in path_val.lower() for tok in SENSITIVE_ROBOTS_TOKENS):
                    sensitive_hits.append(path_val)

        if sensitive_hits:
            observations.append(
                RawObservation(
                    rule_id="CFG_ROBOTS_SENSITIVE_PATHS",
                    title="Sensitive Paths Referenced in robots.txt",
                    category="Information Disclosure",
                    scanner_source=self.name,
                    confidence="Informational",
                    affected_asset=robots_url,
                    evidence=f"robots.txt Disallow entries include: {', '.join(sensitive_hits[:10])}",
                )
            )
