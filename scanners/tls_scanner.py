"""SSL/TLS configuration and X.509 certificate inspection scanner."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Any

from cryptography import x509

from scanners.base import BaseScanner, ScanTarget, ScannerResult
from security_analysis.analyzer import RawObservation

WEAK_CIPHER_TOKENS = ("RC4", "3DES", "DES-CBC", "NULL", "EXPORT", "ANON", "MD5")


class TLSScanner(BaseScanner):
    """Inspects TLS availability, protocol versions, ciphers, and certificate health."""

    name = "tls"

    def __init__(self, timeout_seconds: float = 10.0) -> None:
        super().__init__(timeout_seconds=timeout_seconds)

    def run(self, target: ScanTarget) -> ScannerResult:
        tls_port = target.port if target.scheme == "https" else 443
        observations: list[RawObservation] = []
        metadata: dict[str, Any] = {"tls_port": tls_port}

        # 1. Try verified TLS handshake first
        trusted = True
        trust_error = ""
        try:
            info = self._handshake(target.hostname, tls_port, verify=True)
        except ssl.SSLCertVerificationError as exc:
            trusted = False
            trust_error = str(exc)
            try:
                info = self._handshake(target.hostname, tls_port, verify=False)
            except Exception as inner_exc:
                return self._handle_no_tls(target, tls_port, str(inner_exc))
        except Exception as exc:
            return self._handle_no_tls(target, tls_port, str(exc))

        asset = f"{target.hostname}:{tls_port}"
        metadata.update(info)
        metadata["certificate_trusted"] = trusted

        if not trusted:
            observations.append(
                RawObservation(
                    rule_id="TLS_CERT_SELF_SIGNED_OR_UNTRUSTED",
                    title="Untrusted or Hostname-Mismatched TLS Certificate",
                    category="SSL/TLS Security",
                    scanner_source=self.name,
                    confidence="Confirmed",
                    affected_asset=asset,
                    evidence=f"TLS certificate verification failed: {trust_error}",
                )
            )

        protocol = info.get("protocol", "")
        if protocol in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
            observations.append(
                RawObservation(
                    rule_id="TLS_DEPRECATED_PROTOCOL",
                    title=f"Deprecated TLS Protocol Negotiated ({protocol})",
                    category="SSL/TLS Security",
                    scanner_source=self.name,
                    confidence="Confirmed",
                    affected_asset=asset,
                    evidence=f"Server negotiated deprecated protocol {protocol} on {asset}.",
                )
            )

        # Also probe if TLS 1.0 or TLS 1.1 are still accepted
        deprecated_supported = self._probe_deprecated_protocols(target.hostname, tls_port)
        if deprecated_supported:
            observations.append(
                RawObservation(
                    rule_id="TLS_DEPRECATED_PROTOCOL",
                    title=f"Server Accepts Deprecated TLS Version(s): {', '.join(deprecated_supported)}",
                    category="SSL/TLS Security",
                    scanner_source=self.name,
                    confidence="Confirmed",
                    affected_asset=asset,
                    evidence=f"TLS handshake succeeded using deprecated protocol(s): {', '.join(deprecated_supported)}.",
                )
            )

        cipher_name = info.get("cipher_name", "")
        if any(token in cipher_name.upper() for token in WEAK_CIPHER_TOKENS):
            observations.append(
                RawObservation(
                    rule_id="TLS_WEAK_CIPHER",
                    title=f"Weak TLS Cipher Negotiated ({cipher_name})",
                    category="SSL/TLS Security",
                    scanner_source=self.name,
                    confidence="Confirmed",
                    affected_asset=asset,
                    evidence=f"TLS connection negotiated cipher suite '{cipher_name}'.",
                )
            )

        days_remaining = info.get("days_remaining")
        if isinstance(days_remaining, int):
            if days_remaining < 0:
                observations.append(
                    RawObservation(
                        rule_id="TLS_CERT_EXPIRED",
                        title="Expired TLS Certificate",
                        category="SSL/TLS Security",
                        scanner_source=self.name,
                        confidence="Confirmed",
                        affected_asset=asset,
                        evidence=f"Certificate expired {abs(days_remaining)} day(s) ago (notAfter: {info.get('not_after')}).",
                    )
                )
            elif days_remaining <= 30:
                observations.append(
                    RawObservation(
                        rule_id="TLS_CERT_EXPIRING_SOON",
                        title=f"TLS Certificate Expiring Soon ({days_remaining} days left)",
                        category="SSL/TLS Security",
                        scanner_source=self.name,
                        confidence="Informational",
                        affected_asset=asset,
                        evidence=f"Certificate expires on {info.get('not_after')} ({days_remaining} days remaining).",
                    )
                )

        return ScannerResult(
            module=self.name,
            status="completed",
            observations=observations,
            metadata=metadata,
        )

    def _handle_no_tls(
        self, target: ScanTarget, tls_port: int, reason: str
    ) -> ScannerResult:
        if target.scheme == "http":
            obs = RawObservation(
                rule_id="TLS_UNAVAILABLE",
                title="Target Serves Cleartext HTTP Without Active HTTPS/TLS",
                category="SSL/TLS Security",
                scanner_source=self.name,
                confidence="Confirmed",
                affected_asset=target.normalized_url,
                evidence=f"Target uses http:// and TLS handshake on {target.hostname}:{tls_port} failed: {reason}",
            )
            return ScannerResult(
                module=self.name,
                status="completed",
                observations=[obs],
                metadata={"tls_available": False, "reason": reason},
            )
        return ScannerResult(
            module=self.name,
            status="failed",
            metadata={"tls_available": False},
            error=f"TLS connection to {target.hostname}:{tls_port} failed: {reason}",
        )

    def _handshake(self, hostname: str, port: int, verify: bool) -> dict[str, Any]:
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

        with socket.create_connection((hostname, port), timeout=self.timeout_seconds) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cipher = ssock.cipher()
                protocol = ssock.version() or ""
                der_cert = ssock.getpeercert(binary_form=True)

        cert_info: dict[str, Any] = {}
        if der_cert:
            cert = x509.load_der_x509_certificate(der_cert)
            now = datetime.now(timezone.utc)
            not_after = cert.not_valid_after_utc
            not_before = cert.not_valid_before_utc
            days_remaining = (not_after - now).days
            cert_info = {
                "subject": cert.subject.rfc4514_string(),
                "issuer": cert.issuer.rfc4514_string(),
                "not_before": not_before.isoformat(),
                "not_after": not_after.isoformat(),
                "days_remaining": days_remaining,
            }

        return {
            "tls_available": True,
            "protocol": protocol,
            "cipher_name": cipher[0] if cipher else "",
            "cipher_bits": cipher[2] if cipher else None,
            **cert_info,
        }

    def _probe_deprecated_protocols(self, hostname: str, port: int) -> list[str]:
        """Safely test if TLSv1 or TLSv1_1 handshakes are accepted by the server."""
        supported: list[str] = []
        candidates = []
        if hasattr(ssl, "TLSVersion"):
            candidates = [
                ("TLSv1.0", ssl.TLSVersion.TLSv1),
                ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
            ]
        for label, tls_ver in candidates:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                ctx.minimum_version = tls_ver
                ctx.maximum_version = tls_ver
            except (ValueError, ssl.SSLError):
                continue
            try:
                with socket.create_connection((hostname, port), timeout=3.0) as sock:
                    with ctx.wrap_socket(sock, server_hostname=hostname):
                        supported.append(label)
            except Exception:
                continue
        return supported
