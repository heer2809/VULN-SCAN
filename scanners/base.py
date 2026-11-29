"""Base abstractions and target validation for modular VULN-SCAN scanners."""

from __future__ import annotations

import ipaddress
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from security_analysis.analyzer import RawObservation

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*"
    r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$"
)


@dataclass(frozen=True)
class ScanTarget:
    """Validated and normalized scan target."""

    raw_target: str
    normalized_url: str
    scheme: str
    hostname: str
    port: int


@dataclass
class ScannerResult:
    """Standardized output returned by every scanner module."""

    module: str
    status: str  # "completed" | "unavailable" | "failed" | "skipped"
    observations: list[RawObservation] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


def parse_target(raw_target: str) -> ScanTarget:
    """Validate and normalize a user-supplied URL, hostname, or IP address.

    Raises ValueError for empty, malformed, or unsafe targets.
    """
    cleaned = (raw_target or "").strip()
    if not cleaned:
        raise ValueError("Target URL or hostname cannot be empty.")

    if any(ch in cleaned for ch in (" ", "\t", "\n", "\r", ";", "&", "|", "`", "$")):
        raise ValueError("Target contains invalid or unsafe characters.")

    if "://" not in cleaned:
        cleaned_url = f"http://{cleaned}"
    else:
        cleaned_url = cleaned

    parsed = urlparse(cleaned_url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError("Only http:// and https:// targets are supported.")

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Target URLs must not contain embedded credentials.")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise ValueError("Could not extract a valid hostname from the target.")

    # Validate IPv4/IPv6 or RFC-compliant hostname
    is_valid_host = False
    try:
        ipaddress.ip_address(hostname)
        is_valid_host = True
    except ValueError:
        is_valid_host = bool(_HOSTNAME_RE.match(hostname))

    if not is_valid_host:
        raise ValueError(f"Invalid hostname or IP address: {hostname}")

    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise ValueError("Invalid port number in target.") from exc

    if not (1 <= port <= 65535):
        raise ValueError("Port must be between 1 and 65535.")

    netloc = f"{hostname}:{port}" if parsed.port else hostname
    path = parsed.path or ""
    normalized_url = f"{scheme}://{netloc}{path}".rstrip("/")
    if not path:
        normalized_url = f"{scheme}://{netloc}"

    return ScanTarget(
        raw_target=raw_target.strip(),
        normalized_url=normalized_url,
        scheme=scheme,
        hostname=hostname,
        port=port,
    )


class BaseScanner(ABC):
    """Abstract base class for isolated, time-limited scanner modules."""

    name: str = "base"

    def __init__(self, timeout_seconds: float = 15.0) -> None:
        self.timeout_seconds = timeout_seconds

    @abstractmethod
    def run(self, target: ScanTarget) -> ScannerResult:
        """Execute non-destructive checks against the authorized target."""
