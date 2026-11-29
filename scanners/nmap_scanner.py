"""Port and service discovery scanner using Nmap with safe socket fallback."""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from scanners.base import BaseScanner, ScanTarget, ScannerResult
from security_analysis.analyzer import RawObservation

SENSITIVE_PORTS: dict[int, str] = {
    21: "FTP (cleartext file transfer)",
    23: "Telnet (cleartext remote shell)",
    445: "SMB / Microsoft-DS",
    1433: "Microsoft SQL Server",
    3306: "MySQL / MariaDB",
    3389: "RDP (Remote Desktop)",
    5432: "PostgreSQL",
    5900: "VNC Remote Desktop",
    6379: "Redis",
    27017: "MongoDB",
}

COMMON_FALLBACK_PORTS: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    443: "https",
    445: "microsoft-ds",
    3306: "mysql",
    3389: "ms-wbt-server",
    5432: "postgresql",
    6379: "redis",
    8000: "http-alt",
    8080: "http-proxy",
    8443: "https-alt",
    27017: "mongodb",
}


def find_nmap_binary() -> str | None:
    """Locate the nmap binary in PATH or standard Windows install paths."""
    found = shutil.which("nmap")
    if found:
        return found
    if os.name == "nt":
        candidates = [
            Path(r"C:\Program Files (x86)\Nmap\nmap.exe"),
            Path(r"C:\Program Files\Nmap\nmap.exe"),
        ]
        for candidate in candidates:
            if candidate.is_file():
                return str(candidate)
    return None


def check_nmap_status() -> dict[str, Any]:
    """Return Nmap availability and version string if installed."""
    binary = find_nmap_binary()
    if not binary:
        return {
            "available": False,
            "binary": None,
            "version": None,
            "message": "Nmap binary not found in PATH. Safe TCP socket fallback will be used.",
        }
    try:
        proc = subprocess.run(
            [binary, "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            shell=False,
        )
        first_line = (proc.stdout or "").strip().splitlines()[0] if proc.stdout else "Installed"
        return {
            "available": True,
            "binary": binary,
            "version": first_line,
            "message": "Nmap CLI ready.",
        }
    except Exception as exc:
        return {
            "available": False,
            "binary": binary,
            "version": None,
            "message": f"Nmap binary found but failed version check: {exc}",
        }


class NmapScanner(BaseScanner):
    """Safe, time-limited port and service discovery scanner."""

    name = "nmap"

    def __init__(self, timeout_seconds: float = 35.0) -> None:
        super().__init__(timeout_seconds=timeout_seconds)

    def run(self, target: ScanTarget) -> ScannerResult:
        nmap_bin = find_nmap_binary()
        if nmap_bin:
            return self._run_nmap(nmap_bin, target)
        return self._run_socket_fallback(target)

    def _run_nmap(self, nmap_bin: str, target: ScanTarget) -> ScannerResult:
        cmd = [
            nmap_bin,
            "-sT",
            "-sV",
            "-T3",
            "--top-ports",
            "100",
            "-Pn",
            "--host-timeout",
            "25s",
            "-oX",
            "-",
            target.hostname,
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                shell=False,
            )
        except subprocess.TimeoutExpired:
            return ScannerResult(
                module=self.name,
                status="failed",
                metadata={"nmap_installed": True, "mode": "nmap"},
                error=f"Nmap scan timed out after {self.timeout_seconds}s.",
            )
        except Exception as exc:
            return ScannerResult(
                module=self.name,
                status="failed",
                metadata={"nmap_installed": True, "mode": "nmap"},
                error=f"Failed to execute Nmap: {exc}",
            )

        if proc.returncode != 0 and not proc.stdout.strip().startswith("<?xml"):
            return ScannerResult(
                module=self.name,
                status="failed",
                metadata={"nmap_installed": True, "mode": "nmap"},
                error=(proc.stderr or f"Nmap exited with code {proc.returncode}").strip(),
            )

        open_ports = self._parse_nmap_xml(proc.stdout)
        observations = self._ports_to_observations(target, open_ports, source="nmap")
        return ScannerResult(
            module=self.name,
            status="completed",
            observations=observations,
            metadata={
                "nmap_installed": True,
                "mode": "nmap",
                "open_ports": open_ports,
            },
        )

    def _parse_nmap_xml(self, xml_output: str) -> list[dict[str, Any]]:
        ports_found: list[dict[str, Any]] = []
        try:
            root = ET.fromstring(xml_output)
        except ET.ParseError:
            return ports_found

        for port_el in root.findall(".//port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.attrib.get("state") != "open":
                continue
            port_id = int(port_el.attrib.get("portid", "0"))
            protocol = port_el.attrib.get("protocol", "tcp")
            service_el = port_el.find("service")
            service_name = "unknown"
            product = ""
            version = ""
            if service_el is not None:
                service_name = service_el.attrib.get("name", "unknown")
                product = service_el.attrib.get("product", "")
                version = service_el.attrib.get("version", "")
            ports_found.append(
                {
                    "port": port_id,
                    "protocol": protocol,
                    "service": service_name,
                    "product": product,
                    "version": version,
                }
            )
        return ports_found

    def _run_socket_fallback(self, target: ScanTarget) -> ScannerResult:
        ports_to_check = dict(COMMON_FALLBACK_PORTS)
        if target.port not in ports_to_check:
            ports_to_check[target.port] = target.scheme

        open_ports: list[dict[str, Any]] = []
        for port, service in sorted(ports_to_check.items()):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.6)
            try:
                if sock.connect_ex((target.hostname, port)) == 0:
                    open_ports.append(
                        {
                            "port": port,
                            "protocol": "tcp",
                            "service": service,
                            "product": "",
                            "version": "",
                        }
                    )
            except OSError:
                continue
            finally:
                sock.close()

        observations = self._ports_to_observations(
            target, open_ports, source="nmap_socket_fallback"
        )
        return ScannerResult(
            module=self.name,
            status="completed",
            observations=observations,
            metadata={
                "nmap_installed": False,
                "mode": "socket_fallback",
                "note": "Nmap binary was not installed; performed safe TCP connect probe on common ports.",
                "open_ports": open_ports,
            },
        )

    def _ports_to_observations(
        self, target: ScanTarget, open_ports: list[dict[str, Any]], source: str
    ) -> list[RawObservation]:
        observations: list[RawObservation] = []
        for entry in open_ports:
            port = entry["port"]
            proto = entry["protocol"]
            service = entry["service"]
            banner_parts = [p for p in (entry.get("product"), entry.get("version")) if p]
            banner = f" ({' '.join(banner_parts)})" if banner_parts else ""
            asset = f"{target.hostname}:{port}/{proto}"

            if port in SENSITIVE_PORTS:
                observations.append(
                    RawObservation(
                        rule_id="NET_EXPOSED_SENSITIVE_PORT",
                        title=f"Exposed Sensitive Service Port {port}/{proto} ({SENSITIVE_PORTS[port]})",
                        category="Network & Exposed Services",
                        scanner_source=source,
                        confidence="Potential",
                        affected_asset=asset,
                        evidence=(
                            f"Port {port}/{proto} responded as open during port discovery; "
                            f"detected service '{service}'{banner}."
                        ),
                    )
                )
            else:
                observations.append(
                    RawObservation(
                        rule_id="NET_OPEN_PORT_INFO",
                        title=f"Open Port Detected: {port}/{proto} ({service})",
                        category="Network & Exposed Services",
                        scanner_source=source,
                        confidence="Informational",
                        affected_asset=asset,
                        evidence=(
                            f"Port {port}/{proto} is open; identified service '{service}'{banner}."
                        ),
                    )
                )
        return observations
