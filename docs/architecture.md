# VULN-SCAN System Architecture

## 1. High-Level Pipeline

```
+-----------------------+       REST / JSON       +-------------------------+
|   React Dashboard     | <---------------------> |     FastAPI Backend     |
|  (Vite + TypeScript)  |                         |  backend/main.py        |
+-----------------------+                         +------------+------------+
                                                               |
                                                               v
                                                  +-------------------------+
                                                  |  Scan Orchestrator      |
                                                  |  (Bounded ThreadPool)   |
                                                  +------------+------------+
                                                               |
             +-----------------+---------------+---------------+---------------+
             v                 v               v               v               v
       +-----------+     +-----------+   +-----------+   +-----------+   +-----------+
       |   Nmap    |     |  Headers  |   |    TLS    |   |  Config   |   | OWASP ZAP |
       |  Scanner  |     |  Scanner  |   |  Scanner  |   |  Scanner  |   |  Scanner  |
       +-----+-----+     +-----+-----+   +-----+-----+   +-----+-----+   +-----+-----+
             |                 |               |               |               |
             +-----------------+---------------+---------------+---------------+
                                               |
                                               v
                                  +-------------------------+
                                  |   Security Analysis     |
                                  |  - Evidence Guard       |
                                  |  - CVSS v3.1 Engine     |
                                  |  - Rule Remediation     |
                                  +------------+------------+
                                               |
                       +-----------------------+-----------------------+
                       v                                               v
          +-------------------------+                     +-------------------------+
          |    SQLite Database      |                     |   ReportLab PDF Engine  |
          |  database/vuln_scan.db  |                     |   reports/generated/    |
          +-------------------------+                     +-------------------------+
```

## 2. Core Design Guarantees

- **Authorization Enforcement**: Every scan request requires `authorized_confirmed: true` at both the UI form and the FastAPI validation layer (`POST /api/scans`).
- **Evidence-First Findings**: `security_analysis/analyzer.py` rejects any raw observation that lacks concrete observed evidence and explicitly separates `Confirmed`, `Potential`, and `Informational` findings.
- **No Fabricated CVEs or Scores**: CVSS v3.1 scores are computed directly via the FIRST CVSS v3.1 formula (`calculate_cvss_v31_base`) from documented metric vectors, or left `null` when not reliably applicable.
- **Graceful Degradation**: If `nmap` is not installed in `PATH`, `NmapScanner` runs a bounded TCP socket connect probe on common ports and records the fallback mode transparently. If OWASP ZAP is not running at `ZAP_API_URL`, `ZapScanner` reports `unavailable` without crashing or inventing alerts.
- **Non-Destructive Execution**: All modules use safe timeouts, read-only or benign HTTP methods (`GET`, `OPTIONS`, `TRACE`), and standard service discovery without destructive exploit payloads.
