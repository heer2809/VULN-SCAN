# VULN-SCAN
<<<<<<< HEAD

**Automated Vulnerability Assessment & Security Posture Platform**

VULN-SCAN is a modular, web-based security assessment platform designed for scanning explicitly authorized web applications and local lab environments. It combines passive and non-destructive active checks (Nmap port/service discovery, HTTP security header inspection, SSL/TLS analysis, web configuration checks, and optional OWASP ZAP integration) with an evidence-verified CVSS v3.1 risk engine, rule-based remediation guidance, SQLite persistence, a dark-mode React dashboard, and downloadable PDF reporting.

> **Authorization Notice**: Use VULN-SCAN strictly on systems you own or have explicit written authorization to assess. Destructive exploits are never executed.

---

## Features

- **Modular Scanning Engine (`scanners/`)**
  - **Port & Service Discovery (`nmap_scanner.py`)**: Runs safe, time-limited Nmap service scans (`-sT -sV -T3 --top-ports 100`) when Nmap is installed, or falls back transparently to a bounded Python TCP socket probe on common ports.
  - **HTTP Security Header Analyzer (`header_scanner.py`)**: Audits `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, server banner exposure, and `Set-Cookie` attributes (`HttpOnly`, `Secure`, `SameSite`).
  - **SSL/TLS Configuration Inspector (`tls_scanner.py`)**: Checks HTTPS availability, TLS protocol versions (detecting deprecated TLS 1.0/1.1), cipher suites, certificate trust/SAN errors, and X.509 expiration dates.
  - **Basic Web Configuration Checker (`config_scanner.py`)**: Non-destructive checks for permissive CORS reflection/wildcards, HTTP `TRACE` support, `robots.txt` sensitive path disclosures, directory listings, plaintext password forms, and passive SQL error signatures.
  - **OWASP ZAP Integration (`zap_scanner.py`)**: Connects to an authorized OWASP ZAP daemon via REST API (`ZAP_API_URL`) to run bounded spider + passive scans and normalize ZAP alerts. Gracefully reports `unavailable` when ZAP is not running.
- **Evidence-Verified Vulnerability Analysis (`security_analysis/`)**
  - Distinguishes **Confirmed**, **Potential**, and **Informational** findings based on concrete observed evidence.
  - Computes authentic **CVSS v3.1** base scores from explicit vector strings without fabricating CVEs.
  - Provides rule-based remediation explanations: description, why it matters, possible impact, recommended fix, and verified OWASP/MDN/RFC references.
- **FastAPI Backend & SQLite Persistence (`backend/`, `database/`)**
  - REST APIs for launching scans, polling live progress and timeline events, filtering findings, viewing scan history, checking tool availability, and generating/downloading PDF reports.
- **Cybersecurity Dashboard (`frontend/`)**
  - Dark navy & black UI with cyan and purple highlights, severity distribution chart, live scan progress & timeline, filterable findings table, remediation drawer, and report archive.
- **PDF Report Generation (`reports/`)**
  - Generates structured executive + technical PDF reports via ReportLab, with idempotent report generation and lifecycle cleanup for deleted reports/scans.

---

## Project Structure

```
VULN-SCAN/
├── backend/                 # FastAPI app, schemas, and scan orchestrator
├── frontend/                # React + TypeScript + Vite cybersecurity dashboard
├── scanners/                # Independent modular scanners (Nmap, Headers, TLS, Config, ZAP)
├── security_analysis/       # Analyzer, CVSS v3.1 risk engine, rule-based remediation
├── database/                # SQLite repository and schema initialization
├── reports/                 # ReportLab PDF generator and generated PDFs
├── docs/                    # Architecture documentation
├── tests/                   # Pytest unit and FastAPI integration test suites
├── requirements.txt
└── README.md
```

---

## Architecture

See [docs/architecture.md](docs/architecture.md) for the full system diagram and design guarantees.

---

## Technology Stack

- **Backend**: Python 3.11+, FastAPI, Uvicorn, Pydantic v2, httpx
- **Security & Reporting**: Nmap (optional CLI), OWASP ZAP REST API (optional daemon), `cryptography`, `ssl`, ReportLab
- **Database**: SQLite (`sqlite3` with foreign keys and parameterized queries)
- **Frontend**: React 18, TypeScript, Vite, Lucide Icons, custom SVG data visualizations
- **Testing**: Pytest, FastAPI `TestClient`, local ephemeral `http.server` lab fixtures

---

## Installation Instructions

### 1. Backend Setup

```powershell
cd "c:\Cyber Security\projects\VULN-SCAN"
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Frontend Setup

```powershell
cd frontend
npm install
```

### 3. Optional External Tools

- **Nmap**: Install Nmap and ensure `nmap` is in your system `PATH` for full service/version detection. If omitted, VULN-SCAN automatically uses a safe Python TCP socket fallback.
- **OWASP ZAP**: Install ZAP from the official download page, start its daemon bound to localhost, and configure `ZAP_API_URL` and `ZAP_API_KEY` in the backend process environment. Keep the API key enabled and do not expose the ZAP API port to untrusted networks.

---

## Usage Instructions

### Start the FastAPI Backend

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```

API docs are available at `http://127.0.0.1:8000/docs`.

### Start the React Frontend

```powershell
cd frontend
npm run dev
```

Open `http://localhost:5173` in your browser.

### Running an Authorized Scan

1. Enter a local lab or authorized target URL (for example, `http://127.0.0.1:8000`).
2. Select a scan profile (`Quick`, `Standard`, or `Deep (+ZAP)`) and customize modules if needed.
3. Check the **Authorization Attestation** box confirming permission to test the target.
4. Click **Launch Security Scan** and monitor the live progress bar and timeline.
5. Inspect findings in **Findings & Remediation** and export a downloadable PDF from **Scan History & Reports**.

---

## Screenshots

Once both backend and frontend servers are running (`http://localhost:5173`):
- **Command Center & Live Scan Timeline**: Dark navy dashboard with metric cards, scan launcher, real-time progress bar, and severity donut chart.
- **Findings & Remediation Drawer**: Filterable vulnerability table with `Confirmed` vs `Potential` confidence pills, CVSS v3.1 scores, raw observed evidence, and actionable fixes.
- **Scan History & PDF Reports**: Historical scan log with Risk Index scores and one-click PDF report downloads.

---

## Testing Information

Run the automated backend, scanner, database, and PDF report integration tests:

```powershell
.\.venv\Scripts\pytest.exe -v
```

Build and type-check the React frontend:

```powershell
cd frontend
npm run build
```

All HTTP/scan integration tests run strictly against ephemeral local `127.0.0.1` Python test servers with isolated temporary SQLite databases.

---

## Limitations

- Built-in web checks are intentionally passive/non-destructive and do not attempt active exploit payloads or directory brute-forcing.
- Deep active web crawling and DAST alerts (such as SQLi/XSS active probing) depend on connecting a running OWASP ZAP instance.
- When `nmap` is not installed, the socket fallback checks a curated set of common ports without service banner fingerprinting.

---

## Future Improvements

- Scheduled recurring posture scans for authorized staging environments.
- Export support for SARIF and JSON formats alongside PDF reports.
- Authenticated session/header support for authorized internal web apps.
- Diff comparisons across historical scans for the same target.
=======
AI-Assisted Automated Vulnerability Assessment and Penetration Testing Platform for identifying security weaknesses, analyzing vulnerabilities, assessing risk severity, and generating security reports.
>>>>>>> 9ac8ffbfc8dc88677019eca5ebceb134095b12ba
