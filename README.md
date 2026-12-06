# VULN-SCAN

**Authorized Vulnerability Assessment & Security Posture Platform**

VULN-SCAN combines modular web assessment tools, evidence-verified CVSS v3.1 analysis, SQLite persistence, downloadable PDF reporting, and a trained HTTP payload intelligence model.

> **Authorization Notice:** Use VULN-SCAN only against systems you own or have explicit written permission to test.

## Features

- Modular scanning: Nmap/socket discovery, HTTP security headers, TLS, web configuration, and optional OWASP ZAP
- Evidence-verified findings with CVSS v3.1 risk scoring and remediation guidance
- FastAPI REST API and SQLite scan history
- React cybersecurity dashboard with live progress, findings filters, reports, and dark-mode UI
- ReportLab PDF exports
- **ML Payload Intelligence:** character n-gram TF-IDF + Logistic Regression models trained on the included HttpParamsDataset
- Binary anomaly detection for benign versus anomalous HTTP parameter values
- Attack-family classification for SQLi, XSS, command injection, and path traversal
- Local-only inference with model accuracy and family probability reporting

## Project Structure

```text
backend/                  FastAPI application and ML inference
dataset/                  HttpParamsDataset training/test data
scripts/                  Dataset training utilities
scanners/                 Independent assessment modules
security_analysis/        Finding analyzer and CVSS engine
database/                 SQLite repository
reports/                  PDF report generator
frontend/                 React + TypeScript dashboard
tests/                    Unit and integration tests
```

## Installation

```powershell
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
cd frontend
npm install
```

## Run the Application

Backend:

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```

Frontend:

```powershell
cd frontend
npm run dev
```

Open `http://localhost:5173`. API documentation is available at `http://127.0.0.1:8000/docs`.

## Train or Refresh the ML Model

The checked-in model is already generated. To retrain it from the dataset:

```powershell
python scripts\train_payload_model.py
```

The script trains on `payload_train.csv`, evaluates on `payload_test.csv`, and writes the artifact to `backend/models/http_payload_classifier.joblib`.

Open **ML Payload Intelligence** in the dashboard to test a payload and view anomaly probability, attack family, and held-out dataset metrics.

## Testing

```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_api_and_reports.py tests/test_scanners_and_analysis.py -q
```

```powershell
cd frontend
npm run build
```
