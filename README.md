# Cyber-ROI Optimizer

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110.0-009688.svg)](https://fastapi.tiangolo.com/)
[![React 18](https://img.shields.io/badge/React-18-61DAFB.svg)](https://react.dev/)
[![Vite](https://img.shields.io/badge/Vite-5-646CFF.svg)](https://vitejs.dev/)
[![TailwindCSS](https://img.shields.io/badge/TailwindCSS-3.4-38B2AC.svg)](https://tailwindcss.com/)
[![Tests](https://img.shields.io/badge/Tests-45%20Passed-brightgreen.svg)]()

> **Cyber-ROI Optimizer** is an end-to-end cybersecurity risk-remediation platform with **automated vulnerability scanner ingestion (CSV/JSON)**, **threat intelligence enrichment (NIST NVD, FIRST EPSS, CISA KEV)**, and **discrete 0/1 Knapsack optimization** to maximize risk reduction ROI within dynamic engineering time budgets.

---

## 🎯 Key Capabilities

1. **Scanner Ingestion & Multi-Format Parsing:**
   - Ingests vulnerability scan reports directly from **Nessus CSV**, **Trivy JSON**, **Qualys**, or generic scanner exports.
   - Robust column normalizer and regex CVE identifier extractor (`CVE-\d{4}-\d{4,}`).
   - Automatic host/asset deduplication and metadata aggregation.

2. **Official Threat Intelligence Enrichment (Backend-Only):**
   - **NIST NVD API 2.0:** Fetches verified CVSS v3.1 / v3.0 / v2 base severity scores with in-memory caching.
   - **FIRST EPSS API:** Fetches real-time statistical exploit probabilities in the wild.
   - **CISA KEV Catalog:** Machine-readable Known Exploited Vulnerabilities catalog with local cache for instant $O(1)$ lookup.
   - **Rule-Based Fallbacks:** Safe, deterministic asset criticality and remediation effort estimators.

3. **Discrete 0/1 Knapsack Optimization Engine:**
   - Solves the mathematical 0/1 Knapsack problem using Dynamic Programming to maximize composite risk reduction within any dynamic budget $W$.
   - Outperforms traditional CVSS severity-first approaches with quantifiable $+X\%$ risk reduction gains.

4. **Interactive Cyber Dashboard & Explainability:**
   - Real-time time budget slider with quick hour presets.
   - Mode switcher: Seamlessly toggle between **"Upload Vulnerability File"** and **"Demo Dataset (50 CVEs)"**.
   - Side-by-side benchmark comparison charts against CVSS severity-first baseline.
   - Explainability reasoning cards explaining why high-CVSS items were skipped and why high-ROI items were prioritized.
   - One-click CSV export of the finalized remediation schedule.

---

## 📐 Mathematical Model

### 1. Composite Risk Score
$$\text{Risk} = \text{CVSS} \times (1.0 + \text{EPSS}) \times M_{\text{KEV}} \times M_{\text{Criticality}}$$

- **CVSS Score** $\in [0.0, 10.0]$: Base intrinsic severity.
- **EPSS Score** $\in [0.0, 1.0]$: Statistical exploit probability.
- **$M_{\text{KEV}}$**: $1.50\times$ multiplier for CISA Known Exploited Vulnerabilities.
- **$M_{\text{Criticality}}$**: Critical ($1.30\times$), High ($1.15\times$), Medium ($1.00\times$), Low ($0.85\times$).

### 2. Remediation ROI (Risk Reduction per Hour)
$$\text{ROI} = \frac{\text{Composite Risk Score}}{\text{Remediation Time (Hours)}}$$

### 3. 0/1 Knapsack Optimization Problem
$$\max \sum_{i=1}^N x_i \cdot \text{Risk}_i \quad \text{subject to} \quad \sum_{i=1}^N x_i \cdot \text{Time}_i \le W, \quad x_i \in \{0, 1\}$$
where $W$ is the dynamic time budget entered by the user.

---

## 🚀 Quick Start Guide

### Option 1: Docker Compose (Recommended)

Start both Backend and Frontend containers simultaneously:

```bash
docker-compose up --build
```

- **Frontend Dashboard:** [http://localhost:3000](http://localhost:3000)
- **FastAPI Backend API:** [http://localhost:8000](http://localhost:8000)
- **Interactive Swagger Docs:** [http://localhost:8000/docs](http://localhost:8000/docs)

---

### Option 2: Local Development Setup

#### 1. Backend Service
```bash
# Install Python dependencies
pip install -r backend/requirements.txt

# Start FastAPI server
uvicorn backend.main:app --host 0.0.0.0 --port 8000 --reload
```

#### 2. Frontend Application
```bash
# Navigate to frontend directory
cd frontend

# Install Node dependencies
npm install

# Start Vite dev server
npm run dev
```
Open [http://localhost:5173](http://localhost:5173) in your browser.

---

## 🧪 Running the Test Suite

Execute the complete 45-test unit and integration suite:

```bash
pytest -v
```

### Test Coverage Breakdown (45 Tests):
- `tests/test_upload_api.py`: End-to-end API upload tests (`POST /upload-and-optimize`, `POST /upload-preview`, CSV/JSON ingestion, negative budgets, demo dataset preservation).
- `tests/test_file_parser.py`: File parser tests (Nessus CSV, Trivy JSON, generic arrays, regex extraction, deduplication, corrupt files).
- `tests/test_enrichment.py`: Threat intelligence tests (NVD client, EPSS client, CISA KEV lookup, asset criticality inference, remediation time estimation, fallback resilience).
- `tests/test_api.py`: 16 API endpoint tests.
- `tests/test_risk.py`: 5 Composite risk score and ROI calculation tests.
- `tests/test_optimizer.py`: 7 Knapsack DP optimality, baseline comparator, and budget compliance tests.

---

## 📜 License
MIT License. Built for the Cybersecurity Risk-Remediation Hackathon.
