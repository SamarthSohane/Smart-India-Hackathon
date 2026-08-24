# Cyber-ROI Optimizer

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110.0-009688.svg)](https://fastapi.tiangolo.com/)
[![React 18](https://img.shields.io/badge/React-18-61DAFB.svg)](https://react.dev/)
[![Vite](https://img.shields.io/badge/Vite-5-646CFF.svg)](https://vitejs.dev/)
[![TailwindCSS](https://img.shields.io/badge/TailwindCSS-3.4-38B2AC.svg)](https://tailwindcss.com/)
[![Tests](https://img.shields.io/badge/Tests-28%20Passed-brightgreen.svg)]()

> **Cyber-ROI Optimizer** is an end-to-end cybersecurity risk-remediation optimization platform that solves the discrete **0/1 Knapsack** problem to maximize enterprise risk reduction under dynamic remediation time budgets.

---

## 🎯 Overview & Problem Statement

Traditional vulnerability management relies on naive **CVSS Base Score sorting** ("Severity-First"). This legacy approach suffers from two fatal flaws:
1. **Ignores Threat Exploitation & Asset Context**: A CVSS 9.8 vulnerability with 0% real-world exploit probability and no CISA KEV listing on a low-tier asset often consumes 8+ engineering hours, while an actively exploited CVSS 8.5 vulnerability on a critical asset takes 1 hour to patch.
2. **Ignores Resource Constraints**: Engineering time is strictly bounded. Greedy heuristics leave massive risk on the table compared to mathematically optimal subsets.

**Cyber-ROI Optimizer** calculates a **Composite Risk Score** (CVSS + EPSS + CISA KEV + Asset Criticality), evaluates **Remediation ROI (Risk / Effort)**, and executes a **0/1 Knapsack Dynamic Programming solver** to output the mathematically proven highest-yield remediation plan.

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

Execute the complete 28-test unit and integration suite:

```bash
pytest -v
```

### Test Coverage Breakdown:
- `tests/test_api.py`: 16 tests covering all REST endpoints, routing, validation errors, negative budgets, zero-budgets, massive budgets, and custom vulnerabilities.
- `tests/test_risk.py`: 5 tests validating composite risk scoring formulas, KEV multipliers, criticality tiers, and ROI calculations.
- `tests/test_optimizer.py`: 7 tests validating 0/1 Knapsack DP optimality, baseline comparator behaviors, budget boundary enforcement, and explainability reasoning.

---

## 🖥️ Platform Features & Views

1. **Remediation Plan (Results Dashboard):**
   - Live KPI summary cards (Total Risk Reduced, Remediated Count, Time Consumed, Average ROI).
   - Selected vs. Skipped vulnerability tables with CVSS badges, EPSS progress bars, KEV tags, and asset criticality tiers.
   - Expandable decision reasoning explaining why each vulnerability was prioritized or deferred.
   - One-click CSV export of the finalized remediation schedule.

2. **Baseline Comparison Benchmark:**
   - Side-by-side comparison between **Cyber-ROI Optimizer (Knapsack)** and **CVSS Severity-First (Baseline)**.
   - Prominent Risk Reduction Gain percentage badge ($+X\%$).
   - Comparative Recharts bar charts visualizing risk points reduced and hours allocated.

3. **Decision Explainability & AI Reasoning:**
   - Spotlight cards explaining why specific high-CVSS items were skipped (e.g. low EPSS or long patch time) and why high-ROI items were selected.
   - Mathematical formula reference breakdown.

4. **Vulnerability Catalog (50 CVEs):**
   - Full 50-item synthetic vulnerability repository matching `data/schema.json`.
   - Real-time search, multi-column sorting, and filters for KEV status and asset criticality.

5. **Dynamic Time-Budget Slider:**
   - Responsive slider and direct numeric input (supports fractional hours like 5.5h or 12.0h).
   - Quick preset shortcuts (Sprint 4h, 1 Day 8h, 2 Days 16h, 1 Week 40h, Max 115h).
   - Visual progress bar showing consumed hours vs. remaining buffer.

---

## 👥 Team Task Allocation Audit

| Team Domain | Role | Status | Deliverables |
|---|---|---|---|
| **Member 1** | Backend & Integration Lead | **COMPLETE** | FastAPI REST endpoints, service orchestrator, Pydantic schemas, CORS, exception handlers. |
| **Member 2** | Optimization Engine Specialist | **COMPLETE** | Discrete 0/1 Knapsack DP solver (`knapsack.py`), CVSS baseline comparator (`baseline.py`), explainability engine. |
| **Member 3** | Data & Risk Modeling Lead | **COMPLETE** | 50-item synthetic CVE dataset (`vulnerabilities.json`), JSON schema (`schema.json`), composite risk formula (`risk_service.py`). |
| **Member 4** | Frontend Core & Controls Lead | **COMPLETE** | React + Vite app shell, dynamic time budget slider, numeric input, API client (`apiClient.js`). |
| **Member 5** | Frontend Visualization & UX Lead | **COMPLETE** | Results dashboard, baseline comparison charts (Recharts), explainability cards, CSV export. |
| **Member 6** | QA, DevOps & Documentation | **COMPLETE** | 28 PyTest tests, Dockerfile/docker-compose configs, Architecture documentation, README. |

---

## 📜 License
MIT License. Built for the Cybersecurity Risk-Remediation Hackathon.
