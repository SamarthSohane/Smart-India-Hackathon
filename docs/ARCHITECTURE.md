# Cyber-ROI Optimizer: System Architecture & Technical Specification

The **Cyber-ROI Optimizer** is an enterprise-grade cybersecurity risk-remediation decision-support platform. It replaces primitive CVSS severity sorting with an end-to-end scanner report ingestion engine, threat intelligence enrichment pipeline (NIST NVD, FIRST EPSS, CISA KEV), and a mathematical 0/1 Knapsack optimization engine to maximize composite cybersecurity risk reduction within dynamic engineering time budgets.

---

## 1. System Architecture & Data Flow

```mermaid
flowchart TD
    subgraph Client_Layer [Frontend: React 18 + Vite + Tailwind]
        TOGGLE[Mode Selector: Upload Scanner Report vs Demo 50-CVE Dataset]
        UP_PANEL[FileUploadPanel.jsx: Drag-Drop CSV/JSON & Sample Scanners]
        SLIDER[TimeBudgetSlider.jsx: Dynamic Time Budget Hours Slider]
        DASH[ResultsDashboard.jsx: Selected/Skipped Plans & CSV Export]
        BENCH[BaselineComparison.jsx: Knapsack vs CVSS Heuristic Benchmark]
        EXP[ExplainabilityPanel.jsx: Decision Rationale & Formula Breakdown]
        CAT[VulnerabilityCatalog.jsx: Search, Sort & Filter Inventory]

        TOGGLE --> UP_PANEL
        TOGGLE --> SLIDER
        SLIDER --> DASH & BENCH & EXP & CAT
    end

    subgraph Ingestion_Layer [Backend: File Ingestion & Parsing]
        ROUTE_UP[POST /upload-and-optimize & POST /upload-preview]
        PARSER[backend/services/file_parser_service.py]
        ROUTE_UP --> PARSER
    end

    subgraph Threat_Intel_Layer [Backend: Vulnerability Enrichment Service]
        ENRICH[backend/services/enrichment_service.py]
        NVD[NIST NVD API 2.0 Client\nCVSS Scores + In-Memory Cache]
        EPSS[FIRST EPSS API Client\nExploit Probabilities + In-Memory Cache]
        KEV[CISA KEV Catalog\nMachine-Readable JSON + Local Cache]
        FALLBACK[Rule-Based Estimator\nAsset Criticality & Remediation Effort]

        PARSER --> ENRICH
        ENRICH --> NVD
        ENRICH --> EPSS
        ENRICH --> KEV
        ENRICH --> FALLBACK
    end

    subgraph Optimization_Layer [Backend: Risk Scoring & 0/1 Knapsack DP]
        RISK_SVC[backend/services/risk_service.py\nComposite Risk & ROI Formulas]
        KNAP[optimization/knapsack.py\n0/1 Knapsack DP Solver]
        BASE[optimization/baseline.py\nCVSS Severity-First Heuristic]

        ENRICH --> RISK_SVC
        RISK_SVC --> KNAP
        RISK_SVC --> BASE
        KNAP & BASE --> ROUTE_UP
        ROUTE_UP --> DASH
    end
```

---

## 2. Threat Intelligence Enrichment Architecture

All threat intelligence lookups are executed **strictly on the backend**:

1. **NIST NVD API 2.0 Integration:**
   - Queries `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cveId}`.
   - Extracts CVSS v3.1 base score (falling back to v3.0 or v2).
   - In-memory caching prevents redundant queries and respects rate limits.
   - 5.0-second timeout with fallback to safe default (5.0 Medium).

2. **FIRST EPSS API Integration:**
   - Queries `https://api.first.org/data/v1/epss?cve={cveId}`.
   - Extracts real-time probability of active exploitation in the wild (0.0 to 1.0).
   - In-memory caching with timeout fallback (0.01 baseline).

3. **CISA KEV Catalog Local & Remote Lookup:**
   - Maintains an in-memory set loaded from `data/cisa_kev.json` (bundled local cache) and dynamically refreshed from `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`.
   - Provides instantaneous $O(1)$ lookup for exploit status without per-CVE scraping.

4. **Asset Criticality & Remediation Effort Estimator:**
   - If missing from scanner reports, asset criticality is inferred via keyword token patterns (e.g. `prod`, `gw`, `db`, `auth` $\rightarrow$ Critical; `worker`, `node`, `corp` $\rightarrow$ High; `dev`, `test`, `sandbox` $\rightarrow$ Low).
   - Remediation effort is estimated rule-based from CVSS severity (CVSS $\ge 9.0 \implies 2.5$h, $\ge 7.0 \implies 2.0$h, $\ge 4.0 \implies 1.5$h, $< 4.0 \implies 1.0$h).

---

## 3. Mathematical Modeling & Formulas

### 3.1 Composite Risk Scoring Formula
$$\text{Composite Risk} = \text{CVSS} \times (1.0 + \text{EPSS}) \times M_{\text{KEV}} \times M_{\text{Criticality}}$$

- **$\text{CVSS} \in [0.0, 10.0]$**: Common Vulnerability Scoring System base metric.
- **$\text{EPSS} \in [0.0, 1.0]$**: Exploit Prediction Scoring System probability.
- **$M_{\text{KEV}}$**: CISA KEV active exploitation multiplier ($1.50\times$ if active, $1.00\times$ otherwise).
- **$M_{\text{Criticality}}$**: Asset criticality multiplier (Critical: $1.30\times$, High: $1.15\times$, Medium: $1.00\times$, Low: $0.85\times$).

### 3.2 Remediation Return on Investment (ROI)
$$\text{ROI} = \frac{\text{Composite Risk Score}}{\text{Remediation Time Hours}}$$

### 3.3 0/1 Knapsack Optimization Problem
Given $N$ vulnerabilities each having composite risk $R_i > 0$ and remediation effort $t_i > 0$, find binary selection vector $x \in \{0, 1\}^N$ to:

$$\max \sum_{i=1}^N x_i R_i \quad \text{subject to} \quad \sum_{i=1}^N x_i t_i \le W$$

where $W$ is the user's dynamic time budget.

---

## 4. API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/` | Service status, health, and documentation links |
| `GET` | `/health` | Liveness/readiness container health probe |
| `GET` | `/vulnerabilities` | Query loaded CVE dataset with optional filtering |
| `POST` | `/optimize` | Execute 0/1 Knapsack optimization on custom/demo data |
| `POST` | `/baseline` | Execute CVSS severity-first heuristic comparison |
| `POST` | `/upload-and-optimize` | Ingest scanner file (CSV/JSON), enrich threat intel, and optimize |
| `POST` | `/upload-preview` | Ingest and enrich scanner file without immediate optimization |
| `GET` | `/docs` | Interactive OpenAPI / Swagger UI |
