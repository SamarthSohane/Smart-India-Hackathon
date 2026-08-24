# Cyber-ROI Optimizer: System Architecture & Technical Specification

The **Cyber-ROI Optimizer** is an enterprise-grade cybersecurity risk-remediation decision-support platform. It replaces primitive CVSS severity sorting with a mathematical 0/1 Knapsack optimization engine to maximize composite cybersecurity risk reduction within dynamic engineering time budgets.

---

## 1. System Architecture

```mermaid
flowchart TD
    subgraph Data_Layer [Data & Risk Modeling Layer]
        DS[(data/vulnerabilities.json\n50 Real-World CVEs)]
        SCH[data/schema.json\nValidation Schema]
        RMS[backend/services/risk_service.py\nRisk & ROI Enricher]
        DS --> RMS
        SCH -.-> DS
    end

    subgraph Optimization_Layer [Optimization & Baseline Engine]
        KNP[optimization/knapsack.py\n0/1 Knapsack DP Solver]
        BAS[optimization/baseline.py\nCVSS Severity-First Comparator]
    end

    subgraph Backend_Layer [Backend & Integration Layer]
        API[FastAPI REST API\n/vulnerabilities, /optimize, /baseline]
        SVC[backend/services/optimizer_service.py\nOrchestration Coordinator]
        MOD[backend/models/schemas.py\nPydantic v2 Models]
        API --> SVC
        SVC --> RMS
        SVC --> KNP
        SVC --> BAS
        MOD -.-> API
    end

    subgraph Frontend_Layer [Frontend Core & Explainability]
        APP[App.jsx Shell]
        SLD[TimeBudgetSlider.jsx]
        RES[ResultsDashboard.jsx]
        CMP[BaselineComparison.jsx]
        EXP[ExplainabilityPanel.jsx]
        CAT[VulnerabilityCatalog.jsx]
        CLI[services/apiClient.js]

        APP --> SLD
        APP --> RES
        APP --> CMP
        APP --> EXP
        APP --> CAT
        SLD & RES & CMP & EXP & CAT --> CLI
        CLI <-->|HTTP / JSON| API
    end
```

---

## 2. Mathematical Modeling & Formulas

### 2.1 Composite Risk Scoring Formula
The intrinsic vulnerability severity (CVSS) is augmented with threat intelligence and business context:

$$\text{Composite Risk} = \text{CVSS} \times (1.0 + \text{EPSS}) \times M_{\text{KEV}} \times M_{\text{Criticality}}$$

- **$\text{CVSS} \in [0.0, 10.0]$**: Common Vulnerability Scoring System base metric.
- **$\text{EPSS} \in [0.0, 1.0]$**: Exploit Prediction Scoring System probability of active exploitation in next 30 days.
- **$M_{\text{KEV}}$**: CISA Known Exploited Vulnerabilities catalog multiplier ($1.50\times$ if active, $1.00\times$ otherwise).
- **$M_{\text{Criticality}}$**: Asset criticality multiplier:
  - Critical: $1.30\times$
  - High: $1.15\times$
  - Medium: $1.00\times$
  - Low: $0.85\times$

### 2.2 Remediation Return on Investment (ROI)
$$\text{ROI} = \frac{\text{Composite Risk Score}}{\text{Remediation Time Hours}}$$
Measures the marginal risk points eliminated per hour of engineer remediation effort.

### 2.3 0/1 Knapsack Problem Formulation
Given $N$ vulnerabilities each having composite risk $R_i > 0$ and remediation effort $t_i > 0$, find binary selection vector $x \in \{0, 1\}^N$ to:

$$\max \sum_{i=1}^N x_i R_i \quad \text{subject to} \quad \sum_{i=1}^N x_i t_i \le W$$

where $W$ is the dynamic time budget (in hours).

#### Dynamic Programming Algorithm:
- Scale continuous hours $t_i$ and budget $W$ by discrete resolution factor $S = 20$ (i.e. $0.05$h resolution).
- Integer capacity $C = \lfloor W \cdot S \rfloor$, weights $w_i = \max(1, \lfloor t_i \cdot S \rfloor)$.
- State recurrence:
  $$DP[i][c] = \max(DP[i-1][c], DP[i-1][c - w_i] + R_i) \quad \text{for } c \ge w_i$$
- Time complexity: $O(N \cdot C) = O(N \cdot W \cdot S)$
- Space complexity: $O(N \cdot C)$ with exact backtracking to reconstruct $x_i \in \{0, 1\}$.

---

## 3. Comparative Baseline Mechanism

The **CVSS Severity-First** baseline represents the legacy vulnerability management strategy:
1. Sort all backlog items strictly descending by $\text{CVSS Base Score}$ (secondary: $\text{EPSS Score}$).
2. Greedily select items sequentially while $\sum t_j \le W$.
3. Compute baseline risk reduction $\sum_{j \in \text{Baseline}} R_j$.
4. Calculate percentage risk improvement:
   $$\Delta\% = \frac{\text{Risk}_{\text{Optimizer}} - \text{Risk}_{\text{Baseline}}}{\text{Risk}_{\text{Baseline}}} \times 100$$

---

## 4. API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/` | Root service metadata and status |
| `GET` | `/health` | Liveness and readiness health probe |
| `GET` | `/vulnerabilities` | Query loaded CVE dataset with optional filtering |
| `POST` | `/optimize` | Execute 0/1 Knapsack optimization and comparison |
| `POST` | `/baseline` | Execute CVSS severity-first heuristic comparison |
| `GET` | `/docs` | Interactive Swagger API documentation |

---

## 5. Team Domain Responsibilities

- **Member 1 (Backend & Integration):** FastAPI REST routers, service orchestrator, schema validation, exception handlers, and CORS.
- **Member 2 (Optimization Engine):** Discrete 0/1 Knapsack DP solver, baseline heuristic comparator, and decision explainability generator.
- **Member 3 (Data & Risk Modeling):** 50-item synthetic vulnerability dataset, JSON schema, composite risk scoring formula, and ROI calculations.
- **Member 4 (Frontend Core & Controls):** React application shell, dynamic time budget slider, numeric input, and REST client.
- **Member 5 (Frontend Visualization & Explainability):** Results dashboard, explainability reasoning cards, baseline comparison bar charts, and CSV exporter.
- **Member 6 (Testing, Docker & Deployment):** PyTest unit & integration suite, multi-service Docker configuration, and documentation.
