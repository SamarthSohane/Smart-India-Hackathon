# backend/services/optimizer_service.py
"""
Service Orchestrator for Cyber-ROI Optimizer (Member 1).
Coordinates data ingestion, risk enrichment (Member 3), optimization algorithms (Member 2),
and comparative benchmarking.
"""

from typing import List, Optional
from backend.models.schemas import (
    Vulnerability,
    OptimizeRequest,
    OptimizeResponse,
    BaselineRequest,
    BaselineResponse,
    BaselineComparison,
    VulnerabilitiesListResponse,
)
from backend.services.risk_service import (
    load_default_vulnerabilities,
    enrich_vulnerabilities,
)
from optimization import run_optimizer, run_baseline


class OptimizerService:
    """
    Business logic orchestrator. Strictly orchestrates calls to risk services
    and optimization modules without implementing mathematical solvers inline.
    """

    @classmethod
    def list_vulnerabilities(
        cls,
        cve_id: Optional[str] = None,
        kev_only: bool = False
    ) -> VulnerabilitiesListResponse:
        """
        Retrieve loaded vulnerabilities with optional filtering.
        """
        vulns = load_default_vulnerabilities()
        if cve_id:
            cve_id_clean = cve_id.strip().upper()
            vulns = [v for v in vulns if cve_id_clean in v.cve_id.upper()]
        if kev_only:
            vulns = [v for v in vulns if v.kev_status]

        return VulnerabilitiesListResponse(
            count=len(vulns),
            vulnerabilities=vulns
        )

    @classmethod
    def optimize_remediation(cls, request: OptimizeRequest) -> OptimizeResponse:
        """
        Orchestrates the optimization workflow:
        1. Ingests request vulnerabilities or loads default dataset.
        2. Enriches items with risk scoring and ROI metrics.
        3. Executes optimization engine (Member 2 knapsack module).
        4. Executes baseline severity-first engine for comparative analysis.
        5. Computes comparative metrics and formats response for frontend.
        """
        # Step 1 & 2: Ingest & Enrich data
        if request.vulnerabilities and len(request.vulnerabilities) > 0:
            target_vulns = enrich_vulnerabilities(request.vulnerabilities)
        else:
            target_vulns = load_default_vulnerabilities()

        time_budget = float(request.time_budget_hours)

        # Step 3: Execute Optimization Engine (Member 2)
        opt_result = run_optimizer(
            vulnerabilities=target_vulns,
            time_budget_hours=time_budget
        )

        # Step 4: Execute Baseline Comparator Engine (Member 2)
        base_result = run_baseline(
            vulnerabilities=target_vulns,
            time_budget_hours=time_budget
        )

        # Step 5: Comparative Metrics Analysis
        opt_risk = float(opt_result["total_risk_reduced"])
        base_risk = float(base_result["total_risk_reduced"])

        if base_risk > 0:
            improvement_pct = round(((opt_risk - base_risk) / base_risk) * 100.0, 2)
        elif opt_risk > 0:
            improvement_pct = 100.0
        else:
            improvement_pct = 0.0

        comparison = BaselineComparison(
            baseline_name=base_result.get("baseline_name", "CVSS Severity-First"),
            baseline_risk_reduced=base_risk,
            baseline_time_consumed_hours=base_result["time_consumed_hours"],
            baseline_selected_count=len(base_result["selected_vulnerabilities"]),
            optimizer_selected_count=len(opt_result["selected_vulnerabilities"]),
            risk_improvement_percentage=improvement_pct,
        )

        return OptimizeResponse(
            selected_vulnerabilities=opt_result["selected_vulnerabilities"],
            skipped_vulnerabilities=opt_result["skipped_vulnerabilities"],
            total_risk_reduced=opt_result["total_risk_reduced"],
            time_consumed_hours=opt_result["time_consumed_hours"],
            time_remaining_hours=opt_result["time_remaining_hours"],
            total_budget_hours=time_budget,
            explanations=opt_result.get("explanations", {}),
            baseline_comparison=comparison,
        )

    @classmethod
    def run_baseline_comparator(cls, request: BaselineRequest) -> BaselineResponse:
        """
        Orchestrates the baseline severity-first comparator workflow:
        1. Ingests request vulnerabilities or loads default dataset.
        2. Enriches items with risk scoring and ROI metrics.
        3. Executes baseline comparator engine (Member 2).
        4. Formats and returns response.
        """
        if request.vulnerabilities and len(request.vulnerabilities) > 0:
            target_vulns = enrich_vulnerabilities(request.vulnerabilities)
        else:
            target_vulns = load_default_vulnerabilities()

        time_budget = float(request.time_budget_hours)

        base_result = run_baseline(
            vulnerabilities=target_vulns,
            time_budget_hours=time_budget
        )

        return BaselineResponse(
            selected_vulnerabilities=base_result["selected_vulnerabilities"],
            skipped_vulnerabilities=base_result["skipped_vulnerabilities"],
            total_risk_reduced=base_result["total_risk_reduced"],
            time_consumed_hours=base_result["time_consumed_hours"],
            time_remaining_hours=base_result["time_remaining_hours"],
            total_budget_hours=time_budget,
            baseline_name=base_result.get("baseline_name", "CVSS Severity-First"),
        )
