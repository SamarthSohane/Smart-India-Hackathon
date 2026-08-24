# optimization/baseline.py
"""
Cyber-ROI Optimizer - Baseline Comparator Engine (Member 2).
Executes the traditional CVSS Severity-First remediation strategy to benchmark against
the 0/1 Knapsack optimization algorithm.
"""

from typing import List, Dict, Any
from backend.models.schemas import Vulnerability


def run_baseline(
    vulnerabilities: List[Vulnerability],
    time_budget_hours: float
) -> Dict[str, Any]:
    """
    Executes the traditional CVSS Severity-First remediation heuristic.

    Methodology:
      1. Sort vulnerabilities strictly by CVSS base score descending (primary),
         with EPSS score descending as secondary tie-breaker.
      2. Greedily select vulnerabilities in order until the time budget is exhausted.

    Args:
        vulnerabilities: List of enriched Vulnerability objects.
        time_budget_hours: Available engineering remediation hours (>= 0.0).

    Returns:
        dict containing:
            - selected_vulnerabilities: List[Vulnerability]
            - skipped_vulnerabilities: List[Vulnerability]
            - total_risk_reduced: float
            - time_consumed_hours: float
            - time_remaining_hours: float
            - baseline_name: str
    """
    if time_budget_hours <= 0.0 or not vulnerabilities:
        return {
            "selected_vulnerabilities": [],
            "skipped_vulnerabilities": list(vulnerabilities),
            "total_risk_reduced": 0.0,
            "time_consumed_hours": 0.0,
            "time_remaining_hours": max(0.0, float(time_budget_hours)),
            "baseline_name": "CVSS Severity-First",
        }

    # Sort strictly by highest CVSS score descending, then by EPSS descending
    sorted_items = sorted(
        vulnerabilities,
        key=lambda v: (float(v.cvss_score), float(v.epss_score)),
        reverse=True
    )

    selected: List[Vulnerability] = []
    skipped: List[Vulnerability] = []
    time_consumed = 0.0
    total_risk = 0.0

    for item in sorted_items:
        item_time = float(item.remediation_time_hours)
        item_risk = float(item.risk_score if item.risk_score is not None else item.cvss_score)

        # Greedily allocate if fits within time budget (with small epsilon for float precision)
        if (time_consumed + item_time) <= (time_budget_hours + 1e-9):
            selected.append(item)
            time_consumed += item_time
            total_risk += item_risk
        else:
            skipped.append(item)

    return {
        "selected_vulnerabilities": selected,
        "skipped_vulnerabilities": skipped,
        "total_risk_reduced": round(total_risk, 2),
        "time_consumed_hours": round(time_consumed, 2),
        "time_remaining_hours": max(0.0, round(time_budget_hours - time_consumed, 2)),
        "baseline_name": "CVSS Severity-First",
    }
