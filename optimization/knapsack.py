# optimization/knapsack.py
"""
Cyber-ROI Optimizer - 0/1 Knapsack Optimization Engine (Member 2).
Solves the discrete 0/1 Knapsack optimization problem to maximize total cybersecurity
risk reduction within a user-specified dynamic time budget.
"""

from typing import List, Dict, Any, Tuple
from backend.models.schemas import Vulnerability


def run_optimizer(
    vulnerabilities: List[Vulnerability],
    time_budget_hours: float
) -> Dict[str, Any]:
    """
    Executes the 0/1 Knapsack Optimization algorithm using Dynamic Programming.

    Problem Formulation:
      Maximize: Sum(x_i * Risk_i) for i in 1..N
      Subject to: Sum(x_i * RemediationTime_i) <= TimeBudget
      Where: x_i in {0, 1}

    Args:
        vulnerabilities: List of enriched Vulnerability objects.
        time_budget_hours: Available engineering remediation hours (>= 0.0).

    Returns:
        dict containing:
            - selected_vulnerabilities: List[Vulnerability]
            - skipped_vulnerabilities: List[Vulnerability]
            - total_risk_reduced: float (sum of risk scores for selected items)
            - time_consumed_hours: float (sum of remediation hours for selected items)
            - time_remaining_hours: float (unused buffer)
            - explanations: Dict[str, str] (decision reasoning per CVE)
    """
    if time_budget_hours <= 0.0 or not vulnerabilities:
        return {
            "selected_vulnerabilities": [],
            "skipped_vulnerabilities": list(vulnerabilities),
            "total_risk_reduced": 0.0,
            "time_consumed_hours": 0.0,
            "time_remaining_hours": max(0.0, float(time_budget_hours)),
            "explanations": {
                v.cve_id: f"Skipped: Time budget is {time_budget_hours:.1f}h (insufficient capacity)."
                for v in vulnerabilities
            },
        }

    # Scale factor for discrete DP table (0.1h = 1 unit resolution, scale=10; or scale=20 for 0.05h)
    SCALE = 20
    capacity = int(round(time_budget_hours * SCALE))
    n = len(vulnerabilities)

    weights: List[int] = []
    values: List[float] = []

    for v in vulnerabilities:
        # Guarantee minimum 1 weight unit for any strictly positive remediation time
        w = max(1, int(round(v.remediation_time_hours * SCALE)))
        weights.append(w)
        # Use calculated risk_score or fallback to cvss_score
        r = float(v.risk_score if v.risk_score is not None else v.cvss_score)
        values.append(r)

    # 1D DP array with backtrack tracking for space-efficient exact DP
    # dp[w] stores the maximum risk value achievable with capacity w
    # keep track of item choices via 2D boolean or index table
    dp = [[0.0] * (capacity + 1) for _ in range(n + 1)]

    for i in range(1, n + 1):
        w = weights[i - 1]
        v = values[i - 1]
        for c in range(capacity + 1):
            if c >= w:
                include_val = dp[i - 1][c - w] + v
                exclude_val = dp[i - 1][c]
                if include_val > exclude_val:
                    dp[i][c] = include_val
                else:
                    dp[i][c] = exclude_val
            else:
                dp[i][c] = dp[i - 1][c]

    # Backtracking to identify the optimal subset of selected vulnerabilities
    selected_indices = set()
    curr_c = capacity
    for i in range(n, 0, -1):
        if dp[i][curr_c] != dp[i - 1][curr_c]:
            selected_indices.add(i - 1)
            curr_c -= weights[i - 1]

    selected: List[Vulnerability] = []
    skipped: List[Vulnerability] = []
    time_consumed = 0.0
    total_risk = 0.0
    explanations: Dict[str, str] = {}

    for idx, item in enumerate(vulnerabilities):
        item_time = float(item.remediation_time_hours)
        item_risk = float(item.risk_score if item.risk_score is not None else item.cvss_score)
        item_roi = float(item.roi if item.roi is not None else (item_risk / item_time if item_time > 0 else item_risk))

        if idx in selected_indices:
            selected.append(item)
            time_consumed += item_time
            total_risk += item_risk
            
            kev_highlight = " (Active KEV)" if item.kev_status else ""
            explanations[item.cve_id] = (
                f"Selected: High-priority risk reduction of {item_risk:.2f} pts in {item_time:.1f}h "
                f"(ROI: {item_roi:.2f} risk/hr){kev_highlight}. Part of mathematically optimal remediation plan."
            )
        else:
            skipped.append(item)
            if item_time > time_budget_hours:
                explanations[item.cve_id] = (
                    f"Skipped: Remediation effort ({item_time:.1f}h) exceeds the total available budget ({time_budget_hours:.1f}h)."
                )
            else:
                explanations[item.cve_id] = (
                    f"Skipped: ROI efficiency ({item_roi:.2f} risk/hr) or required time ({item_time:.1f}h) was outranked "
                    f"by higher-yield combinations within the {time_budget_hours:.1f}h budget."
                )

    # Sort selected items by ROI descending for convenient prioritized display
    selected.sort(key=lambda x: (x.roi or 0.0, x.risk_score or 0.0), reverse=True)

    return {
        "selected_vulnerabilities": selected,
        "skipped_vulnerabilities": skipped,
        "total_risk_reduced": round(total_risk, 2),
        "time_consumed_hours": round(time_consumed, 2),
        "time_remaining_hours": max(0.0, round(time_budget_hours - time_consumed, 2)),
        "explanations": explanations,
    }
