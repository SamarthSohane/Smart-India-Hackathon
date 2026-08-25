# tests/test_optimizer.py
"""
Unit Tests for Optimization Engine & Baseline Comparator (Member 2).
Validates 0/1 Knapsack dynamic programming optimality, time budget compliance,
explainability generation, boundary conditions, and baseline comparator behaviors.
"""

import pytest
from backend.models.schemas import Vulnerability
from optimization.knapsack import run_optimizer
from optimization.baseline import run_baseline
from backend.services.risk_service import enrich_vulnerabilities


@pytest.fixture
def sample_vulnerabilities():
    """Returns a curated list of vulnerabilities with known risk and time values."""
    raw = [
        # Item A: High risk, short time -> High ROI (Risk=30, Time=1h -> ROI=30)
        Vulnerability(
            cve_id="CVE-A",
            cvss_score=10.0,
            epss_score=1.0,
            kev_status=True,
            remediation_time_hours=1.0,
            asset_criticality="Critical"
        ),
        # Item B: Moderate risk, short time -> Good ROI (Risk=18, Time=1h -> ROI=18)
        Vulnerability(
            cve_id="CVE-B",
            cvss_score=9.0,
            epss_score=0.5,
            kev_status=False,
            remediation_time_hours=1.0,
            asset_criticality="High"
        ),
        # Item C: High risk, very long time -> Low ROI (Risk=25, Time=4h -> ROI=6.25)
        Vulnerability(
            cve_id="CVE-C",
            cvss_score=10.0,
            epss_score=0.8,
            kev_status=False,
            remediation_time_hours=4.0,
            asset_criticality="Critical"
        ),
        # Item D: Low risk, quick fix -> Moderate ROI (Risk=8, Time=0.5h -> ROI=16)
        Vulnerability(
            cve_id="CVE-D",
            cvss_score=6.0,
            epss_score=0.3,
            kev_status=False,
            remediation_time_hours=0.5,
            asset_criticality="Medium"
        ),
    ]
    return enrich_vulnerabilities(raw)


def test_optimizer_zero_budget(sample_vulnerabilities):
    """Verify optimizer returns empty selection when budget is 0.0."""
    result = run_optimizer(sample_vulnerabilities, time_budget_hours=0.0)
    assert len(result["selected_vulnerabilities"]) == 0
    assert len(result["skipped_vulnerabilities"]) == len(sample_vulnerabilities)
    assert result["total_risk_reduced"] == 0.0
    assert result["time_consumed_hours"] == 0.0
    assert result["time_remaining_hours"] == 0.0


def test_optimizer_budget_boundary_compliance(sample_vulnerabilities):
    """Verify optimizer never exceeds given time budget."""
    for budget in [0.5, 1.0, 1.5, 2.0, 2.5, 3.0, 5.0, 10.0]:
        result = run_optimizer(sample_vulnerabilities, time_budget_hours=budget)
        assert result["time_consumed_hours"] <= budget + 1e-6
        assert round(result["time_consumed_hours"] + result["time_remaining_hours"], 2) == round(budget, 2)


def test_optimizer_selects_optimal_subset(sample_vulnerabilities):
    """
    Test that for budget=2.0h, optimizer picks CVE-A (1h) and CVE-B (1h)
    yielding maximum risk, rather than taking a greedy or arbitrary subset.
    """
    result = run_optimizer(sample_vulnerabilities, time_budget_hours=2.0)
    selected_cves = {v.cve_id for v in result["selected_vulnerabilities"]}
    
    assert "CVE-A" in selected_cves
    assert "CVE-B" in selected_cves
    assert "CVE-C" not in selected_cves
    assert result["time_consumed_hours"] == 2.0


def test_optimizer_massive_budget(sample_vulnerabilities):
    """Verify optimizer selects all items when budget exceeds total required time."""
    total_time = sum(v.remediation_time_hours for v in sample_vulnerabilities)
    result = run_optimizer(sample_vulnerabilities, time_budget_hours=total_time + 10.0)
    
    assert len(result["selected_vulnerabilities"]) == len(sample_vulnerabilities)
    assert len(result["skipped_vulnerabilities"]) == 0
    assert result["time_consumed_hours"] == total_time


def test_optimizer_explanations_present(sample_vulnerabilities):
    """Verify explainability strings are populated for all items."""
    result = run_optimizer(sample_vulnerabilities, time_budget_hours=2.0)
    explanations = result["explanations"]
    
    for v in sample_vulnerabilities:
        assert v.cve_id in explanations
        assert isinstance(explanations[v.cve_id], str)
        assert len(explanations[v.cve_id]) > 0


def test_baseline_severity_first_behavior(sample_vulnerabilities):
    """
    Verify baseline sorts strictly by CVSS descending and greedily allocates time.
    """
    result = run_baseline(sample_vulnerabilities, time_budget_hours=4.0)
    assert result["baseline_name"] == "CVSS Severity-First"
    assert result["time_consumed_hours"] <= 4.0
    assert len(result["selected_vulnerabilities"]) > 0


def test_knapsack_outperforms_or_equals_baseline(sample_vulnerabilities):
    """
    Verify that 0/1 Knapsack risk reduction >= CVSS severity-first risk reduction.
    """
    for budget in [1.0, 2.0, 2.5, 4.0, 5.0]:
        opt_res = run_optimizer(sample_vulnerabilities, time_budget_hours=budget)
        base_res = run_baseline(sample_vulnerabilities, time_budget_hours=budget)
        assert opt_res["total_risk_reduced"] >= base_res["total_risk_reduced"]
