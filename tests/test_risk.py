# tests/test_risk.py
"""
Unit Tests for Data & Risk Modeling (Member 3).
Validates dataset loading, composite risk scoring calculations, KEV multiplier,
asset criticality weighting, ROI calculations, and explainability strings.
"""

import pytest
from backend.models.schemas import Vulnerability
from backend.services.risk_service import (
    load_default_vulnerabilities,
    calculate_risk_score,
    enrich_vulnerabilities,
    CRITICALITY_MULTIPLIERS,
    KEV_EXPLOIT_MULTIPLIER,
)


def test_load_default_vulnerabilities_50_items():
    """Verify that default dataset loads all 50 vulnerabilities and enrichments."""
    vulns = load_default_vulnerabilities()
    assert len(vulns) == 50
    for v in vulns:
        assert v.cve_id.startswith("CVE-")
        assert 0.0 <= v.cvss_score <= 10.0
        assert 0.0 <= v.epss_score <= 1.0
        assert v.remediation_time_hours > 0
        assert v.risk_score is not None and v.risk_score > 0
        assert v.roi is not None and v.roi > 0
        assert v.explanation is not None and len(v.explanation) > 0


def test_risk_score_calculation_formula():
    """
    Test exact formula:
    Risk = cvss_score * (1.0 + epss_score) * KEV_mult * Crit_mult
    """
    v = Vulnerability(
        cve_id="CVE-2023-9999",
        title="Test Vuln",
        cvss_score=8.0,
        epss_score=0.5,
        kev_status=True,
        remediation_time_hours=2.0,
        asset_criticality="Critical"
    )
    # Expected: 8.0 * (1.0 + 0.5) * 1.5 (KEV) * 1.3 (Critical) = 8.0 * 1.5 * 1.5 * 1.3 = 23.4
    expected_risk = round(8.0 * 1.5 * 1.5 * 1.3, 2)
    calculated_risk = calculate_risk_score(v)
    assert calculated_risk == expected_risk


def test_risk_score_kev_multiplier_effect():
    """Verify KEV status increases risk score by 1.5x compared to non-KEV with identical scores."""
    v_no_kev = Vulnerability(
        cve_id="CVE-2023-0001",
        cvss_score=8.0,
        epss_score=0.4,
        kev_status=False,
        remediation_time_hours=2.0,
        asset_criticality="Medium"
    )
    v_kev = Vulnerability(
        cve_id="CVE-2023-0002",
        cvss_score=8.0,
        epss_score=0.4,
        kev_status=True,
        remediation_time_hours=2.0,
        asset_criticality="Medium"
    )
    risk_no_kev = calculate_risk_score(v_no_kev)
    risk_kev = calculate_risk_score(v_kev)

    assert round(risk_no_kev * KEV_EXPLOIT_MULTIPLIER, 2) == risk_kev


def test_risk_score_criticality_tiers():
    """Verify asset criticality tiers scale risk correctly."""
    base_params = {
        "cve_id": "CVE-2023-0003",
        "cvss_score": 10.0,
        "epss_score": 0.5,
        "kev_status": False,
        "remediation_time_hours": 1.0,
    }
    
    crit_vuln = Vulnerability(**base_params, asset_criticality="Critical")
    high_vuln = Vulnerability(**base_params, asset_criticality="High")
    med_vuln = Vulnerability(**base_params, asset_criticality="Medium")
    low_vuln = Vulnerability(**base_params, asset_criticality="Low")

    risk_crit = calculate_risk_score(crit_vuln)
    risk_high = calculate_risk_score(high_vuln)
    risk_med = calculate_risk_score(med_vuln)
    risk_low = calculate_risk_score(low_vuln)

    assert risk_crit > risk_high > risk_med > risk_low
    assert risk_crit == round(10.0 * 1.5 * 1.0 * 1.30, 2)
    assert risk_med == round(10.0 * 1.5 * 1.0 * 1.00, 2)


def test_roi_calculation_in_enrichment():
    """Verify ROI = risk_score / remediation_time_hours."""
    vulns = [
        Vulnerability(
            cve_id="CVE-TEST-01",
            cvss_score=10.0,
            epss_score=0.0,
            kev_status=False,
            remediation_time_hours=2.5,
            asset_criticality="Medium"
        )
    ]
    # Risk = 10.0 * (1.0 + 0) * 1.0 * 1.0 = 10.0
    # ROI = 10.0 / 2.5 = 4.0
    enriched = enrich_vulnerabilities(vulns)
    assert enriched[0].risk_score == 10.0
    assert enriched[0].roi == 4.0
    assert "Risk Score 10.00" in enriched[0].explanation
