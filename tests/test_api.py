# tests/test_api.py
"""
End-to-End API Integration & Unit Test Suite for Member 1.
Tests FastAPI endpoints, routing, validation, error handling,
service orchestration, and JSON contracts required by the frontend.
"""

import pytest
from fastapi.testclient import TestClient
from backend.main import app

client = TestClient(app)


# ------------------------------------------------------------------------------
# 1. Health & Root Endpoint Tests
# ------------------------------------------------------------------------------
def test_root_endpoint():
    """Verify root status endpoint returns 200 OK and valid metadata."""
    response = client.get("/")
    assert response.status_code == 200
    data = response.json()
    assert data["service"] == "Cyber-ROI Optimizer API"
    assert data["status"] == "online"
    assert data["version"] == "1.0.0"
    assert "documentation" in data


def test_health_endpoint():
    """Verify /health returns 200 OK and healthy status."""
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["service"] == "cyber-roi-optimizer-backend"


# ------------------------------------------------------------------------------
# 2. Vulnerabilities Retrieval Endpoint Tests
# ------------------------------------------------------------------------------
def test_get_vulnerabilities_default():
    """Verify GET /vulnerabilities returns all default records and proper schema keys."""
    response = client.get("/vulnerabilities")
    assert response.status_code == 200
    data = response.json()

    assert "count" in data
    assert "vulnerabilities" in data
    assert isinstance(data["vulnerabilities"], list)
    assert data["count"] == len(data["vulnerabilities"])
    assert data["count"] > 0

    # Inspect first item for required fields
    first = data["vulnerabilities"][0]
    required_keys = [
        "cve_id", "title", "description", "cvss_score",
        "epss_score", "kev_status", "remediation_time_hours",
        "risk_score", "roi", "explanation"
    ]
    for key in required_keys:
        assert key in first, f"Missing key '{key}' in vulnerability record"
        assert first[key] is not None


def test_get_vulnerabilities_filter_cve_id():
    """Verify GET /vulnerabilities with cve_id query filter."""
    response = client.get("/vulnerabilities?cve_id=CVE-2023-4966")
    assert response.status_code == 200
    data = response.json()
    assert data["count"] >= 1
    for v in data["vulnerabilities"]:
        assert "CVE-2023-4966" in v["cve_id"]


def test_get_vulnerabilities_filter_kev_only():
    """Verify GET /vulnerabilities with kev_only filter."""
    response = client.get("/vulnerabilities?kev_only=true")
    assert response.status_code == 200
    data = response.json()
    assert data["count"] > 0
    for v in data["vulnerabilities"]:
        assert v["kev_status"] is True


# ------------------------------------------------------------------------------
# 3. Optimize Endpoint Tests
# ------------------------------------------------------------------------------
def test_optimize_valid_budget_default_dataset():
    """Verify POST /optimize with valid budget runs successfully against default data."""
    payload = {"time_budget_hours": 5.0}
    response = client.post("/optimize", json=payload)
    assert response.status_code == 200
    data = response.json()

    # Verify all frontend JSON contract keys are present
    assert "selected_vulnerabilities" in data
    assert "skipped_vulnerabilities" in data
    assert "total_risk_reduced" in data
    assert "time_consumed_hours" in data
    assert "time_remaining_hours" in data
    assert "total_budget_hours" in data
    assert "explanations" in data
    assert "baseline_comparison" in data

    # Numerical invariants
    assert data["total_budget_hours"] == 5.0
    assert data["time_consumed_hours"] <= 5.0
    assert data["time_remaining_hours"] >= 0.0
    assert round(data["time_consumed_hours"] + data["time_remaining_hours"], 2) == 5.0
    assert data["total_risk_reduced"] > 0.0
    assert len(data["selected_vulnerabilities"]) > 0

    # Baseline comparison structure
    base_comp = data["baseline_comparison"]
    assert "baseline_name" in base_comp
    assert "baseline_risk_reduced" in base_comp
    assert "baseline_time_consumed_hours" in base_comp
    assert "baseline_selected_count" in base_comp
    assert "optimizer_selected_count" in base_comp
    assert "risk_improvement_percentage" in base_comp


def test_optimize_zero_hour_budget():
    """Verify POST /optimize with zero-hour budget (0.0)."""
    payload = {"time_budget_hours": 0.0}
    response = client.post("/optimize", json=payload)
    assert response.status_code == 200
    data = response.json()

    assert data["total_risk_reduced"] == 0.0
    assert data["time_consumed_hours"] == 0.0
    assert data["time_remaining_hours"] == 0.0
    assert len(data["selected_vulnerabilities"]) == 0
    assert len(data["skipped_vulnerabilities"]) > 0


def test_optimize_massive_budget():
    """Verify POST /optimize where budget is large enough to select all vulnerabilities."""
    payload = {"time_budget_hours": 500.0}
    response = client.post("/optimize", json=payload)
    assert response.status_code == 200
    data = response.json()

    assert len(data["skipped_vulnerabilities"]) == 0
    assert len(data["selected_vulnerabilities"]) > 0
    assert data["time_consumed_hours"] > 0.0
    assert data["time_remaining_hours"] == round(500.0 - data["time_consumed_hours"], 2)


def test_optimize_custom_vulnerabilities():
    """Verify POST /optimize accepts dynamic user-provided vulnerabilities."""
    custom_vulns = [
        {
            "cve_id": "CVE-TEST-001",
            "title": "Custom Quick Exploit",
            "cvss_score": 9.0,
            "epss_score": 0.90,
            "kev_status": True,
            "remediation_time_hours": 1.0,
            "asset_criticality": "Critical"
        },
        {
            "cve_id": "CVE-TEST-002",
            "title": "Custom Slow Medium",
            "cvss_score": 5.0,
            "epss_score": 0.10,
            "kev_status": False,
            "remediation_time_hours": 10.0,
            "asset_criticality": "Low"
        }
    ]
    payload = {
        "time_budget_hours": 2.0,
        "vulnerabilities": custom_vulns
    }
    response = client.post("/optimize", json=payload)
    assert response.status_code == 200
    data = response.json()

    # CVE-TEST-001 should be selected, CVE-TEST-002 skipped due to time
    selected_cves = [v["cve_id"] for v in data["selected_vulnerabilities"]]
    skipped_cves = [v["cve_id"] for v in data["skipped_vulnerabilities"]]

    assert "CVE-TEST-001" in selected_cves
    assert "CVE-TEST-002" in skipped_cves
    assert data["time_consumed_hours"] == 1.0
    assert data["time_remaining_hours"] == 1.0


def test_optimize_empty_vulnerabilities_list():
    """Verify POST /optimize with empty vulnerabilities array falls back to default dataset."""
    payload = {
        "time_budget_hours": 3.0,
        "vulnerabilities": []
    }
    response = client.post("/optimize", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert len(data["selected_vulnerabilities"]) > 0


def test_optimize_negative_budget_error():
    """Verify POST /optimize with negative budget returns 400 or 422 error."""
    payload = {"time_budget_hours": -5.0}
    response = client.post("/optimize", json=payload)
    assert response.status_code in [400, 422]


def test_optimize_invalid_payload():
    """Verify POST /optimize with malformed payload returns 422 Unprocessable Entity."""
    # time_budget_hours missing
    response = client.post("/optimize", json={})
    assert response.status_code == 422

    # invalid data types
    response = client.post("/optimize", json={"time_budget_hours": "invalid_string"})
    assert response.status_code == 422


# ------------------------------------------------------------------------------
# 4. Baseline Endpoint Tests
# ------------------------------------------------------------------------------
def test_baseline_valid_budget():
    """Verify POST /baseline runs baseline comparator successfully."""
    payload = {"time_budget_hours": 4.0}
    response = client.post("/baseline", json=payload)
    assert response.status_code == 200
    data = response.json()

    assert "selected_vulnerabilities" in data
    assert "skipped_vulnerabilities" in data
    assert "total_risk_reduced" in data
    assert "time_consumed_hours" in data
    assert "time_remaining_hours" in data
    assert "total_budget_hours" in data
    assert "baseline_name" in data
    assert data["baseline_name"] == "CVSS Severity-First"
    assert data["time_consumed_hours"] <= 4.0


def test_baseline_zero_hour_budget():
    """Verify POST /baseline with 0.0 budget."""
    payload = {"time_budget_hours": 0.0}
    response = client.post("/baseline", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["total_risk_reduced"] == 0.0
    assert len(data["selected_vulnerabilities"]) == 0


def test_baseline_negative_budget_error():
    """Verify POST /baseline with negative budget returns error."""
    payload = {"time_budget_hours": -2.0}
    response = client.post("/baseline", json=payload)
    assert response.status_code in [400, 422]


# ------------------------------------------------------------------------------
# 5. Dynamic Computation & ROI Superiority Verification
# ------------------------------------------------------------------------------
def test_optimizer_outperforms_or_matches_baseline():
    """
    Verify that the optimizer achieves >= risk reduction compared to baseline
    under identical time budget constraints.
    """
    payload = {"time_budget_hours": 4.5}
    opt_resp = client.post("/optimize", json=payload).json()
    base_resp = client.post("/baseline", json=payload).json()

    assert opt_resp["total_risk_reduced"] >= base_resp["total_risk_reduced"]
    assert opt_resp["baseline_comparison"]["risk_improvement_percentage"] >= 0.0
