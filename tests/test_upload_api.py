# tests/test_upload_api.py
"""
End-to-End Integration Tests for Vulnerability File Upload & Optimization API.
Validates POST /upload-and-optimize, POST /upload-preview, file stats, and error handling.
"""

import io
import pytest
from fastapi.testclient import TestClient
from backend.main import app

client = TestClient(app)


def test_upload_and_optimize_csv():
    """Verify uploading a scanner CSV file, enriching CVEs, and solving 0/1 knapsack."""
    csv_content = (
        "CVE,CVSS,EPSS,Host,Remediation Hours\n"
        "CVE-2023-4966,9.4,0.94,gw-prod.local,2.5\n"
        "CVE-2021-44228,10.0,0.98,db-prod.local,1.5\n"
        "CVE-2022-42889,9.8,0.15,worker-dev.local,5.0\n"
    )
    file_payload = ("scan.csv", io.BytesIO(csv_content.encode("utf-8")), "text/csv")
    
    response = client.post(
        "/upload-and-optimize",
        files={"file": file_payload},
        data={"time_budget_hours": "4.0"}
    )
    assert response.status_code == 200
    data = response.json()

    assert "selected_vulnerabilities" in data
    assert "skipped_vulnerabilities" in data
    assert "file_stats" in data
    assert data["file_stats"] is not None
    assert data["file_stats"]["cves_extracted"] == 3
    assert data["time_consumed_hours"] <= 4.0
    assert data["total_risk_reduced"] > 0.0

    selected_cves = [v["cve_id"] for v in data["selected_vulnerabilities"]]
    assert "CVE-2021-44228" in selected_cves  # 1.5h high ROI
    assert "CVE-2023-4966" in selected_cves   # 2.5h high ROI
    assert "CVE-2022-42889" in [v["cve_id"] for v in data["skipped_vulnerabilities"]] # 5.0h exceeds remaining


def test_upload_and_optimize_json():
    """Verify uploading a scanner JSON file and solving knapsack optimization."""
    json_content = """[
        {"cve_id": "CVE-2024-3094", "cvss_score": 10.0, "epss_score": 0.92, "remediation_time_hours": 2.0, "asset_criticality": "Critical"},
        {"cve_id": "CVE-2023-22515", "cvss_score": 9.8, "epss_score": 0.95, "remediation_time_hours": 1.0, "asset_criticality": "High"}
    ]"""
    file_payload = ("trivy_export.json", io.BytesIO(json_content.encode("utf-8")), "application/json")

    response = client.post(
        "/upload-and-optimize",
        files={"file": file_payload},
        data={"time_budget_hours": "3.0"}
    )
    assert response.status_code == 200
    data = response.json()

    assert data["file_stats"]["cves_extracted"] == 2
    assert len(data["selected_vulnerabilities"]) == 2
    assert data["time_consumed_hours"] == 3.0


def test_upload_and_optimize_negative_budget_error():
    """Verify negative budget on file upload returns 400 Bad Request."""
    file_payload = ("scan.csv", io.BytesIO(b"CVE\nCVE-2023-4966"), "text/csv")
    response = client.post(
        "/upload-and-optimize",
        files={"file": file_payload},
        data={"time_budget_hours": "-5.0"}
    )
    assert response.status_code == 400


def test_upload_preview_endpoint():
    """Verify POST /upload-preview parses and enriches vulnerabilities without knapsack selection."""
    csv_content = "CVE,Host\nCVE-2023-4966,gw-prod.local\nCVE-2021-44228,db-prod.local\n"
    file_payload = ("report.csv", io.BytesIO(csv_content.encode("utf-8")), "text/csv")

    response = client.post(
        "/upload-preview",
        files={"file": file_payload}
    )
    assert response.status_code == 200
    data = response.json()
    assert data["count"] == 2
    assert "file_stats" in data
    assert data["file_stats"]["cves_extracted"] == 2


def test_demo_dataset_endpoints_preserved():
    """Verify standard GET /vulnerabilities and POST /optimize remain 100% functional with 50 items."""
    # 1. GET /vulnerabilities
    vuln_resp = client.get("/vulnerabilities")
    assert vuln_resp.status_code == 200
    assert vuln_resp.json()["count"] == 50

    # 2. POST /optimize
    opt_resp = client.post("/optimize", json={"time_budget_hours": 10.0})
    assert opt_resp.status_code == 200
    data = opt_resp.json()
    assert data["total_budget_hours"] == 10.0
    assert len(data["selected_vulnerabilities"]) > 0
    assert data["baseline_comparison"] is not None
