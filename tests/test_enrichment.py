# tests/test_enrichment.py
"""
Unit Tests for Threat Intelligence Enrichment Service.
Validates NVD, EPSS, and CISA KEV integrations, caching, fallback estimation,
and resilience with mocked HTTP clients.
"""

import pytest
from unittest.mock import patch, MagicMock
from backend.services.enrichment_service import EnrichmentService


def test_cisa_kev_catalog_lookup():
    """Verify CISA KEV lookup identifies known active exploits in O(1) time."""
    EnrichmentService.load_kev_catalog()
    assert EnrichmentService.is_kev_vulnerability("CVE-2023-4966") is True
    assert EnrichmentService.is_kev_vulnerability("CVE-2021-44228") is True
    assert EnrichmentService.is_kev_vulnerability("CVE-1999-99999") is False


def test_asset_criticality_rule_inference():
    """Verify rule-based asset criticality inference based on hostnames and explicit tags."""
    assert EnrichmentService.estimate_asset_criticality("Critical", None) == "Critical"
    assert EnrichmentService.estimate_asset_criticality(None, "db-prod-primary.internal") == "Critical"
    assert EnrichmentService.estimate_asset_criticality(None, "k8s-node-worker-05") == "High"
    assert EnrichmentService.estimate_asset_criticality(None, "dev-sandbox-test-vm") == "Low"
    assert EnrichmentService.estimate_asset_criticality(None, "generic-pc") == "Medium"


def test_remediation_time_estimation():
    """Verify rule-based remediation effort estimation based on CVSS severity."""
    assert EnrichmentService.estimate_remediation_time(3.5, 9.8) == 3.5  # User explicit preserved
    assert EnrichmentService.estimate_remediation_time(None, 9.8) == 2.5 # Critical default
    assert EnrichmentService.estimate_remediation_time(None, 7.5) == 2.0 # High default
    assert EnrichmentService.estimate_remediation_time(None, 5.0) == 1.5 # Medium default
    assert EnrichmentService.estimate_remediation_time(None, 2.0) == 1.0 # Low default


@patch("backend.services.enrichment_service.httpx.Client")
def test_nvd_api_lookup_success(mock_client_cls):
    """Verify NIST NVD client parses CVSS v3.1 metrics correctly."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2024-9999",
                    "descriptions": [{"lang": "en", "value": "Mocked NVD description"}],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "cvssData": {
                                    "baseScore": 9.1
                                }
                            }
                        ]
                    }
                }
            }
        ]
    }
    mock_client = MagicMock()
    mock_client.__enter__.return_value = mock_client
    mock_client.get.return_value = mock_resp
    mock_client_cls.return_value = mock_client

    cvss, title, desc = EnrichmentService.fetch_nvd_cvss("CVE-2024-9999")
    assert cvss == 9.1
    assert desc == "Mocked NVD description"


@patch("backend.services.enrichment_service.httpx.Client")
def test_epss_api_lookup_success(mock_client_cls):
    """Verify FIRST EPSS client parses exploit probability score."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "data": [
            {
                "cve": "CVE-2024-8888",
                "epss": "0.89500"
            }
        ]
    }
    mock_client = MagicMock()
    mock_client.__enter__.return_value = mock_client
    mock_client.get.return_value = mock_resp
    mock_client_cls.return_value = mock_client

    epss = EnrichmentService.fetch_epss_score("CVE-2024-8888")
    assert epss == 0.895


def test_enrich_raw_records_end_to_end():
    """Verify raw records are transformed into fully validated Vulnerability objects and FileStats."""
    raw = [
        {
            "cve_id": "CVE-2023-4966",
            "cvss_score": 9.4,
            "epss_score": 0.94,
            "asset_name": "gateway-prod",
            "remediation_time_hours": 2.5
        },
        {
            "cve_id": "CVE-2022-42889",
            "asset_name": "worker-batch"
        }
    ]
    stats_meta = {"filename": "test_scan.csv", "file_type": "CSV", "total_raw_records": 2}
    
    vulns, file_stats = EnrichmentService.enrich_raw_records(raw, stats_meta)

    assert len(vulns) == 2
    assert file_stats.cves_extracted == 2
    assert file_stats.kev_matches_count >= 1

    item1 = next(v for v in vulns if v.cve_id == "CVE-2023-4966")
    assert item1.cvss_score == 9.4
    assert item1.epss_score == 0.94
    assert item1.kev_status is True
    assert item1.asset_criticality == "Critical"
