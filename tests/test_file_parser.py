# tests/test_file_parser.py
"""
Unit Tests for Vulnerability File Parser Service.
Validates CSV and JSON parsing, header normalization, regex CVE extraction,
Trivy format support, deduplication, and resilience against malformed inputs.
"""

import json
import pytest
from backend.services.file_parser_service import FileParserService


def test_parse_nessus_csv():
    """Verify parsing a structured Nessus-style CSV."""
    csv_data = b"""Plugin ID,CVE,CVSS v3.0 Base Score,Risk,Host,Name,Description
1001,CVE-2023-4966,9.4,Critical,app-srv-01,Citrix Bleed,Session hijacking in ADC
1002,CVE-2021-44228,10.0,Critical,db-srv-02,Log4Shell,RCE in Log4j
"""
    records, stats = FileParserService.parse_file(csv_data, "scan_report.csv")
    assert stats["file_type"] == "CSV"
    assert stats["total_raw_records"] == 2
    assert stats["cves_extracted"] == 2

    cves = [r["cve_id"] for r in records]
    assert "CVE-2023-4966" in cves
    assert "CVE-2021-44228" in cves

    item = next(r for r in records if r["cve_id"] == "CVE-2023-4966")
    assert item["cvss_score"] == 9.4
    assert item["asset_name"] == "app-srv-01"
    assert item["asset_criticality"] == "Critical"


def test_parse_csv_with_regex_fallback():
    """Verify regex extraction when CVE identifier is buried in free text column."""
    csv_data = b"""Issue Description,Severity,System
Critical vulnerability CVE-2024-3094 found in upstream package,High,bastion-host
Another bug CVE-2023-22515 privilege escalation,Critical,confluence-prod
"""
    records, stats = FileParserService.parse_file(csv_data, "custom_audit.csv")
    assert stats["cves_extracted"] == 2
    cves = [r["cve_id"] for r in records]
    assert "CVE-2024-3094" in cves
    assert "CVE-2023-22515" in cves


def test_parse_trivy_json():
    """Verify parsing Trivy container scanner JSON format."""
    trivy_payload = {
        "SchemaVersion": 2,
        "Results": [
            {
                "Target": "frontend:v1.0",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2023-34362",
                        "PkgName": "moveit",
                        "Title": "SQL Injection",
                        "Severity": "CRITICAL"
                    },
                    {
                        "VulnerabilityID": "CVE-2024-1709",
                        "PkgName": "screenconnect",
                        "Title": "Auth Bypass",
                        "Severity": "CRITICAL"
                    }
                ]
            }
        ]
    }
    json_bytes = json.dumps(trivy_payload).encode("utf-8")
    records, stats = FileParserService.parse_file(json_bytes, "trivy.json")

    assert stats["file_type"] == "JSON"
    assert stats["cves_extracted"] == 2
    cves = [r["cve_id"] for r in records]
    assert "CVE-2023-34362" in cves
    assert "CVE-2024-1709" in cves
    assert records[0]["asset_name"] == "frontend:v1.0"


def test_parse_generic_json_array():
    """Verify parsing a generic JSON list of vulnerabilities."""
    raw_array = [
        {"cve_id": "CVE-2023-4863", "cvss_score": 8.8, "effort": 1.5},
        {"cve_id": "CVE-2022-42889", "cvss_score": 9.8, "effort": 5.0}
    ]
    json_bytes = json.dumps(raw_array).encode("utf-8")
    records, stats = FileParserService.parse_file(json_bytes, "scanner.json")

    assert stats["cves_extracted"] == 2
    assert records[0]["cve_id"] == "CVE-2023-4863"
    assert records[0]["cvss_score"] == 8.8


def test_parse_deduplication_and_asset_aggregation():
    """Verify deduplication when the same CVE appears across multiple assets."""
    csv_data = b"""CVE,Host,Severity
CVE-2021-44228,server-alpha,Critical
CVE-2021-44228,server-beta,Critical
CVE-2023-4966,server-alpha,High
"""
    records, stats = FileParserService.parse_file(csv_data, "network_audit.csv")
    assert stats["total_raw_records"] == 3
    assert stats["cves_extracted"] == 2

    log4j = next(r for r in records if r["cve_id"] == "CVE-2021-44228")
    assert "server-alpha" in log4j["asset_name"]
    assert "server-beta" in log4j["asset_name"]


def test_parse_malformed_empty_file():
    """Verify robust handling of corrupt or empty inputs without throwing exceptions."""
    records, stats = FileParserService.parse_file(b"", "empty.csv")
    assert stats["cves_extracted"] == 0
    assert len(records) == 0

    records_json, stats_json = FileParserService.parse_file(b"{invalid json", "bad.json")
    assert stats_json["cves_extracted"] == 0
    assert len(records_json) == 0
