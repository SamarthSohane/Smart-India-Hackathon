# backend/models/schemas.py
"""
Cyber-ROI Optimizer - Pydantic Data Models & API Schemas.
Defines schemas for vulnerabilities, optimization requests/responses,
baseline comparisons, and uploaded file statistics.
"""

from typing import List, Optional, Dict
from pydantic import BaseModel, Field, field_validator


class FileStats(BaseModel):
    """
    Metadata and threat intelligence enrichment statistics for uploaded files.
    """
    filename: Optional[str] = Field(None, description="Name of the uploaded vulnerability file")
    file_type: Optional[str] = Field(None, description="Detected format (CSV, JSON, TRIVY, NESSUS)")
    total_raw_records: int = Field(0, description="Total raw vulnerability records in file")
    cves_extracted: int = Field(0, description="Unique CVE identifiers identified and parsed")
    nvd_enriched_count: int = Field(0, description="CVEs enriched with live/cached NIST NVD CVSS scores")
    epss_enriched_count: int = Field(0, description="CVEs enriched with live/cached FIRST EPSS probabilities")
    kev_matches_count: int = Field(0, description="CVEs matched against active CISA KEV catalog")
    fallback_count: int = Field(0, description="CVEs utilizing safe rule-based defaults")


class Vulnerability(BaseModel):
    """
    Standard vulnerability record accepted and produced across all API endpoints and modules.
    """
    cve_id: str = Field(..., description="Unique CVE identifier (e.g., CVE-2023-4966)")
    title: Optional[str] = Field(None, description="Brief vulnerability title")
    description: Optional[str] = Field(None, description="Detailed description of vulnerability")
    cvss_score: float = Field(..., ge=0.0, le=10.0, description="CVSS base score (0.0 to 10.0)")
    epss_score: float = Field(..., ge=0.0, le=1.0, description="EPSS probability score (0.0 to 1.0)")
    kev_status: bool = Field(False, description="Whether the CVE is actively exploited in CISA's KEV catalog")
    remediation_time_hours: float = Field(..., gt=0.0, description="Estimated time in hours to remediate")
    asset_criticality: Optional[str] = Field("Medium", description="Asset criticality (Low, Medium, High, Critical)")
    asset_name: Optional[str] = Field(None, description="Associated host, IP, or container asset name")
    enrichment_status: Optional[str] = Field("FULL", description="Enrichment quality: FULL, PARTIAL, FALLBACK")
    
    # Calculated / Enriched fields
    risk_score: Optional[float] = Field(None, description="Calculated composite risk score")
    roi: Optional[float] = Field(None, description="Risk reduction per hour of effort (risk_score / remediation_time_hours)")
    explanation: Optional[str] = Field(None, description="Human-readable justification for prioritization")

    @field_validator("asset_criticality")
    @classmethod
    def validate_criticality(cls, v: Optional[str]) -> str:
        if not v:
            return "Medium"
        v_title = v.strip().capitalize()
        if v_title not in ["Critical", "High", "Medium", "Low"]:
            return "Medium"
        return v_title

    model_config = {
        "json_schema_extra": {
            "example": {
                "cve_id": "CVE-2023-4966",
                "title": "Citrix NetScaler ADC Information Disclosure (Citrix Bleed)",
                "description": "Sensitive information disclosure vulnerability in NetScaler ADC.",
                "cvss_score": 9.4,
                "epss_score": 0.94,
                "kev_status": True,
                "remediation_time_hours": 2.5,
                "asset_criticality": "Critical",
                "asset_name": "gw-prod.corp.local",
                "enrichment_status": "FULL",
                "risk_score": 35.54,
                "roi": 14.22,
                "explanation": "Risk Score 35.54 [CVSS: 9.4, EPSS: 94.0%, actively exploited in the wild (CISA KEV), Asset: Critical]. Remediation: 2.5h -> High ROI (14.22 risk/hr)."
            }
        }
    }


class OptimizeRequest(BaseModel):
    """
    Request payload for the POST /optimize endpoint.
    """
    time_budget_hours: float = Field(..., ge=0.0, description="Total available remediation time in hours (must be >= 0)")
    vulnerabilities: Optional[List[Vulnerability]] = Field(
        None,
        description="Optional custom list of vulnerabilities to optimize. If omitted or empty, backend uses default dataset."
    )


class BaselineRequest(BaseModel):
    """
    Request payload for the POST /baseline endpoint.
    """
    time_budget_hours: float = Field(..., ge=0.0, description="Total available remediation time in hours (must be >= 0)")
    vulnerabilities: Optional[List[Vulnerability]] = Field(
        None,
        description="Optional custom list of vulnerabilities for baseline comparison. If omitted or empty, backend uses default dataset."
    )


class BaselineComparison(BaseModel):
    """
    Comparative metrics contrasting optimization engine results with the severity-first baseline.
    """
    baseline_name: str = Field("CVSS Severity-First", description="Name of the baseline strategy")
    baseline_risk_reduced: float = Field(..., description="Total risk reduced under baseline strategy")
    baseline_time_consumed_hours: float = Field(..., description="Hours spent under baseline strategy")
    baseline_selected_count: int = Field(..., description="Count of items remediated in baseline")
    optimizer_selected_count: int = Field(..., description="Count of items remediated in optimizer")
    risk_improvement_percentage: float = Field(..., description="Percentage improvement in risk reduction vs baseline")


class OptimizeResponse(BaseModel):
    """
    Response schema for POST /optimize and POST /upload-and-optimize endpoints.
    Matches exact JSON keys required by frontend client.
    """
    selected_vulnerabilities: List[Vulnerability] = Field(..., description="Vulnerabilities selected for remediation")
    skipped_vulnerabilities: List[Vulnerability] = Field(..., description="Vulnerabilities skipped due to budget constraints")
    total_risk_reduced: float = Field(..., description="Sum of risk scores for all selected vulnerabilities")
    time_consumed_hours: float = Field(..., description="Total hours consumed by selected vulnerabilities")
    time_remaining_hours: float = Field(..., description="Remaining time budget buffer")
    total_budget_hours: float = Field(..., description="Total time budget provided in request")
    explanations: Dict[str, str] = Field(default_factory=dict, description="Decision explanation mapping for each CVE")
    baseline_comparison: Optional[BaselineComparison] = Field(None, description="Comparative benchmark against baseline")
    file_stats: Optional[FileStats] = Field(None, description="File ingestion and enrichment statistics if generated from an upload")


class BaselineResponse(BaseModel):
    """
    Response schema for POST /baseline endpoint.
    """
    selected_vulnerabilities: List[Vulnerability] = Field(..., description="Vulnerabilities selected by baseline strategy")
    skipped_vulnerabilities: List[Vulnerability] = Field(..., description="Vulnerabilities skipped by baseline strategy")
    total_risk_reduced: float = Field(..., description="Total risk reduced by baseline")
    time_consumed_hours: float = Field(..., description="Total hours consumed by baseline")
    time_remaining_hours: float = Field(..., description="Remaining time budget buffer")
    total_budget_hours: float = Field(..., description="Total time budget provided in request")
    baseline_name: str = Field("CVSS Severity-First", description="Name of baseline strategy")


class VulnerabilitiesListResponse(BaseModel):
    """
    Response schema for GET /vulnerabilities endpoint.
    """
    count: int = Field(..., description="Total number of vulnerability records")
    vulnerabilities: List[Vulnerability] = Field(..., description="List of loaded vulnerabilities")
    file_stats: Optional[FileStats] = Field(None, description="Metadata if loaded from file")
