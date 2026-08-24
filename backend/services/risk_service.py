# backend/services/risk_service.py
"""
Data and Risk Modeling Service (Member 3).
Responsible for vulnerability dataset ingestion, validation, composite risk score computation,
ROI calculation, and explainability annotations.
"""

import json
import os
from pathlib import Path
from typing import List, Dict, Any, Optional
from backend.models.schemas import Vulnerability

DATA_FILE_PATH = Path(__file__).resolve().parent.parent.parent / "data" / "vulnerabilities.json"

# Asset Criticality Weight Multipliers
CRITICALITY_MULTIPLIERS: Dict[str, float] = {
    "Critical": 1.30,
    "High": 1.15,
    "Medium": 1.00,
    "Low": 0.85,
}

# CISA KEV Exploitation Multiplier
KEV_EXPLOIT_MULTIPLIER: float = 1.50


def load_default_vulnerabilities() -> List[Vulnerability]:
    """
    Ingest and parse vulnerabilities from data/vulnerabilities.json,
    enriching them with composite risk scores, ROI, and explainability notes.
    """
    if not os.path.exists(DATA_FILE_PATH):
        return []

    try:
        with open(DATA_FILE_PATH, "r", encoding="utf-8") as f:
            raw_data = json.load(f)

        vulnerabilities = [Vulnerability(**item) for item in raw_data]
        return enrich_vulnerabilities(vulnerabilities)
    except Exception as e:
        print(f"[RiskService] Error loading default dataset: {e}")
        return []


def calculate_risk_score(v: Vulnerability) -> float:
    """
    Computes composite cybersecurity risk score combining:
    - CVSS Base Severity (0.0 - 10.0)
    - EPSS Probability of Exploit (0.0 - 1.0)
    - CISA KEV In-the-Wild Exploitation Multiplier (1.5x active vs 1.0x inactive)
    - Asset Criticality Weight (Critical: 1.3x, High: 1.15x, Medium: 1.0x, Low: 0.85x)

    Mathematical Formulation:
      Risk = CVSS * (1.0 + EPSS) * Multiplier_KEV * Multiplier_Criticality
    """
    cvss = float(v.cvss_score)
    epss = float(v.epss_score)
    
    crit_tier = v.asset_criticality if v.asset_criticality in CRITICALITY_MULTIPLIERS else "Medium"
    crit_mult = CRITICALITY_MULTIPLIERS[crit_tier]
    kev_mult = KEV_EXPLOIT_MULTIPLIER if v.kev_status else 1.00

    raw_risk = cvss * (1.0 + epss) * kev_mult * crit_mult
    return round(raw_risk, 2)


def generate_vulnerability_explanation(v: Vulnerability, risk_score: float, roi: float) -> str:
    """
    Generates a structured human-readable explainability rationale for why
    this vulnerability is valued at this risk and ROI level.
    """
    kev_text = "actively exploited in the wild (CISA KEV)" if v.kev_status else "no recorded KEV exploitation"
    crit_tier = v.asset_criticality or "Medium"
    
    if roi >= 15.0:
        roi_tier = "Ultra High ROI"
    elif roi >= 10.0:
        roi_tier = "High ROI"
    elif roi >= 5.0:
        roi_tier = "Moderate ROI"
    else:
        roi_tier = "Low ROI"

    return (
        f"Risk Score {risk_score:.2f} [CVSS: {v.cvss_score:.1f}, EPSS: {v.epss_score * 100:.1f}%, {kev_text}, "
        f"Asset: {crit_tier}]. Remediation: {v.remediation_time_hours:.1f}h -> {roi_tier} ({roi:.2f} risk/hr)."
    )


def enrich_vulnerabilities(vulnerabilities: List[Vulnerability]) -> List[Vulnerability]:
    """
    Enrich a list of vulnerabilities with calculated risk_score, ROI, and explainability annotations.
    """
    enriched: List[Vulnerability] = []
    for vuln in vulnerabilities:
        v_dict = vuln.model_dump()
        
        # Calculate risk score
        risk = calculate_risk_score(vuln)
        v_dict["risk_score"] = risk
        
        # Calculate ROI: risk reduction per remediation hour
        rem_hours = float(vuln.remediation_time_hours)
        roi = round(risk / rem_hours, 2) if rem_hours > 0 else risk
        v_dict["roi"] = roi
        
        # Explainability annotation
        v_dict["explanation"] = generate_vulnerability_explanation(vuln, risk, roi)
        
        enriched.append(Vulnerability(**v_dict))
    return enriched
