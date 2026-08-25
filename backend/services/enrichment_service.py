# backend/services/enrichment_service.py
"""
Threat Intelligence & Vulnerability Enrichment Service (Member 3 / Ingestion).
Executes backend-side queries to NIST NVD (CVSS scores), FIRST EPSS (exploit probabilities),
and CISA KEV (Known Exploited Vulnerabilities catalog) with caching, timeouts, and safe fallbacks.
"""

import os
import re
import json
import httpx
from pathlib import Path
from typing import List, Dict, Any, Tuple, Optional, Set
from backend.models.schemas import Vulnerability, FileStats

LOCAL_KEV_PATH = Path(__file__).resolve().parent.parent.parent / "data" / "cisa_kev.json"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_API_URL = "https://api.first.org/data/v1/epss"
CISA_KEV_FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

DEFAULT_TIMEOUT_SEC = 5.0

# In-memory caches to respect rate limits and speed up execution
_NVD_CACHE: Dict[str, Dict[str, Any]] = {}
_EPSS_CACHE: Dict[str, float] = {}
_KEV_CATALOG: Set[str] = set()
_KEV_LOADED: bool = False


class EnrichmentService:
    """
    Orchestrates threat intelligence enrichment for raw CVE records.
    """

    @classmethod
    def load_kev_catalog(cls) -> Set[str]:
        """
        Loads the CISA KEV catalog into memory. Tries live official feed first with timeout,
        then falls back to local data/cisa_kev.json snapshot.
        """
        global _KEV_CATALOG, _KEV_LOADED
        if _KEV_LOADED and len(_KEV_CATALOG) > 0:
            return _KEV_CATALOG

        # 1. Try local bundled cache first for instant speed and offline resilience
        if os.path.exists(LOCAL_KEV_PATH):
            try:
                with open(LOCAL_KEV_PATH, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    vulns = data.get("vulnerabilities", [])
                    for v in vulns:
                        cve_id = v.get("cveID") or v.get("cve_id")
                        if cve_id:
                            _KEV_CATALOG.add(cve_id.strip().upper())
            except Exception as e:
                print(f"[EnrichmentService] Warning loading local KEV cache: {e}")

        # 2. Try fetching latest remote feed (non-blocking failure)
        try:
            with httpx.Client(timeout=DEFAULT_TIMEOUT_SEC) as client:
                res = client.get(CISA_KEV_FEED_URL)
                if res.status_code == 200:
                    remote_data = res.json()
                    remote_vulns = remote_data.get("vulnerabilities", [])
                    for v in remote_vulns:
                        cve_id = v.get("cveID")
                        if cve_id:
                            _KEV_CATALOG.add(cve_id.strip().upper())
                    print(f"[EnrichmentService] CISA KEV catalog refreshed: {len(_KEV_CATALOG)} entries.")
        except Exception as e:
            print(f"[EnrichmentService] Using local CISA KEV catalog cache ({len(_KEV_CATALOG)} entries): {e}")

        _KEV_LOADED = True
        return _KEV_CATALOG

    @classmethod
    def is_kev_vulnerability(cls, cve_id: str) -> bool:
        """Determines in O(1) time if a CVE is on CISA's KEV catalog."""
        kev_set = cls.load_kev_catalog()
        return cve_id.strip().upper() in kev_set

    @classmethod
    def fetch_nvd_cvss(cls, cve_id: str) -> Tuple[Optional[float], Optional[str], Optional[str]]:
        """
        Queries official NIST NVD API 2.0 to retrieve CVSS score, title, and description.
        Returns (cvss_score, title, description).
        """
        cve_clean = cve_id.strip().upper()
        if cve_clean in _NVD_CACHE:
            cached = _NVD_CACHE[cve_clean]
            return cached.get("cvss"), cached.get("title"), cached.get("description")

        try:
            with httpx.Client(timeout=DEFAULT_TIMEOUT_SEC) as client:
                res = client.get(f"{NVD_API_URL}?cveId={cve_clean}")
                if res.status_code == 200:
                    data = res.json()
                    vulnerabilities = data.get("vulnerabilities", [])
                    if vulnerabilities:
                        cve_item = vulnerabilities[0].get("cve", {})
                        
                        # Extract description
                        descriptions = cve_item.get("descriptions", [])
                        desc_en = next((d.get("value") for d in descriptions if d.get("lang") == "en"), None)
                        
                        # Extract CVSS v3.1 -> v3.0 -> v2
                        metrics = cve_item.get("metrics", {})
                        cvss_score = None
                        
                        if "cvssMetricV31" in metrics and len(metrics["cvssMetricV31"]) > 0:
                            cvss_score = float(metrics["cvssMetricV31"][0]["cvssData"]["baseScore"])
                        elif "cvssMetricV30" in metrics and len(metrics["cvssMetricV30"]) > 0:
                            cvss_score = float(metrics["cvssMetricV30"][0]["cvssData"]["baseScore"])
                        elif "cvssMetricV2" in metrics and len(metrics["cvssMetricV2"]) > 0:
                            cvss_score = float(metrics["cvssMetricV2"][0]["cvssData"]["baseScore"])

                        _NVD_CACHE[cve_clean] = {
                            "cvss": cvss_score,
                            "title": None,
                            "description": desc_en,
                        }
                        return cvss_score, None, desc_en
        except Exception as e:
            print(f"[EnrichmentService] NVD API lookup error for {cve_clean}: {e}")

        return None, None, None

    @classmethod
    def fetch_epss_score(cls, cve_id: str) -> Optional[float]:
        """
        Queries official FIRST EPSS API to retrieve exploit probability score (0.0 to 1.0).
        """
        cve_clean = cve_id.strip().upper()
        if cve_clean in _EPSS_CACHE:
            return _EPSS_CACHE[cve_clean]

        try:
            with httpx.Client(timeout=DEFAULT_TIMEOUT_SEC) as client:
                res = client.get(f"{EPSS_API_URL}?cve={cve_clean}")
                if res.status_code == 200:
                    data = res.json()
                    results = data.get("data", [])
                    if results:
                        epss_val = float(results[0].get("epss", 0.0))
                        _EPSS_CACHE[cve_clean] = epss_val
                        return epss_val
        except Exception as e:
            print(f"[EnrichmentService] EPSS API lookup error for {cve_clean}: {e}")

        return None

    @classmethod
    def estimate_asset_criticality(cls, raw_crit: Optional[str], asset_name: Optional[str]) -> str:
        """
        Rule-based asset criticality normalizer/estimator with token matching.
        """
        if raw_crit:
            val = raw_crit.strip().capitalize()
            if val in ("Critical", "High", "Medium", "Low"):
                return val
            if "crit" in val.lower():
                return "Critical"
            if "high" in val.lower():
                return "High"
            if "low" in val.lower():
                return "Low"

        # Token-based inference from asset/host name
        if asset_name:
            name_lower = asset_name.lower()
            tokens = set(re.split(r"[-._ /:]+", name_lower))
            
            if any(k in tokens for k in ("prod", "gw", "gateway", "bastion", "auth", "db", "database", "vault", "payment", "dc", "master", "primary")):
                return "Critical"
            if any(k in tokens for k in ("node", "k8s", "worker", "corp", "server", "app", "api", "internal")):
                return "High"
            if any(k in tokens for k in ("dev", "test", "stage", "staging", "sandbox", "client")):
                return "Low"

        return "Medium"

    @classmethod
    def estimate_remediation_time(cls, raw_hours: Optional[float], cvss_score: float) -> float:
        """
        Rule-based remediation effort estimator (hours) if not provided in scanner report.
        """
        if raw_hours is not None and raw_hours > 0:
            return round(float(raw_hours), 1)

        # Baseline heuristic based on severity and complexity
        if cvss_score >= 9.0:
            return 2.5
        elif cvss_score >= 7.0:
            return 2.0
        elif cvss_score >= 4.0:
            return 1.5
        else:
            return 1.0

    @classmethod
    def enrich_raw_records(
        cls,
        raw_records: List[Dict[str, Any]],
        stats_meta: Dict[str, Any]
    ) -> Tuple[List[Vulnerability], FileStats]:
        """
        Enriches a list of parsed raw records using NVD, EPSS, KEV, and rule-based fallbacks.

        Returns:
            Tuple of:
              - Enriched list of Vulnerability models
              - FileStats instance with metrics
        """
        enriched_list: List[Vulnerability] = []
        nvd_count = 0
        epss_count = 0
        kev_count = 0
        fallback_count = 0

        # Preload KEV catalog
        cls.load_kev_catalog()

        for rec in raw_records:
            cve_id = rec.get("cve_id", "").strip().upper()
            if not cve_id:
                continue

            # 1. KEV check (instant local lookup)
            is_kev_file = rec.get("kev_status")
            is_kev = is_kev_file if is_kev_file is not None else cls.is_kev_vulnerability(cve_id)
            if is_kev:
                kev_count += 1

            # 2. CVSS score
            cvss_score = rec.get("cvss_score")
            nvd_title = None
            nvd_desc = None
            nvd_fetched = False
            if cvss_score is None:
                nvd_score, nvd_title, nvd_desc = cls.fetch_nvd_cvss(cve_id)
                if nvd_score is not None:
                    cvss_score = nvd_score
                    nvd_count += 1
                    nvd_fetched = True
                else:
                    cvss_score = 5.0  # Safe default Medium
                    fallback_count += 1
            else:
                nvd_count += 1

            # 3. EPSS score
            epss_score = rec.get("epss_score")
            epss_fetched = False
            if epss_score is None:
                epss_val = cls.fetch_epss_score(cve_id)
                if epss_val is not None:
                    epss_score = epss_val
                    epss_count += 1
                    epss_fetched = True
                else:
                    epss_score = 0.01  # Safe default baseline
                    fallback_count += 1
            else:
                epss_count += 1

            # 4. Title & Description
            title = rec.get("title") or nvd_title or f"Vulnerability {cve_id}"
            description = rec.get("description") or nvd_desc or f"Security flaw identified under {cve_id}."

            # 5. Asset Criticality & Remediation Time
            asset_name = rec.get("asset_name")
            asset_criticality = cls.estimate_asset_criticality(rec.get("asset_criticality"), asset_name)
            remediation_time_hours = cls.estimate_remediation_time(rec.get("remediation_time_hours"), cvss_score)

            # 6. Quality Status
            if rec.get("cvss_score") is not None and rec.get("epss_score") is not None:
                status = "FULL"
            elif nvd_fetched and epss_fetched:
                status = "FULL"
            elif nvd_fetched or epss_fetched:
                status = "PARTIAL"
            else:
                status = "FALLBACK"

            vuln_obj = Vulnerability(
                cve_id=cve_id,
                title=title,
                description=description,
                cvss_score=min(10.0, max(0.0, float(cvss_score))),
                epss_score=min(1.0, max(0.0, float(epss_score))),
                kev_status=bool(is_kev),
                remediation_time_hours=max(0.1, float(remediation_time_hours)),
                asset_criticality=asset_criticality,
                asset_name=asset_name,
                enrichment_status=status
            )
            enriched_list.append(vuln_obj)

        file_stats = FileStats(
            filename=stats_meta.get("filename", "uploaded_file"),
            file_type=stats_meta.get("file_type", "UNKNOWN"),
            total_raw_records=stats_meta.get("total_raw_records", len(raw_records)),
            cves_extracted=len(enriched_list),
            nvd_enriched_count=nvd_count,
            epss_enriched_count=epss_count,
            kev_matches_count=kev_count,
            fallback_count=fallback_count
        )

        return enriched_list, file_stats
