# backend/services/file_parser_service.py
"""
File Parser Service for Vulnerability Reports (Member 3 / Ingestion).
Supports CSV (Nessus, Qualys, generic security scanners) and JSON (Trivy, Grype, custom exports)
with regex extraction, column normalization, deduplication, and error resilience.
"""

import io
import csv
import json
import re
from typing import List, Dict, Any, Tuple, Optional

CVE_REGEX = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


class FileParserService:
    """
    Parses and extracts raw vulnerability records from uploaded security report files.
    """

    @classmethod
    def parse_file(cls, content: bytes, filename: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """
        Parses raw bytes from CSV or JSON file into normalized raw vulnerability records.

        Returns:
            Tuple of:
              - List of raw vulnerability dictionaries
              - Stats dictionary (filename, file_type, total_raw_records, cves_extracted)
        """
        lower_name = filename.lower()
        
        # Decode file content safely with fallback encodings
        text_content = cls._decode_bytes(content)
        
        if lower_name.endswith(".json") or text_content.strip().startswith(("{", "[")):
            return cls._parse_json(text_content, filename)
        else:
            return cls._parse_csv(text_content, filename)

    @classmethod
    def _decode_bytes(cls, content: bytes) -> str:
        """Safely decodes byte array trying utf-8, utf-8-sig, and latin-1."""
        for encoding in ("utf-8-sig", "utf-8", "latin-1", "cp1252"):
            try:
                return content.decode(encoding)
            except UnicodeDecodeError:
                continue
        return content.decode("utf-8", errors="ignore")

    @classmethod
    def _parse_csv(cls, text: str, filename: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """Parses CSV scanner files with header normalization and fallback regex extraction."""
        reader = csv.DictReader(io.StringIO(text))
        if not reader.fieldnames:
            return [], {"filename": filename, "file_type": "CSV", "total_raw_records": 0, "cves_extracted": 0}

        # Normalize header keys to lowercase stripped strings
        field_map = cls._build_field_map(reader.fieldnames)

        raw_records: List[Dict[str, Any]] = []
        seen_cves: Dict[str, Dict[str, Any]] = {}
        total_rows = 0

        for row in reader:
            total_rows += 1
            if not row:
                continue

            extracted = cls._extract_csv_row(row, field_map)
            cve_id = extracted.get("cve_id")

            # Fallback: if no cve_id in mapped column, search all values via regex
            if not cve_id:
                row_str = " ".join(str(v) for v in row.values() if v)
                match = CVE_REGEX.search(row_str)
                if match:
                    cve_id = match.group(0).upper()
                    extracted["cve_id"] = cve_id

            if not cve_id:
                continue

            cve_id = cve_id.strip().upper()
            extracted["cve_id"] = cve_id

            # Merge or track unique CVE
            if cve_id not in seen_cves:
                seen_cves[cve_id] = extracted
            else:
                # Aggregate asset names if present
                existing_asset = seen_cves[cve_id].get("asset_name")
                new_asset = extracted.get("asset_name")
                if new_asset and existing_asset and new_asset not in existing_asset:
                    seen_cves[cve_id]["asset_name"] = f"{existing_asset}, {new_asset}"

        raw_records = list(seen_cves.values())
        stats = {
            "filename": filename,
            "file_type": "CSV",
            "total_raw_records": total_rows,
            "cves_extracted": len(raw_records),
        }
        return raw_records, stats

    @classmethod
    def _parse_json(cls, text: str, filename: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """Parses JSON scanner reports (Trivy, Grype, generic arrays/objects)."""
        try:
            data = json.loads(text)
        except Exception:
            return [], {"filename": filename, "file_type": "JSON", "total_raw_records": 0, "cves_extracted": 0}

        raw_items: List[Dict[str, Any]] = []

        # 1. Handle Trivy structure: { "Results": [ { "Vulnerabilities": [...] } ] }
        if isinstance(data, dict) and "Results" in data and isinstance(data["Results"], list):
            for res in data["Results"]:
                target = res.get("Target")
                if "Vulnerabilities" in res and isinstance(res["Vulnerabilities"], list):
                    for v in res["Vulnerabilities"]:
                        v_copy = dict(v)
                        if target and "asset_name" not in v_copy:
                            v_copy["asset_name"] = target
                        raw_items.append(v_copy)
        # 2. Handle generic array: [ {...}, {...} ]
        elif isinstance(data, list):
            raw_items = [item for item in data if isinstance(item, dict)]
        # 3. Handle object with wrapping list: { "vulnerabilities": [...] }
        elif isinstance(data, dict):
            for key in ("vulnerabilities", "findings", "results", "data", "items"):
                if key in data and isinstance(data[key], list):
                    raw_items = [item for item in data[key] if isinstance(item, dict)]
                    break

        seen_cves: Dict[str, Dict[str, Any]] = {}
        total_rows = len(raw_items)

        for item in raw_items:
            extracted = cls._extract_json_item(item)
            cve_id = extracted.get("cve_id")

            # Fallback regex if key not directly found
            if not cve_id:
                item_str = json.dumps(item)
                match = CVE_REGEX.search(item_str)
                if match:
                    cve_id = match.group(0).upper()
                    extracted["cve_id"] = cve_id

            if not cve_id:
                continue

            cve_id = cve_id.strip().upper()
            extracted["cve_id"] = cve_id

            if cve_id not in seen_cves:
                seen_cves[cve_id] = extracted
            else:
                existing_asset = seen_cves[cve_id].get("asset_name")
                new_asset = extracted.get("asset_name")
                if new_asset and existing_asset and new_asset not in existing_asset:
                    seen_cves[cve_id]["asset_name"] = f"{existing_asset}, {new_asset}"

        raw_records = list(seen_cves.values())
        stats = {
            "filename": filename,
            "file_type": "JSON",
            "total_raw_records": total_rows,
            "cves_extracted": len(raw_records),
        }
        return raw_records, stats

    @classmethod
    def _build_field_map(cls, fieldnames: List[str]) -> Dict[str, str]:
        """Maps diverse scanner column headers to canonical keys."""
        mapping = {}
        for fn in fieldnames:
            fn_clean = re.sub(r"[^a-zA-Z0-9]", "", fn.lower())
            
            if fn_clean in ("cve", "cveid", "cve_id", "vulnerabilityid", "vulnid", "cvenumber"):
                mapping[fn] = "cve_id"
            elif fn_clean in ("title", "name", "vulnerabilityname", "vulnname", "synopsis", "pluginname"):
                mapping[fn] = "title"
            elif fn_clean in ("description", "details", "summary"):
                mapping[fn] = "description"
            elif "cvss" in fn_clean or fn_clean in ("basescore", "score", "cvssscore"):
                mapping[fn] = "cvss_score"
            elif "epss" in fn_clean or fn_clean in ("exploitprobability", "epssscore"):
                mapping[fn] = "epss_score"
            elif "kev" in fn_clean or fn_clean in ("knownexploited", "inkev"):
                mapping[fn] = "kev_status"
            elif fn_clean in ("remediationtimehours", "remediationtime", "remediationhours", "effort", "fixtime", "hours"):
                mapping[fn] = "remediation_time_hours"
            elif fn_clean in ("assetcriticality", "criticality", "assetpriority", "priority", "risk", "risklevel", "severity"):
                mapping[fn] = "asset_criticality"
            elif fn_clean in ("host", "hostname", "asset", "assetname", "ip", "target", "resource"):
                mapping[fn] = "asset_name"
        return mapping

    @classmethod
    def _extract_csv_row(cls, row: Dict[str, Any], field_map: Dict[str, str]) -> Dict[str, Any]:
        """Extracts canonical fields from a single CSV row."""
        extracted: Dict[str, Any] = {}
        for raw_key, val in row.items():
            if not val or not raw_key:
                continue
            canonical = field_map.get(raw_key)
            if not canonical:
                continue

            val_str = str(val).strip()
            if canonical == "cve_id":
                match = CVE_REGEX.search(val_str)
                if match:
                    extracted["cve_id"] = match.group(0).upper()
                else:
                    extracted["cve_id"] = val_str
            elif canonical == "cvss_score":
                try:
                    extracted["cvss_score"] = float(val_str)
                except ValueError:
                    pass
            elif canonical == "epss_score":
                try:
                    extracted["epss_score"] = float(val_str)
                except ValueError:
                    pass
            elif canonical == "kev_status":
                extracted["kev_status"] = val_str.lower() in ("true", "1", "yes", "y")
            elif canonical == "remediation_time_hours":
                try:
                    extracted["remediation_time_hours"] = float(val_str)
                except ValueError:
                    pass
            elif canonical == "asset_criticality":
                extracted["asset_criticality"] = val_str
            elif canonical in ("title", "description", "asset_name"):
                extracted[canonical] = val_str
        return extracted

    @classmethod
    def _extract_json_item(cls, item: Dict[str, Any]) -> Dict[str, Any]:
        """Extracts canonical fields from a JSON dictionary."""
        extracted: Dict[str, Any] = {}
        
        # CVE extraction
        for k in ("cve_id", "cveID", "cve", "VulnerabilityID", "id", "CVE"):
            if k in item and item[k]:
                match = CVE_REGEX.search(str(item[k]))
                if match:
                    extracted["cve_id"] = match.group(0).upper()
                    break

        # Title & description
        for k in ("title", "Title", "name", "Name", "VulnerabilityName", "synopsis"):
            if k in item and item[k]:
                extracted["title"] = str(item[k]).strip()
                break

        for k in ("description", "Description", "details", "summary"):
            if k in item and item[k]:
                extracted["description"] = str(item[k]).strip()
                break

        # Scores if already present
        for k in ("cvss_score", "cvss", "CVSS", "Score", "BaseScore"):
            if k in item and item[k] is not None:
                try:
                    extracted["cvss_score"] = float(item[k])
                    break
                except ValueError:
                    pass

        for k in ("epss_score", "epss", "EPSS"):
            if k in item and item[k] is not None:
                try:
                    extracted["epss_score"] = float(item[k])
                    break
                except ValueError:
                    pass

        for k in ("kev_status", "kev", "KEV", "in_kev"):
            if k in item and item[k] is not None:
                extracted["kev_status"] = bool(item[k])
                break

        for k in ("remediation_time_hours", "remediation_time", "effort", "hours"):
            if k in item and item[k] is not None:
                try:
                    extracted["remediation_time_hours"] = float(item[k])
                    break
                except ValueError:
                    pass

        for k in ("asset_criticality", "criticality", "Severity", "severity", "priority"):
            if k in item and item[k]:
                extracted["asset_criticality"] = str(item[k]).strip()
                break

        for k in ("asset_name", "host", "target", "Target", "resource"):
            if k in item and item[k]:
                extracted["asset_name"] = str(item[k]).strip()
                break

        return extracted
