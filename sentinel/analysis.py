"""Advisory querying, version matching, and remediation ranking."""
from __future__ import annotations
import time
import requests
from packaging.version import Version, InvalidVersion

OSV_QUERY = "https://api.osv.dev/v1/query"
SEVERITIES = {"CRITICAL": "Critical", "HIGH": "High", "MODERATE": "Medium", "MEDIUM": "Medium", "LOW": "Low"}

def _affected(advisory: dict, version: str) -> tuple[bool, str]:
    try:
        installed = Version(version)
    except InvalidVersion:
        return False, ""
    for affected in advisory.get("affected", []):
        for rng in affected.get("ranges", []):
            events = rng.get("events", [])
            introduced = None
            for event in events:
                if "introduced" in event:
                    introduced = event["introduced"]
                elif "fixed" in event:
                    fixed = event["fixed"]
                    try:
                        if (introduced in (None, "0") or installed >= Version(introduced)) and installed < Version(fixed):
                            return True, fixed
                    except InvalidVersion:
                        continue
                elif "last_affected" in event:
                    try:
                        if installed <= Version(event["last_affected"]): return True, ""
                    except InvalidVersion:
                        pass
        for item in affected.get("versions", []):
            try:
                if installed == Version(item): return True, ""
            except InvalidVersion:
                pass
    return False, ""

def _severity(adv: dict) -> str:
    for item in adv.get("severity", []):
        score = item.get("score", "")
        try:
            n = float(score)
            if n >= 9: return "Critical"
            if n >= 7: return "High"
            if n >= 4: return "Medium"
            return "Low"
        except (ValueError, TypeError):
            pass
    for item in adv.get("database_specific", {}).get("severity", "").split():
        if item.upper() in SEVERITIES: return SEVERITIES[item.upper()]
    for item in adv.get("ecosystem_specific", {}).get("severity", "").split():
        if item.upper() in SEVERITIES: return SEVERITIES[item.upper()]
    return "Unknown"

def _priority(severity: str, fixed: str, direct: bool) -> str:
    if severity == "Critical": return "P0 – Urgent"
    if severity == "High" and fixed: return "P1 – High"
    if severity in ("High", "Medium"): return "P2 – Medium"
    if severity == "Low": return "P3 – Low"
    return "Review"

def analyze(project: str, ecosystem: str, components: list[dict], query_osv: bool = True) -> dict:
    vulnerabilities, warnings = [], []
    if query_osv:
        session = requests.Session()
        for component in components:
            version = component["version"]
            if version == "unknown" or any(ch in version for ch in "<>=*^~|, "):
                continue
            try:
                response = session.post(OSV_QUERY, json={"package": {"name": component["name"], "ecosystem": ecosystem}, "version": version}, timeout=8)
                response.raise_for_status()
                advisories = response.json().get("vulns", [])
            except requests.RequestException:
                warnings.append("OSV could not be reached for every package; results may be incomplete. Check connectivity and rerun.")
                continue
            for adv in advisories:
                matched, fixed = _affected(adv, version)
                if not matched: continue
                sev = _severity(adv)
                ids = [adv.get("id", "Unknown")] + [a["id"] for a in adv.get("aliases", []) if isinstance(a, dict) and a.get("id")]
                vulnerabilities.append({"package": component["name"], "version": version, "purl": component["purl"], "id": adv.get("id", "Unknown"), "aliases": ids[1:], "severity": sev, "summary": adv.get("summary") or adv.get("details", "")[:240], "fixed_version": fixed, "priority": _priority(sev, fixed, component["dependency_type"] == "direct"), "url": f"https://osv.dev/vulnerability/{adv.get('id', '')}", "published": adv.get("published", "")})
    return {"components": components, "vulnerabilities": vulnerabilities, "warnings": list(dict.fromkeys(warnings))}
