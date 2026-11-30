"""Portable JSON, CSV, and CycloneDX report serializers."""
import csv, io, json, uuid
from datetime import datetime, timezone

def json_report(project, ecosystem, components, vulnerabilities, warnings):
    return json.dumps({"project": project, "ecosystem": ecosystem, "generated_at": datetime.now(timezone.utc).isoformat(), "components": components, "vulnerabilities": vulnerabilities, "warnings": warnings}, indent=2)

def cyclonedx(project, ecosystem, components, vulnerabilities):
    bom_components = []
    for c in components:
        item = {"type":"library", "name":c["name"], "version":c["version"], "purl":c["purl"], "scope":"required" if c["dependency_type"] == "direct" else "optional"}
        if c["license"] != "Unknown": item["licenses"] = [{"license":{"name":c["license"]}}]
        bom_components.append(item)
    vulns = []
    for v in vulnerabilities:
        vulns.append({"id":v["id"], "source":{"name":"OSV", "url":v["url"]}, "references":[{"id":v["id"],"source":{"name":"OSV","url":v["url"]}}], "ratings":[{"severity":v["severity"].lower()}] if v["severity"] != "Unknown" else [], "description":v["summary"], "affects":[{"ref":v["purl"],"versions":[{"version":v["version"],"status":"affected"}]}]})
    doc = {"bomFormat":"CycloneDX", "specVersion":"1.5", "serialNumber":"urn:uuid:"+str(uuid.uuid4()), "version":1, "metadata":{"timestamp":datetime.now(timezone.utc).isoformat(),"component":{"type":"application","name":project,"version":"1.0.0"},"properties":[{"name":"dependency-sentinel:ecosystem","value":ecosystem}]}, "components":bom_components}
    if vulns: doc["vulnerabilities"] = vulns
    return json.dumps(doc, indent=2)

def csv_report(components, vulnerabilities):
    by_purl = {}
    for v in vulnerabilities: by_purl.setdefault(v["purl"], []).append(v)
    output = io.StringIO(newline="")
    fields = ["name","version","ecosystem","dependency_type","scope","license","license_review","purl","vulnerability_ids","severity","fixed_versions","priority"]
    writer = csv.DictWriter(output, fieldnames=fields); writer.writeheader()
    for c in components:
        matches = by_purl.get(c["purl"], [])
        writer.writerow({**c, "vulnerability_ids":"; ".join(v["id"] for v in matches), "severity":"; ".join(v["severity"] for v in matches), "fixed_versions":"; ".join(v["fixed_version"] for v in matches if v["fixed_version"]), "priority":"; ".join(v["priority"] for v in matches)})
    return output.getvalue()
