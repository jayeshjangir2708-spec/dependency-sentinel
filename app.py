"""Dependency Sentinel: a local-first dependency inventory and risk dashboard."""
from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

from sentinel.analysis import analyze
from sentinel.parsers import detect_and_parse
from sentinel.reports import csv_report, cyclonedx, json_report

st.set_page_config(page_title="Dependency Sentinel", page_icon="🛡️", layout="wide")
st.markdown("""
<style>
.block-container {padding-top: 1.5rem; max-width: 1440px}
[data-testid="stMetric"] {background:#111827;border:1px solid #263244;padding:16px;border-radius:12px}
.hero {padding:26px 30px;border-radius:16px;background:linear-gradient(120deg,#101827,#172c3b);border:1px solid #263b4a;margin-bottom:20px}
.hero h1 {margin:0;color:#f2f7fb}.hero p {color:#a9bdca;margin:8px 0 0}
</style>
""", unsafe_allow_html=True)

st.markdown('<div class="hero"><h1>🛡️ Dependency Sentinel</h1><p>Map your open-source dependencies, inspect supply-chain risk, and export a CycloneDX SBOM.</p></div>', unsafe_allow_html=True)

with st.sidebar:
    st.header("Scan settings")
    project = st.text_input("Project name", "My Project")
    use_osv = st.toggle("Query OSV.dev advisories", value=True, help="Sends package names and versions to the public OSV API. No manifest contents are uploaded.")
    st.caption("Manifest parsing is local. OSV lookups require internet access. Uploaded scripts are never executed.")
    st.divider()
    st.markdown("**Supported manifests**\n\n`requirements.txt` · `package.json` · `pom.xml`")

uploaded = st.file_uploader("Upload one dependency manifest", type=["txt", "json", "xml"], accept_multiple_files=False, help="Maximum 2 MB. Use requirements.txt, package.json, or pom.xml.")
if not uploaded:
    st.info("Upload a manifest to begin. Try one of the ready-to-scan files in `sample_projects/`.")
    st.markdown("**Workflow**  \nManifest → normalized inventory → dependency graph → OSV and licence review → remediation priorities → SBOM and reports")
    st.stop()
if uploaded.size > 2 * 1024 * 1024:
    st.error("File exceeds the 2 MB upload limit.")
    st.stop()

try:
    raw = uploaded.getvalue().decode("utf-8-sig")
    ecosystem, components, warnings = detect_and_parse(uploaded.name, raw)
except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
    st.error(f"Could not parse this manifest: {exc}")
    st.stop()

if not components:
    st.warning("No dependencies were found in this manifest.")
    st.stop()

with st.spinner("Checking advisory data and preparing inventory…"):
    result = analyze(project.strip() or "Project", ecosystem, components, query_osv=use_osv)
components = result["components"]
vulns = result["vulnerabilities"]
warnings.extend(result["warnings"])

for warning in warnings:
    st.warning(warning)

st.caption(f"**{project}** · {ecosystem} · {len(components)} declared dependencies · advisory source: OSV.dev" if use_osv else f"**{project}** · {ecosystem} · {len(components)} declared dependencies · advisory checks disabled")
vuln_components = {v["purl"] for v in vulns}
critical = sum(v["severity"] == "Critical" for v in vulns)
unknown = sum(c["license"] == "Unknown" for c in components)
fixes = sum(bool(v["fixed_version"]) for v in vulns)
m = st.columns(5)
m[0].metric("Dependencies", len(components))
m[1].metric("Vulnerable packages", len(vuln_components))
m[2].metric("Critical findings", critical)
m[3].metric("Fix versions known", fixes)
m[4].metric("Unknown licences", unknown)

tab_overview, tab_deps, tab_vulns, tab_licenses, tab_exports = st.tabs(["Overview", "Dependencies", "Vulnerabilities", "Licences", "Exports"])
with tab_overview:
    left, right = st.columns(2)
    with left:
        counts = pd.DataFrame({"Severity": ["Critical", "High", "Medium", "Low", "Unknown"], "Findings": [sum(v["severity"] == s for v in vulns) for s in ["Critical", "High", "Medium", "Low", "Unknown"]]})
        st.plotly_chart(px.bar(counts, x="Severity", y="Findings", color="Severity", color_discrete_map={"Critical":"#dc2626","High":"#ea580c","Medium":"#d97706","Low":"#2563eb","Unknown":"#64748b"}, title="Vulnerability severity"), use_container_width=True)
    with right:
        by_type = pd.DataFrame({"Type": ["Direct", "Transitive"], "Packages": [sum(c["dependency_type"] == "direct" for c in components), sum(c["dependency_type"] == "transitive" for c in components)]})
        st.plotly_chart(px.pie(by_type, names="Type", values="Packages", hole=.55, title="Dependency inventory"), use_container_width=True)
    st.subheader("Dependency relationship map")
    st.caption("This manifest-only MVP has no lockfile or package-manager tree input, so relationships are shown as declared roots. Add native resolver output in a future extension for verified transitive edges.")
    nodes = []
    for i, component in enumerate(components[:40]):
        label = (component["name"] + "\\n" + component["version"]).replace('"', "'")
        nodes.append(f'n{i} [label="{label}"]; root -> n{i};')
    root_label = (project.strip() or "Project").replace('"', "'")
    st.graphviz_chart('digraph { rankdir=LR; node [shape=box, style=rounded, color="#4b6475", fontcolor="#e5edf3"]; graph [bgcolor="transparent"]; root [label="' + root_label + '", color="#22c55e"]; ' + " ".join(nodes) + "}")
with tab_deps:
    st.dataframe(pd.DataFrame(components)[["name", "version", "dependency_type", "license", "purl"]], use_container_width=True, hide_index=True)
with tab_vulns:
    if vulns:
        st.dataframe(pd.DataFrame(vulns)[["severity", "package", "version", "id", "summary", "fixed_version", "priority", "url"]], use_container_width=True, hide_index=True, column_config={"url": st.column_config.LinkColumn("Advisory")})
    else:
        st.success("No matching OSV advisories were returned for the scanned versions." if use_osv else "Advisory checks are disabled. Turn them on in Scan settings to query OSV.dev.")
with tab_licenses:
    st.caption("Licence values are extracted only when explicitly declared in the manifest; absent metadata is marked Unknown for review. A name-only match is not a legal compatibility conclusion.")
    st.dataframe(pd.DataFrame(components)[["name", "version", "license", "license_review"]], use_container_width=True, hide_index=True)
with tab_exports:
    report = json_report(project, ecosystem, components, vulns, warnings)
    sbom = cyclonedx(project, ecosystem, components, vulns)
    st.download_button("Download CycloneDX SBOM", sbom, file_name="sbom.cyclonedx.json", mime="application/json", type="primary")
    c1, c2 = st.columns(2)
    c1.download_button("Download JSON report", report, file_name="dependency-report.json", mime="application/json")
    c2.download_button("Download CSV inventory", csv_report(components, vulns), file_name="dependency-inventory.csv", mime="text/csv")
    st.caption("Exports use CycloneDX JSON 1.5 and include package URLs, declared dependency metadata, and advisory references returned by OSV.")
