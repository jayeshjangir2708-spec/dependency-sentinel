# Dependency Sentinel

**A lightweight open-source dependency security dashboard for Python, JavaScript, and Java manifests.** Upload a dependency manifest to review declared packages, check exact versions against OSV advisories, inspect licence metadata, and export a CycloneDX SBOM.

> **Live demo:** [dependency-sentinel-24kejo8s685a6bfu9pr8hd.streamlit.app](https://dependency-sentinel-24kejo8s685a6bfu9pr8hd.streamlit.app/)

## What it does

- Parses `requirements.txt`, `package.json`, and `pom.xml`.
- Normalizes declared packages and creates Package URLs (PURLs).
- Queries [OSV.dev](https://osv.dev/) for advisories affecting exact pinned versions, then checks returned affected ranges and fixed versions.
- Summarizes severity, known fixes, and suggested remediation priority.
- Flags missing licence metadata for manual review.
- Displays inventory tables, risk metrics, charts, and a declared-dependency map.
- Exports CycloneDX 1.5 JSON, a JSON scan report, and a CSV inventory.
- Limits manifest uploads to 2 MB and never executes uploaded project code.

## Try the demo manifests

Choose one file from the `sample_projects/` directory and upload it in the app:

| Ecosystem | Demo manifest |
| --- | --- |
| Python / PyPI | `sample_projects/python_project/requirements.txt` |
| JavaScript / npm | `sample_projects/javascript_project/package.json` |
| Java / Maven | `sample_projects/java_project/pom.xml` |

The sample manifests include pinned versions intended to exercise advisory lookups. OSV data changes over time, so findings can differ between scans.

## Run locally

Requires Python 3.10 or newer.

### Windows PowerShell

```powershell
git clone https://github.com/jayeshjangir2708-spec/dependency-sentinel.git
cd dependency-sentinel
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
streamlit run app.py
```

Open the local address printed by Streamlit, usually `http://localhost:8501`.

### macOS / Linux

```bash
git clone https://github.com/jayeshjangir2708-spec/dependency-sentinel.git
cd dependency-sentinel
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
streamlit run app.py
```
## 📸 Dashboard Preview

![Dependency Sentinel overview](assets/screenshots/overview.png)

### Vulnerability Findings
![Vulnerability findings](assets/screenshots/vulnerabilities.png)

### Export Reports
![SBOM and report exports](assets/screenshots/exports.png)
## Deploy on Streamlit Community Cloud

This repository is configured for Streamlit Community Cloud:

1. Sign in at [share.streamlit.io](https://share.streamlit.io/) with GitHub.
2. Create an app using this repository and the `main` branch.
3. Set the app file to `app.py`, then deploy.

Community Cloud installs the Python packages listed in `requirements.txt`. When you push changes to GitHub, Streamlit can redeploy the app from the repository.

## How a scan works

```mermaid
flowchart LR
    A[Upload manifest] --> B[Parse locally]
    B --> C[Normalize packages and PURLs]
    C --> D[Query OSV for exact versions]
    D --> E[Match affected ranges]
    E --> F[Prioritize findings]
    C --> G[Review declared licence metadata]
    F --> H[Dashboard and reports]
    G --> H
    C --> H
```

Parsing happens in the app. If OSV checks are enabled, package names, ecosystems, and exact versions are sent to the public OSV API; the manifest itself is not uploaded to OSV. Disable OSV checks in the sidebar to scan without making those requests. Network outages or unavailable advisory data can make results incomplete.

## Project structure

```text
app.py                         Streamlit interface and dashboard
sentinel/parsers.py            Manifest parsing and normalization
sentinel/analysis.py           OSV requests, matching, and prioritization
sentinel/reports.py            CycloneDX, JSON, and CSV exports
sample_projects/               Demo manifests for all three ecosystems
requirements.txt               Python dependencies
```

## Current scope and limitations

- This version scans one manifest at a time. A manifest provides declared dependencies, but usually does not identify the complete resolved dependency tree. The current dependency map shows declared roots; it does **not** claim to resolve transitive dependencies.
- Exact pinned versions can be checked against OSV. Version ranges such as `>=2.0` are retained in the inventory but are not treated as installed versions for advisory matching.
- Licence information is marked when declared in the uploaded manifest. Missing information appears as **Unknown** and should be reviewed; the app does not infer legal compatibility.
- OSV is the advisory source in this version. Results depend on OSV availability and coverage and should not be treated as proof that a package is free of vulnerabilities.
- Native transitive resolution (pip/npm/Maven), lockfile ingestion, NVD enrichment, persistent database storage, and authentication are not implemented in this MVP.

## Technology

Python · Streamlit · Pandas · Plotly · OSV.dev · CycloneDX · Package URLs

## Contributing

Issues and pull requests are welcome. Useful next steps include lockfile support, isolated native package-manager resolution, richer licence metadata, additional tests, and expanded advisory enrichment.
