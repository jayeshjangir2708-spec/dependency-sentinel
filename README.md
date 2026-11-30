# Dependency Sentinel

A local-first Python and Streamlit project for reviewing open-source dependency manifests. Upload a `requirements.txt`, `package.json`, or `pom.xml` to create a normalized inventory, query OSV.dev advisories, inspect declared licence metadata, and export CycloneDX JSON, CSV, or JSON reports.

## Run locally

Python 3.10 or newer is recommended.

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
streamlit run app.py
```

Open the local URL printed by Streamlit, then upload one of the manifests in `sample_projects/`.

## Demo manifests

There are three ready-to-upload files:

- `sample_projects/python_project/requirements.txt`
- `sample_projects/javascript_project/package.json`
- `sample_projects/java_project/pom.xml`

Their old pinned versions are selected to make the demo likely to show advisory matches. Advisory data can change, and an OSV response is not guaranteed for every example. These are inventory fixtures; the app never installs packages or runs uploaded project code.

## Features

- Parses Python requirements, npm dependencies (including development, optional, and peer groups), and Maven dependencies, including namespace aware XML and simple Maven property substitution.
- Normalizes records and emits Package URLs.
- Queries OSV.dev by ecosystem, package name, and exact package version; filters returned advisories against affected version ranges and known fixed versions.
- Assigns remediation priorities from severity and fix information. Unknown or unscored severity is marked for review.
- Shows dependency and severity metrics, a declared dependency map, inventory and finding tables, and licence review flags.
- Exports CycloneDX 1.5 JSON, a JSON scan report, and a CSV inventory.
- Enforces a 2 MB upload limit and never executes uploaded scripts.

## Important scope notes

This is a demonstration MVP for one manifest at a time. Manifests alone do not contain a trustworthy resolved dependency tree, so the graph represents declared roots and records are marked direct. It does not install or resolve transitive dependencies. For reproducible transitive inventory, ingest lockfiles and native package manager output in a later phase (pip report/pipdeptree, npm lock/tree, Maven dependency tree) inside isolated, resource-limited environments.

Licence data is only marked when present in the manifest; most manifests omit it, so Unknown is common and requires review. The application does not fetch registry licence metadata or make legal compatibility conclusions. OSV access requires internet; if it is down or unavailable, the dashboard reports incomplete results. Version range declarations are retained but are not queried as though they were resolved versions. NVD enrichment, persistent database storage, authentication, multi-project workspaces, and PDF reporting are outside this MVP.

## Project layout

```text
app.py                  Streamlit user interface
sentinel/parsers.py     Manifest readers and normalization
sentinel/analysis.py    OSV querying, range matching, priority ranking
sentinel/reports.py     JSON, CSV, and CycloneDX export
sample_projects/        Python, JavaScript, and Java demo manifests
```

## Architecture

```mermaid
flowchart LR
  U[Manifest upload] --> P[Safe parsers]
  P --> N[Normalized components and PURLs]
  N --> G[Declared dependency map]
  N --> O[OSV advisory query]
  O --> M[Version range matching]
  M --> R[Risk priority]
  N --> L[Licence review]
  R --> D[Streamlit dashboard]
  L --> D
  N --> X[CycloneDX / JSON / CSV]
```
