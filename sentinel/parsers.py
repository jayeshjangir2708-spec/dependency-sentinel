"""Strict, non-executing parsers for common dependency manifests."""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import PurePosixPath

from packaging.requirements import Requirement, InvalidRequirement

MAX_BYTES = 2 * 1024 * 1024

def _record(name: str, version: str, ecosystem: str, license_name: str = "Unknown", scope: str = "required") -> dict:
    clean = name.strip()
    normalized = clean.lower() if ecosystem == "PyPI" else clean
    purl_type = {"PyPI":"pypi", "npm":"npm", "Maven":"maven"}[ecosystem]
    purl_name = normalized.replace("@", "%40") if ecosystem == "npm" else normalized
    if ecosystem == "Maven":
        purl_name = normalized.replace(":", "/")
    ver = version.strip() or "unknown"
    return {"name": clean, "version": ver, "ecosystem": ecosystem, "dependency_type": "direct", "scope": scope, "license": license_name or "Unknown", "license_review": (license_name or "Unknown") == "Unknown", "purl": f"pkg:{purl_type}/{purl_name}@{ver}"}

def parse_requirements(text: str) -> list[dict]:
    result = []
    for line_no, original in enumerate(text.splitlines(), 1):
        line = original.strip()
        if not line or line.startswith(("#", "-")):
            continue
        line = line.split(" #", 1)[0].strip()
        try:
            req = Requirement(line)
        except InvalidRequirement as exc:
            raise ValueError(f"Invalid requirement on line {line_no}: {exc}") from exc
        pinned = next(iter(req.specifier), None)
        version = pinned.version if pinned and pinned.operator in ("==", "===") else str(req.specifier) or "unspecified"
        result.append(_record(req.name, version, "PyPI"))
    return result

def parse_package_json(text: str) -> list[dict]:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("package.json must contain a JSON object")
    result = []
    for key, scope in (("dependencies", "production"), ("devDependencies", "development"), ("optionalDependencies", "optional"), ("peerDependencies", "peer")):
        entries = data.get(key, {}) or {}
        if not isinstance(entries, dict):
            raise ValueError(f"{key} must be an object")
        for name, spec in entries.items():
            if not isinstance(spec, str):
                continue
            version = spec if re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][\w.-]+)?", spec) else spec
            result.append(_record(str(name), version, "npm", scope=scope))
    return result

def parse_pom(text: str) -> list[dict]:
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValueError(f"Invalid pom.xml: {exc}") from exc
    def local(tag: str) -> str:
        return tag.rsplit("}", 1)[-1]
    def child(el, key):
        return next((x.text.strip() for x in el if local(x.tag) == key and x.text and x.text.strip()), "")
    properties = {}
    props = next((x for x in root if local(x.tag) == "properties"), None)
    if props is not None:
        properties = {local(x.tag): (x.text or "").strip() for x in props}
    def resolve(value):
        for _ in range(5):
            value = re.sub(r"\$\{([^}]+)\}", lambda m: properties.get(m.group(1), m.group(0)), value)
        return value
    result = []
    for dep in root.iter():
        if local(dep.tag) != "dependency":
            continue
        group, artifact = child(dep, "groupId"), child(dep, "artifactId")
        if not group or not artifact:
            continue
        version = resolve(child(dep, "version")) or "managed/unspecified"
        scope = child(dep, "scope") or "compile"
        result.append(_record(f"{group}:{artifact}", version, "Maven", scope=scope))
    return result

def detect_and_parse(filename: str, text: str):
    if len(text.encode("utf-8")) > MAX_BYTES:
        raise ValueError("Manifest exceeds the 2 MB size limit")
    name = PurePosixPath(filename.replace("\\", "/")).name.lower()
    if name == "requirements.txt": return "PyPI", parse_requirements(text), []
    if name == "package.json": return "npm", parse_package_json(text), []
    if name == "pom.xml": return "Maven", parse_pom(text), []
    raise ValueError("Unsupported filename. Name the file requirements.txt, package.json, or pom.xml.")
