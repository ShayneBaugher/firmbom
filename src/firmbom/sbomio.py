"""Read SBOM documents (firmbom's scan.json, CycloneDX JSON, SPDX 2.x JSON) into scan.json's component shape, so
the commands that take an SBOM (vulns, licenses, diff) work on any tool's output, not only firmbom's."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

_SPDX_PURPOSE = {"APPLICATION": "application", "LIBRARY": "library", "FRAMEWORK": "framework",
                 "OPERATING_SYSTEM": "operating-system", "FIRMWARE": "firmware", "DEVICE": "device",
                 "CONTAINER": "container", "FILE": "file", "SOURCE": "library", "ARCHIVE": "file",
                 "INSTALL": "application", "OTHER": "library"}
_NONE = ("NOASSERTION", "NONE", "")


def read(path: Path) -> dict[str, Any]:
    """{"format", "components", "dependencies" (ref -> refs), "title", "vulnerabilities" (CycloneDX only)}."""
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise ValueError(f"{path}: not an SBOM document")
    if doc.get("bomFormat") == "CycloneDX":
        return _cyclonedx(doc, path)
    if str(doc.get("spdxVersion", "")).startswith("SPDX-2"):
        return _spdx(doc, path)
    if "components" in doc:
        return {"format": "firmbom", "components": doc.get("components") or [],
                "dependencies": doc.get("dependencies") or {},
                "title": (doc.get("root") or {}).get("name") or "firmware", "vulnerabilities": [], "doc": doc}
    raise ValueError(f"{path}: not a firmbom scan.json, CycloneDX JSON or SPDX 2 JSON document")


def _cyclonedx(doc: dict, path: Path) -> dict[str, Any]:
    comps: list[dict] = []

    def walk(cs):
        for c in cs or []:
            if not isinstance(c, dict):
                continue
            lics = []
            for item in c.get("licenses") or []:
                if item.get("expression"):
                    lics.append(item["expression"])
                elif item.get("license"):
                    lics.append(item["license"].get("id") or item["license"].get("name") or "")
            props = {p.get("name"): p.get("value") for p in c.get("properties") or [] if isinstance(p, dict)}
            comps.append({"bom_ref": c.get("bom-ref") or c.get("name"), "name": c.get("name"),
                          "version": c.get("version"), "purl": c.get("purl"), "cpe": c.get("cpe"),
                          "type": c.get("type"), "licenses": [x for x in lics if x],
                          "supplier": (c.get("supplier") or {}).get("name"), "properties": props})
            walk(c.get("components"))
    walk(doc.get("components"))
    deps = {d["ref"]: list(d.get("dependsOn") or []) for d in doc.get("dependencies") or [] if d.get("ref")}
    title = ((doc.get("metadata") or {}).get("component") or {}).get("name") or Path(path).stem
    return {"format": "cyclonedx", "components": comps, "dependencies": deps, "title": title,
            "vulnerabilities": doc.get("vulnerabilities") or []}


def _spdx(doc: dict, path: Path) -> dict[str, Any]:
    rels = [r for r in doc.get("relationships") or [] if isinstance(r, dict)]
    described = {r.get("relatedSpdxElement") for r in rels
                 if r.get("spdxElementId") == "SPDXRef-DOCUMENT" and r.get("relationshipType") == "DESCRIBES"}
    described |= set(doc.get("documentDescribes") or [])
    comps: list[dict] = []
    title = doc.get("name") or Path(path).stem
    for p in doc.get("packages") or []:
        if not isinstance(p, dict):
            continue
        sid = p.get("SPDXID")
        if sid in described:
            title = p.get("name") or title  # the firmware or image the document describes, not a part of it
            continue
        purl = cpe = None
        for r in p.get("externalRefs") or []:
            if r.get("referenceType") == "purl" and not purl:
                purl = r.get("referenceLocator")
            elif str(r.get("referenceType", "")).startswith("cpe") and not cpe:
                cpe = r.get("referenceLocator")
        lic = next((x for x in (p.get("licenseDeclared"), p.get("licenseConcluded")) if x and x not in _NONE), None)
        sup = p.get("supplier") or ""
        kind, _, who = sup.partition(":")
        # "Organization: Acme" names Acme; a bare "Organization" (no colon) names nobody
        sup = None if sup in _NONE else (who.strip() or None) if kind.strip() in ("Organization", "Person") else sup
        typ = _SPDX_PURPOSE.get(str(p.get("primaryPackagePurpose") or "").upper(), "library")
        if str(sid or "").startswith("SPDXRef-crypto-"):
            typ = "cryptographic-asset"  # firmbom's certificates and keys (SPDX 2 has no such purpose)
        props: dict[str, str] = {}
        if typ == "operating-system" and p.get("name"):
            props["firmbom:os_id"] = p["name"].strip().lower()
        comps.append({"bom_ref": sid or p.get("name"), "name": p.get("name"), "version": p.get("versionInfo"),
                      "purl": purl, "cpe": cpe, "type": typ, "licenses": [lic] if lic else [], "supplier": sup,
                      "properties": props})
    deps: dict[str, list[str]] = {}
    for r in rels:
        a, t, b = r.get("spdxElementId"), r.get("relationshipType"), r.get("relatedSpdxElement")
        if t == "DEPENDENCY_OF":
            a, b = b, a
        elif t != "DEPENDS_ON":
            continue
        if a and b and a not in described:
            deps.setdefault(a, [])
            if b not in deps[a]:
                deps[a].append(b)
    return {"format": "spdx", "components": comps, "dependencies": deps, "title": title, "vulnerabilities": []}


def load_for_compliance(path: Path) -> tuple[list[dict], dict[str, list[str]], str]:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise ValueError("expected a JSON SBOM object")
    if str(doc.get("spdxVersion", "")).startswith("SPDX-2"):
        r = read(Path(path))
        return r["components"], r["dependencies"], r["title"]
    if doc.get("bomFormat") == "CycloneDX":
        comps = []

        def walk(cs):
            for c in cs or []:
                lics = []
                for item in c.get("licenses") or []:
                    if item.get("expression"):
                        lics.append(item["expression"])
                    elif item.get("license"):
                        lics.append(item["license"].get("id") or item["license"].get("name") or "")
                comps.append({"bom_ref": c.get("bom-ref"), "name": c.get("name"), "version": c.get("version"),
                              "type": c.get("type"), "licenses": [x for x in lics if x],
                              "supplier": (c.get("supplier") or {}).get("name")})
                walk(c.get("components"))
        walk(doc.get("components"))
        deps = {d["ref"]: list(d.get("dependsOn") or []) for d in doc.get("dependencies") or [] if d.get("ref")}
        title = ((doc.get("metadata") or {}).get("component") or {}).get("name") or Path(path).stem
        return comps, deps, title
    if doc.get("bomFormat") or doc.get("spdxVersion") or not isinstance(doc.get("components"), list):
        raise ValueError("expected firmbom scan.json or CycloneDX JSON")
    return doc["components"], doc.get("dependencies") or {}, (doc.get("root") or {}).get("name") or "firmware"
