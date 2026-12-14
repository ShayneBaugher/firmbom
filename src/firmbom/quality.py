"""SBOM quality: how completely a CycloneDX or SPDX JSON document states the NTIA minimum elements.

The NTIA "Minimum Elements for a Software Bill of Materials" (2021) ask, per component, for the supplier,
the component name and version, a unique identifier and its dependency relationships, and, per document, for
the author of the SBOM data and a timestamp. A licence and a content hash are counted as well (they are what
licence review and integrity checks need) but are not part of the minimum. Works on any SBOM, firmbom's or a
vendor's: an incoming SBOM can be scored before it is trusted.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

MINIMUM = ("supplier", "name", "version", "identifier", "dependencies")
EXTRA = ("license", "hash")
_NONE = {"", "NOASSERTION", "NONE"}


def _has(v: Any) -> bool:
    return bool(v) and not (isinstance(v, str) and v.strip() in _NONE)


def _cyclonedx(doc: dict) -> tuple[list[dict], dict[str, bool]]:
    in_graph: set[str] = set()
    for d in doc.get("dependencies") or []:
        if d.get("ref"):
            in_graph.add(d["ref"])  # an entry with an empty dependsOn states "no dependencies": still known
        in_graph.update(x for x in d.get("dependsOn") or [] if x)
    rows: list[dict] = []

    def walk(cs: list[dict], parent: str | None) -> None:
        for c in cs or []:
            if c.get("type") == "cryptographic-asset":
                continue  # a certificate or key found in the image, not a software component
            sup = c.get("supplier") or {}
            man = c.get("manufacturer") or {}
            lic = [x for x in c.get("licenses") or [] if x.get("expression") or (x.get("license") or {}).get("id")
                   or (x.get("license") or {}).get("name")]
            ref = c.get("bom-ref")
            rows.append({
                "name": c.get("name") or "", "version": c.get("version"),
                "has": {"supplier": _has(sup.get("name")) or _has(man.get("name")) or _has(c.get("publisher"))
                        or _has(c.get("author")) or bool(c.get("authors")),
                        "name": _has(c.get("name")), "version": _has(c.get("version")),
                        "identifier": _has(c.get("purl")) or _has(c.get("cpe")) or bool(c.get("swid")),
                        # nested components are related to their parent by the nesting itself
                        "dependencies": (ref in in_graph) or parent is not None,
                        "license": bool(lic), "hash": bool(c.get("hashes"))}})
            walk(c.get("components") or [], ref or "")

    walk(doc.get("components") or [], None)
    meta = doc.get("metadata") or {}
    tools = meta.get("tools")
    tool_list = (tools.get("components") or tools.get("services") or []) if isinstance(tools, dict) else (tools or [])
    return rows, {"author": bool(meta.get("authors")) or bool(tool_list) or _has((meta.get("manufacture") or {})
                                                                                 .get("name")),
                  "timestamp": _has(meta.get("timestamp"))}


# SPDX 2 relationship types that state what software a package is built from or relies on (NTIA "dependency
# relationship"), and which end of each is the dependent package: provenance (GENERATED_FROM), description and
# file relationships say nothing about dependencies
_DEPENDS = {"DEPENDS_ON": "from", "DEPENDENCY_OF": "to", "CONTAINS": "from", "CONTAINED_BY": "to",
            "STATIC_LINK": "from", "DYNAMIC_LINK": "from", "RUNTIME_DEPENDENCY_OF": "to",
            "BUILD_DEPENDENCY_OF": "to", "DEV_DEPENDENCY_OF": "to", "OPTIONAL_DEPENDENCY_OF": "to",
            "PROVIDED_DEPENDENCY_OF": "to", "PREREQUISITE_FOR": "to", "HAS_PREREQUISITE": "from",
            "VARIANT_OF": None, "PACKAGE_OF": "to"}


def _spdx(doc: dict) -> tuple[list[dict], dict[str, bool]]:
    package_ids = {p.get("SPDXID") for p in doc.get("packages") or []}
    related: set[str] = set()
    for r in doc.get("relationships") or []:
        side = _DEPENDS.get(r.get("relationshipType") or "")
        a, b = r.get("spdxElementId") or "", r.get("relatedSpdxElement") or ""
        if side is None or not a or not b:
            continue  # not a dependency relationship
        # both package ends are credited: the dependent package states its dependency (the other end may be an
        # element of another document), and the depended-on package appears in the graph
        related.update(x for x in (a, b) if x in package_ids)
    rows = []
    for p in doc.get("packages") or []:
        if str(p.get("SPDXID", "")).startswith("SPDXRef-crypto-"):
            continue  # firmbom's cryptographic assets (a CycloneDX cryptographic-asset), not software components
        refs = p.get("externalRefs") or []
        rows.append({
            "name": p.get("name") or "", "version": p.get("versionInfo"),
            "has": {"supplier": _has(p.get("supplier")) or _has(p.get("originator")),
                    "name": _has(p.get("name")), "version": _has(p.get("versionInfo")),
                    "identifier": any(r.get("referenceType") in ("purl", "cpe23Type", "cpe22Type", "swid")
                                      and _has(r.get("referenceLocator")) for r in refs),
                    "dependencies": p.get("SPDXID") in related,
                    "license": _has(p.get("licenseConcluded")) or _has(p.get("licenseDeclared")),
                    "hash": bool(p.get("checksums"))}})
    ci = doc.get("creationInfo") or {}
    return rows, {"author": any(_has(c) for c in ci.get("creators") or []), "timestamp": _has(ci.get("created"))}


def assess(path: Path, *, list_limit: int = 50) -> dict[str, Any]:
    try:
        return assess_document(json.loads(Path(path).read_text(encoding="utf-8")), list_limit=list_limit)
    except ValueError as e:
        raise ValueError(f"{path}: {e}") from e


def assess_document(doc: dict, *, list_limit: int = 50) -> dict[str, Any]:
    """The NTIA assessment of a parsed CycloneDX or SPDX JSON document (see ``assess``)."""
    if not isinstance(doc, dict):
        raise ValueError("not a CycloneDX or SPDX JSON document (expected a JSON object)")
    if doc.get("bomFormat") == "CycloneDX":
        fmt = f"CycloneDX {doc.get('specVersion', '')}".strip()
        rows, docs = _cyclonedx(doc)
    elif str(doc.get("spdxVersion", "")).startswith("SPDX-"):
        fmt = doc["spdxVersion"]
        rows, docs = _spdx(doc)
    else:
        raise ValueError("not a CycloneDX or SPDX JSON document")
    n = len(rows)
    elements = {}
    missing = {}
    for k in MINIMUM + EXTRA:
        have = sum(1 for r in rows if r["has"][k])
        elements[k] = {"present": have, "percent": round(100.0 * have / n, 1) if n else 0.0,
                       "minimum": k in MINIMUM}
        lack = sorted({f"{r['name']} {r['version'] or ''}".strip() for r in rows if not r["has"][k]})
        if lack:
            missing[k] = lack[:list_limit]
    complete = sum(1 for r in rows if all(r["has"][k] for k in MINIMUM))
    score = round(sum(elements[k]["percent"] for k in MINIMUM) / len(MINIMUM), 1) if n else 0.0
    return {"format": fmt, "components": n, "document": docs, "elements": elements,
            "components_meeting_minimum": complete,
            "meets_ntia_minimum": bool(n) and complete == n and all(docs.values()),
            "score": score, "missing": missing}
