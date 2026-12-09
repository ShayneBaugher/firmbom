"""SBOM conformance profiles: pass or fail per check, with the field path of every failing item.

Three profiles run over a CycloneDX or SPDX JSON document, firmbom's own or a supplier's:

- ``ntia``: the NTIA minimum elements (the same rules as ``quality``, with field paths);
- ``bsi-tr-03183-2``: the document and component fields that the BSI technical guideline TR-03183-2 asks an
  SBOM to carry, as drafted in the profile table below;
- ``cisa-framing``: the data fields and automation-support fields of the CISA / NTIA "Framing Software
  Component Transparency" document, as drafted below.

The profile tables are drafted from the published section headings and must be checked against the current
texts before they are relied on (see ``PROFILE_REVIEW``). Every check is deterministic: the same document gives
the same result, and the result lists each failing item with the path where the field should be.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .quality import assess_document

PROFILE_REVIEW = ("drafted from the section headings of the source documents; field lists are interpretations "
                  "and need review against the current texts")
_NONE = {"", "NOASSERTION", "NONE"}
FAIL_EXAMPLES = 20


def _has(v: Any) -> bool:
    return bool(v) and not (isinstance(v, str) and v.strip() in _NONE)


@dataclass
class Row:
    label: str                      # "name version", for the listing
    paths: dict[str, str]           # element -> field path of this component's element
    has: dict[str, bool] = field(default_factory=dict)


@dataclass
class Subject:
    fmt: str
    docs: dict[str, tuple[bool, str]]   # document element -> (present, field path)
    rows: list[Row]


def _cdx(doc: dict) -> Subject:
    in_graph: set[str] = set()
    for d in doc.get("dependencies") or []:
        if d.get("ref"):
            in_graph.add(d["ref"])
        in_graph.update(x for x in d.get("dependsOn") or [] if x)
    rows: list[Row] = []

    def walk(cs: list[dict], prefix: str, parent: str | None) -> None:
        for i, c in enumerate(cs or []):
            if c.get("type") == "cryptographic-asset":
                continue
            p = f"{prefix}[{i}]"
            sup = c.get("supplier") or {}
            man = c.get("manufacturer") or {}
            hashes = c.get("hashes") or []
            sha256 = any(str(h.get("alg", "")).upper().replace("-", "") == "SHA256" and _has(h.get("content"))
                         for h in hashes if isinstance(h, dict)) if isinstance(hashes, list) else False
            if isinstance(hashes, dict):
                sha256 = _has(hashes.get("SHA-256"))
            lic = [x for x in c.get("licenses") or [] if x.get("expression") or (x.get("license") or {}).get("id")
                   or (x.get("license") or {}).get("name")]
            ref = c.get("bom-ref")
            label = f"{c.get('name') or ''} {c.get('version') or ''}".strip() or p
            rows.append(Row(
                label=label,
                paths={"name": f"{p}.name", "version": f"{p}.version", "supplier": f"{p}.supplier.name",
                       "identifier": f"{p}.purl", "hash": f"{p}.hashes", "license": f"{p}.licenses",
                       "dependencies": f"dependencies[ref={ref}]" if ref else f"{p}.bom-ref"},
                has={"name": _has(c.get("name")), "version": _has(c.get("version")),
                     "supplier": _has(sup.get("name")) or _has(man.get("name")) or _has(c.get("publisher"))
                     or _has(c.get("author")) or bool(c.get("authors")),
                     "identifier": _has(c.get("purl")) or _has(c.get("cpe")) or bool(c.get("swid")),
                     "hash": sha256, "license": bool(lic),
                     "dependencies": (ref in in_graph) or parent is not None}))
            walk(c.get("components") or [], f"{p}.components", ref or "")

    walk(doc.get("components") or [], "components", None)
    meta = doc.get("metadata") or {}
    tools = meta.get("tools")
    tool_list = (tools.get("components") or tools.get("services") or []) if isinstance(tools, dict) else (tools or [])
    manufacture = meta.get("manufacture") or {}
    docs = {
        "format": (doc.get("bomFormat") == "CycloneDX" and _has(doc.get("specVersion")), "bomFormat, specVersion"),
        "serial": (_has(doc.get("serialNumber")), "serialNumber"),
        "timestamp": (_has(meta.get("timestamp")), "metadata.timestamp"),
        "author": (bool(meta.get("authors")) or bool(tool_list) or _has(manufacture.get("name")),
                   "metadata.authors, metadata.tools"),
        "tool": (bool(tool_list), "metadata.tools"),
        "relationships": (bool(doc.get("dependencies")), "dependencies"),
    }
    return Subject(fmt=f"CycloneDX {doc.get('specVersion', '')}".strip(), docs=docs, rows=rows)


def _spdx(doc: dict) -> Subject:
    related: set[str] = set()
    for r in doc.get("relationships") or []:
        if r.get("relationshipType") == "DESCRIBES":
            continue
        related.add(r.get("spdxElementId") or "")
        related.add(r.get("relatedSpdxElement") or "")
    rows: list[Row] = []
    for i, p in enumerate(doc.get("packages") or []):
        if str(p.get("SPDXID", "")).startswith("SPDXRef-crypto-"):
            continue
        pp = f"packages[{i}]"
        refs = p.get("externalRefs") or []
        sums = p.get("checksums") or []
        sha256 = any(str(c.get("algorithm", "")).upper() == "SHA256" and _has(c.get("checksumValue"))
                     for c in sums if isinstance(c, dict))
        label = f"{p.get('name') or ''} {p.get('versionInfo') or ''}".strip() or pp
        rows.append(Row(
            label=label,
            paths={"name": f"{pp}.name", "version": f"{pp}.versionInfo", "supplier": f"{pp}.supplier",
                   "identifier": f"{pp}.externalRefs", "hash": f"{pp}.checksums",
                   "license": f"{pp}.licenseConcluded", "dependencies": "relationships"},
            has={"name": _has(p.get("name")), "version": _has(p.get("versionInfo")),
                 "supplier": _has(p.get("supplier")) or _has(p.get("originator")),
                 "identifier": any(r.get("referenceType") in ("purl", "cpe23Type", "cpe22Type", "swid")
                                   and _has(r.get("referenceLocator")) for r in refs),
                 "hash": sha256,
                 "license": _has(p.get("licenseConcluded")) or _has(p.get("licenseDeclared")),
                 "dependencies": p.get("SPDXID") in related}))
    ci = doc.get("creationInfo") or {}
    creators = [c for c in ci.get("creators") or [] if _has(c)]
    docs = {
        "format": (str(doc.get("spdxVersion", "")).startswith("SPDX-2"), "spdxVersion"),
        "serial": (_has(doc.get("documentNamespace")), "documentNamespace"),
        "timestamp": (_has(ci.get("created")), "creationInfo.created"),
        "author": (bool(creators), "creationInfo.creators"),
        "tool": (any(str(c).startswith("Tool:") for c in creators), "creationInfo.creators"),
        "relationships": (bool(doc.get("relationships")), "relationships"),
    }
    return Subject(fmt=str(doc.get("spdxVersion", "SPDX")), docs=docs, rows=rows)


def subject(doc: dict) -> Subject:
    if doc.get("bomFormat") == "CycloneDX":
        return _cdx(doc)
    if str(doc.get("spdxVersion", "")).startswith("SPDX-"):
        return _spdx(doc)
    raise ValueError("not a CycloneDX or SPDX JSON document")


# Each profile: a title, its source, and checks. A document check reads one document field; a component check
# reads one element of every component and passes only when every component has it.
PROFILES: dict[str, dict[str, Any]] = {
    "ntia": {
        "title": "NTIA minimum elements",
        "source": "NTIA, Minimum Elements for a Software Bill of Materials (2021)",
        "doc": ["author", "timestamp"],
        "component": ["supplier", "name", "version", "identifier", "dependencies"],
    },
    "bsi-tr-03183-2": {
        "title": "BSI TR-03183-2 (SBOM content, drafted)",
        "source": "BSI Technical Guideline TR-03183-2, cyber resilience requirements for SBOMs",
        "doc": ["format", "serial", "timestamp", "author", "relationships"],
        "component": ["name", "version", "supplier", "identifier", "hash", "license", "dependencies"],
    },
    "cisa-framing": {
        "title": "CISA / NTIA framing of software component transparency (drafted)",
        "source": "NTIA, Framing Software Component Transparency: data fields and automation support",
        "doc": ["author", "timestamp", "tool", "format", "relationships"],
        "component": ["supplier", "name", "version", "identifier", "hash", "dependencies", "license"],
    },
}
_DOC_LABEL = {"format": "document format and version", "serial": "document identifier", "timestamp": "document timestamp",
              "author": "SBOM author", "tool": "SBOM tool name", "relationships": "dependency relationships"}
_COMP_LABEL = {"supplier": "supplier", "name": "component name", "version": "component version",
               "identifier": "unique identifier (purl, CPE or SWID)", "hash": "SHA-256 hash",
               "license": "licence", "dependencies": "dependency relationship"}
_NTIA_DOC_MAP = {"author": "author", "timestamp": "timestamp"}


def check(doc: dict, profiles: list[str] | None = None) -> dict[str, Any]:
    """Run the profiles over one parsed SBOM document. Returns {format, profiles: {id: {...}}}."""
    s = subject(doc)
    out: dict[str, Any] = {"format": s.fmt, "components": len(s.rows), "profiles": {}}
    for pid in profiles or list(PROFILES):
        prof = PROFILES[pid]
        results = []
        for key in prof["doc"]:
            ok, path = s.docs[key]
            results.append({"id": f"{pid}:doc:{key}", "scope": "document", "check": _DOC_LABEL[key],
                            "status": "pass" if ok else "fail", "path": path,
                            "failing": [] if ok else [{"path": path, "component": None}]})
        for key in prof["component"]:
            bad = [r for r in s.rows if not r.has[key]]
            total = len(s.rows)
            failing = [{"path": r.paths[key], "component": r.label} for r in bad[:FAIL_EXAMPLES]]
            status = "pass" if total and not bad else "fail"
            template = re.sub(r"\[\d+\]", "[]", s.rows[0].paths[key]) if s.rows else f"components[].{key}"
            results.append({"id": f"{pid}:component:{key}", "scope": "component", "check": _COMP_LABEL[key],
                            "status": status, "path": template,
                            "passed": total - len(bad), "total": total, "failing": failing,
                            "failing_total": len(bad)})
        out["profiles"][pid] = {"title": prof["title"], "source": prof["source"],
                                "status": "pass" if all(r["status"] == "pass" for r in results) else "fail",
                                "checks": results}
    return out


def check_file(path: Path, profiles: list[str] | None = None) -> dict[str, Any]:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    return check(doc, profiles)


def ntia_agrees(doc: dict) -> bool:
    """The NTIA profile and the quality assessment must agree; the tests check this on fixtures."""
    return check(doc, ["ntia"])["profiles"]["ntia"]["status"] == (
        "pass" if assess_document(doc)["meets_ntia_minimum"] else "fail")
