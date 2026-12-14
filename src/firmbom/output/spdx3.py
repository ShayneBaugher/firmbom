"""SPDX 3.0.1 JSON-LD writer (``-f spdx3``, file ``sbom.spdx3.json``).

The document is one ``@graph``: a CreationInfo, the firmware root and every component as ``software_Package``
elements, a ``simplelicensing_LicenseExpression`` per distinct licence expression, and ``Relationship`` elements
for containment, dependencies and licence declarations. Every element id is an IRI under the document's own
namespace, so the output is stable for the same input. The published SPDX 3.0.1 JSON schema is bundled and
checked in the tests (``firmbom sbom validate`` runs the same check).
"""

from __future__ import annotations

import re
from typing import Any

from .. import __version__
from ..model import Component
from .cyclonedx import ordered, ordered_evidence, technique
from .docid import document_time, document_uuid
from ..core.licenses import combine

SPEC_VERSION = "3.0.1"
CONTEXT = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"

PURPOSE = {
    "application": "application", "library": "library", "framework": "framework",
    "operating-system": "operatingSystem", "firmware": "firmware", "device": "device",
    "file": "file", "container": "container", "device-driver": "deviceDriver", "data": "data",
    "cryptographic-asset": "other", "machine-learning-model": "other",
}


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "-", text)[:120] or "x"


def to_spdx3(components: list[Component], root: Component, deps: dict[str, list[str]], doc_name: str,
             scan_info: dict[str, Any] | None = None) -> dict[str, Any]:
    components = ordered(components)
    now = document_time(root)
    # the graph is built with relative ids under a placeholder base; its identity is then a hash of that logical
    # graph (without the creation time), like SPDX 2 and CycloneDX, so different contents never share an IRI
    base = _PLACEHOLDER
    ci_id = f"{base}/creationinfo"
    tool_id = f"{base}/tool/firmbom"
    doc_id = f"{base}/document"
    graph: list[dict[str, Any]] = [
        {"type": "Tool", "spdxId": tool_id, "creationInfo": ci_id, "name": f"firmbom-{__version__}"},
        {"type": "CreationInfo", "@id": ci_id, "specVersion": SPEC_VERSION, "created": now,
         "createdBy": [tool_id]},
    ]
    status = (scan_info or {}).get("scan_status")
    ids: dict[str, str] = {}
    pkg_ids: dict[str, str] = {}
    used: set[str] = set()

    def unique(kind: str, key: str) -> str:
        """An element id for ``key``; distinct keys that slug alike ("MIT OR X" and "MIT-OR-X") get a suffix."""
        sid = f"{base}/{kind}/{_slug(key)}"
        n = 1
        while sid in used:
            n += 1
            sid = f"{base}/{kind}/{_slug(key)}-{n}"
        used.add(sid)
        return sid

    def pkg_id(key: str) -> str:
        if key not in pkg_ids:
            pkg_ids[key] = unique("package", key)
        return pkg_ids[key]

    agent_ids: dict[str, str] = {}

    def agent(name: str) -> str:
        if name not in agent_ids:
            aid = agent_ids[name] = unique("agent", name)
            graph.append({"type": "Organization", "spdxId": aid, "creationInfo": ci_id, "name": name})
        return agent_ids[name]

    lic_ids: dict[str, str] = {}

    def lic_element(expr: str) -> str:
        if expr not in lic_ids:
            lid = unique("license", expr)
            lic_ids[expr] = lid
            graph.append({"type": "simplelicensing_LicenseExpression", "spdxId": lid, "creationInfo": ci_id,
                          "simplelicensing_licenseExpression": expr})
        return lic_ids[expr]

    def package(c: Component) -> dict[str, Any]:
        sid = pkg_id(c.bom_ref)
        el: dict[str, Any] = {"type": "software_Package", "spdxId": sid, "creationInfo": ci_id, "name": c.name,
                              "software_primaryPurpose": PURPOSE.get(c.type, "library")}
        if c.version:
            el["software_packageVersion"] = c.version
        if c.supplier:
            el["suppliedBy"] = agent(c.supplier)  # the Agent element is in the graph, so the reference resolves
        if c.hashes.get("SHA-256"):
            el["verifiedUsing"] = [{"type": "Hash", "algorithm": "sha256", "hashValue": c.hashes["SHA-256"]}]
        if c.description:
            el["description"] = c.description[:1000]
        if c.copyright:
            el["software_copyrightText"] = "\n".join(c.copyright)
        ext = []
        if c.purl:
            ext.append({"type": "ExternalIdentifier", "externalIdentifierType": "packageUrl", "identifier": c.purl})
        if c.cpe:
            ext.append({"type": "ExternalIdentifier", "externalIdentifierType": "cpe23", "identifier": c.cpe})
        if ext:
            el["externalIdentifier"] = ext
        el["comment"] = f"origin={c.origin}; confidence={c.confidence}"[:4000]
        return el

    rel_n = [0]

    def relationship(frm: str, kind: str, to: list[str]) -> None:
        rel_n[0] += 1
        graph.append({"type": "Relationship", "spdxId": f"{base}/relationship/{rel_n[0]}", "creationInfo": ci_id,
                      "from": frm, "relationshipType": kind, "to": sorted(to)})

    root_pkg = {"type": "software_Package", "spdxId": pkg_id("__root__"), "creationInfo": ci_id, "name": root.name,
                "software_primaryPurpose": "firmware"}
    if root.hashes.get("SHA-256"):
        root_pkg["verifiedUsing"] = [{"type": "Hash", "algorithm": "sha256", "hashValue": root.hashes["SHA-256"]}]
    graph.append(root_pkg)
    for c in components:
        ids[c.bom_ref] = pkg_id(c.bom_ref)
        graph.append(package(c))
    for c in components:
        expr, _refs = combine(c.licenses)
        stated = any(technique(e.method) == "manifest-analysis" or e.method == "knowledge-base" for e in c.evidence)
        if expr:
            relationship(ids[c.bom_ref], "hasDeclaredLicense" if stated else "hasConcludedLicense",
                         [lic_element(expr)])
    if components:  # a relationship's "to" needs at least one element
        relationship(pkg_id("__root__"), "contains", [ids[c.bom_ref] for c in components])
    for c in components:
        d = sorted({ids[k] for k in deps.get(c.bom_ref, []) if k in ids and k != c.bom_ref})
        if d:
            relationship(ids[c.bom_ref], "dependsOn", d)
        inner = sorted({ids[k] for k in c.contains if k in ids and k != c.bom_ref})
        if inner:
            relationship(ids[c.bom_ref], "contains", inner)
    document: dict[str, Any] = {
        "type": "SpdxDocument", "spdxId": doc_id, "creationInfo": ci_id, "name": doc_name,
        "rootElement": [pkg_id("__root__")],
        "element": sorted([*ids.values(), pkg_id("__root__"), *lic_ids.values(), *agent_ids.values()]),
        "dataLicense": "https://spdx.org/licenses/CC0-1.0.html",
    }
    if status:
        document["comment"] = "firmbom scan status: " + str(status) + (
            f" ({scan_info['scan_status_reasons']})" if scan_info.get("scan_status_reasons") else "")
    graph.insert(0, document)
    logical = [{k: v for k, v in el.items() if k != "created"} if el.get("type") == "CreationInfo" else el
               for el in graph]
    real = f"https://firmbom.invalid/spdx3/{document_uuid(root, 'spdx3', logical)}"
    return {"@context": CONTEXT, "@graph": _rebase(graph, real)}


_PLACEHOLDER = "urn:firmbom:spdx3-base"


def _rebase(obj: Any, base: str) -> Any:
    if isinstance(obj, str):
        return base + obj[len(_PLACEHOLDER):] if obj.startswith(_PLACEHOLDER) else obj
    if isinstance(obj, list):
        return [_rebase(v, base) for v in obj]
    if isinstance(obj, dict):
        return {k: _rebase(v, base) for k, v in obj.items()}
    return obj
