"""SPDX 2.3 JSON writer."""

from __future__ import annotations

import re
from typing import Any

from .. import __version__
from ..analyze.licenses import is_organization
from ..model import Component
from .cyclonedx import ordered, ordered_evidence, technique
from .docid import document_time, document_uuid
from ..core.licenses import combine


def _spdx_id(ref: str, used: set[str]) -> str:
    s = "SPDXRef-" + re.sub(r"[^A-Za-z0-9.\-]", "-", ref)[:120]
    base, i = s, 2
    while s in used:
        s = f"{base}-{i}"
        i += 1
    used.add(s)
    return s


def _pkg(c: Component, sid: str, extracted: dict[str, str]) -> dict[str, Any]:
    declared, refs = combine(c.licenses)
    # a licence the supplier's metadata states, or the project's licence the knowledge base names, is declared; one
    # firmbom concluded from text in the image (or inferred from the identity) is concluded
    stated = any(technique(e.method) == "manifest-analysis" or e.method == "knowledge-base" for e in c.evidence)
    for ref, text in refs.items():
        extracted.setdefault(ref, text)
    p: dict[str, Any] = {
        "SPDXID": sid,
        "name": c.name,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        # a licence the supplier's metadata states is declared; one firmbom inferred from the identity is concluded
        "licenseConcluded": "NOASSERTION" if stated else (declared or "NOASSERTION"),
        "licenseDeclared": (declared or "NOASSERTION") if stated else "NOASSERTION",
        "copyrightText": "\n".join(c.copyright) if c.copyright else "NOASSERTION",
        "primaryPackagePurpose": {
            "application": "APPLICATION", "library": "LIBRARY", "framework": "FRAMEWORK",
            "operating-system": "OPERATING-SYSTEM", "firmware": "FIRMWARE", "device": "DEVICE", "file": "FILE",
            "container": "CONTAINER", "device-driver": "LIBRARY", "data": "OTHER", "cryptographic-asset": "OTHER",
        }.get(c.type, "LIBRARY"),
    }
    if c.version:
        p["versionInfo"] = c.version
    if c.supplier:
        email = c.properties.get("firmbom:supplier_email")
        # a package author with an address is usually a person; everything else names an organization
        kind = "Person" if email and not is_organization(c.supplier) else "Organization"
        p["supplier"] = f"{kind}: " + c.supplier.replace("\n", " ")[:200] + (f" ({email})" if email else "")
    if c.hashes.get("SHA-256"):
        p["checksums"] = [{"algorithm": "SHA256", "checksumValue": c.hashes["SHA-256"]}]
    refs = []
    if c.purl:
        refs.append({"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": c.purl})
    if c.cpe:
        refs.append({"referenceCategory": "SECURITY", "referenceType": "cpe23Type", "referenceLocator": c.cpe})
    if refs:
        p["externalRefs"] = refs
    note = [f"origin={c.origin}", f"confidence={c.confidence}"]
    if c.properties.get("firmbom:image"):
        note.append(f"image={c.properties['firmbom:image']}")
    if c.evidence:
        note.append("evidence: " + "; ".join(f"{e.method} @ {e.location or '-'}: {e.quote or e.detail}" for e in ordered_evidence(c)[:5]))
    if c.files:
        note.append(f"files ({len(c.files)}): " + ", ".join(sorted(c.files)[:20]))
    p["comment"] = " | ".join(note)[:4000]
    if c.licenses:
        p["licenseComments"] = "Declared: " + "; ".join(c.licenses)[:500]
    return p


def to_spdx(components: list[Component], root: Component, deps: dict[str, list[str]], doc_name: str,
            scan_info: dict[str, Any] | None = None) -> dict[str, Any]:
    components = ordered(components)
    used: set[str] = set()
    root_id = _spdx_id("firmware-" + root.name, used)
    ids = {c.bom_ref: _spdx_id(c.bom_ref, used) for c in components}
    extracted: dict[str, str] = {}
    pkgs = [_pkg(root, root_id, extracted)] + [_pkg(c, ids[c.bom_ref], extracted) for c in components]
    # LicenseRefs that no package text declares (signature data: "LicenseRef-proprietary") are declared too
    for p in pkgs:
        for ref in re.findall(r"LicenseRef-[A-Za-z0-9.-]+", p["licenseDeclared"] + " " + p["licenseConcluded"]):
            extracted.setdefault(ref, ref[len("LicenseRef-"):].replace("-", " "))
    rels = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": root_id}]
    for c in components:
        rels.append({"spdxElementId": root_id, "relationshipType": "CONTAINS", "relatedSpdxElement": ids[c.bom_ref]})
        for d in deps.get(c.bom_ref, []):
            if d in ids:
                rels.append({"spdxElementId": ids[c.bom_ref], "relationshipType": "DEPENDS_ON", "relatedSpdxElement": ids[d]})
        for k in c.contains:
            if k in ids:
                rels.append({"spdxElementId": ids[c.bom_ref], "relationshipType": "CONTAINS", "relatedSpdxElement": ids[k]})
    now = document_time(root)
    doc = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": doc_name,
        "documentNamespace": "",
        "creationInfo": {"created": now, "creators": [f"Tool: firmbom-{__version__}", "Organization: firmbom (automated analysis; no human author)"],
                         # a partial scan says so in every output (the reasons are in scan.json)
                         **({"comment": f"firmbom scan status: {scan_info['scan_status']}"
                             + (f" ({scan_info['scan_status_reasons']})" if scan_info.get("scan_status_reasons") else "")}
                            if scan_info and scan_info.get("scan_status") else {})},
        "packages": pkgs,
        "relationships": rels,
        **({"hasExtractedLicensingInfos": [
            {"licenseId": ref, "extractedText": text, "name": text[:200]}
            for ref, text in sorted(extracted.items())]} if extracted else {}),
    }
    # identity is content: the creation time (taken from the input's modification time) is acquisition metadata
    body = {k: v for k, v in doc.items() if k != "documentNamespace"}
    body["creationInfo"] = {k: v for k, v in doc["creationInfo"].items() if k != "created"}
    doc["documentNamespace"] = (f"https://firmbom.invalid/spdx/{re.sub(r'[^A-Za-z0-9._-]', '-', doc_name)}-"
                                f"{document_uuid(root, 'spdx', body)}")
    return doc
