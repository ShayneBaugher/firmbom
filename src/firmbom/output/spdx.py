"""SPDX 2.3 JSON writer."""

from __future__ import annotations

import datetime as _dt
import re
import uuid
from typing import Any

from .. import __version__
from ..model import Component
from .cyclonedx import SPDX_IDS


def _spdx_id(ref: str, used: set[str]) -> str:
    s = "SPDXRef-" + re.sub(r"[^A-Za-z0-9.\-]", "-", ref)[:120]
    base, i = s, 2
    while s in used:
        s = f"{base}-{i}"
        i += 1
    used.add(s)
    return s


def _lic(lics: list[str]) -> str:
    good = [x for x in lics if x in SPDX_IDS]
    if not good:
        return "NOASSERTION"
    return " AND ".join(dict.fromkeys(good)) if len(good) > 1 else good[0]


def _pkg(c: Component, sid: str) -> dict[str, Any]:
    p: dict[str, Any] = {
        "SPDXID": sid,
        "name": c.name,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": _lic(c.licenses),
        "copyrightText": "NOASSERTION",
        "primaryPackagePurpose": {
            "application": "APPLICATION", "library": "LIBRARY", "framework": "FRAMEWORK",
            "operating-system": "OPERATING-SYSTEM", "firmware": "FIRMWARE", "device": "DEVICE", "file": "FILE",
        }.get(c.type, "LIBRARY"),
    }
    if c.version:
        p["versionInfo"] = c.version
    if c.supplier:
        p["supplier"] = "Organization: " + c.supplier.replace("\n", " ")[:200]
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
    if c.evidence:
        note.append("evidence: " + "; ".join(f"{e.method} @ {e.location or '-'}: {e.quote or e.detail}" for e in c.evidence[:5]))
    if c.files:
        note.append(f"files ({len(c.files)}): " + ", ".join(c.files[:20]))
    p["comment"] = " | ".join(note)[:4000]
    if c.licenses and p["licenseDeclared"] == "NOASSERTION":
        p["licenseComments"] = "Declared: " + "; ".join(c.licenses)[:500]
    return p


def to_spdx(components: list[Component], root: Component, deps: dict[str, list[str]], doc_name: str) -> dict[str, Any]:
    used: set[str] = set()
    root_id = _spdx_id("firmware-" + root.name, used)
    ids = {c.bom_ref: _spdx_id(c.bom_ref, used) for c in components}
    pkgs = [_pkg(root, root_id)] + [_pkg(c, ids[c.bom_ref]) for c in components]
    rels = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": root_id}]
    for c in components:
        rels.append({"spdxElementId": root_id, "relationshipType": "CONTAINS", "relatedSpdxElement": ids[c.bom_ref]})
        for d in deps.get(c.bom_ref, []):
            if d in ids:
                rels.append({"spdxElementId": ids[c.bom_ref], "relationshipType": "DEPENDS_ON", "relatedSpdxElement": ids[d]})
        for k in c.contains:
            if k in ids:
                rels.append({"spdxElementId": ids[c.bom_ref], "relationshipType": "CONTAINS", "relatedSpdxElement": ids[k]})
    now = _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": doc_name,
        "documentNamespace": f"https://firmbom.invalid/spdx/{re.sub(r'[^A-Za-z0-9._-]', '-', doc_name)}-{uuid.uuid4()}",
        "creationInfo": {"created": now, "creators": [f"Tool: firmbom-{__version__}"]},
        "packages": pkgs,
        "relationships": rels,
    }
