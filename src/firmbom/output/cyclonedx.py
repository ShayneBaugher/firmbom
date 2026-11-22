"""CycloneDX 1.6 JSON writer."""

from __future__ import annotations

import json
from typing import Any

from .. import __version__
from ..model import Component
from .docid import document_time, document_uuid

TECHNIQUE = {
    "package-db": "manifest-analysis",
    "signature": "binary-analysis",
    "elf": "binary-analysis",
    "pe": "binary-analysis",
    "macho": "binary-analysis",
    "os-release": "manifest-analysis",
    "manifest": "manifest-analysis",
    "android": "manifest-analysis",
    "unattributed": "other",
    "copyright": "binary-analysis",
    "filename": "filename",
    "format": "binary-analysis",
}

SPDX_IDS = {
    "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later", "LGPL-2.1-only", "LGPL-2.1-or-later",
    "LGPL-3.0-only", "LGPL-3.0-or-later", "LGPL-2.0-only", "LGPL-2.0-or-later", "MIT", "BSD-2-Clause", "BSD-3-Clause",
    "Apache-2.0", "MPL-2.0", "MPL-1.1", "ISC", "Zlib", "OpenSSL", "EPL-1.0", "EPL-2.0", "BSL-1.0", "Unlicense", "CC0-1.0",
    "0BSD", "AFL-2.1", "Artistic-2.0", "CDDL-1.0", "curl", "X11", "PSF-2.0", "OFL-1.1", "Python-2.0", "BSD-4-Clause",
    "GPL-1.0-or-later", "LGPL-2.0+", "GPL-2.0", "GPL-3.0", "LGPL-2.1", "LGPL-3.0", "WTFPL", "Beerware", "NCSA", "PHP-3.01",
    "Ruby", "Vim", "Sleepycat", "libpng-2.0", "Libpng", "IJG", "FTL", "bzip2-1.0.6", "MIT-0", "BlueOak-1.0.0",
}


def technique(method: str) -> str:
    return TECHNIQUE.get(method.split(":", 1)[0], "other")


def _licenses(lics: list[str]) -> list[dict[str, Any]]:
    out = []
    for lic in lics[:10]:
        lic = lic.strip()
        if not lic:
            continue
        if lic in SPDX_IDS:
            out.append({"license": {"id": lic}})
        elif any(op in lic for op in (" OR ", " AND ", " WITH ")) and all(
                tok in SPDX_IDS or tok in ("OR", "AND", "WITH", "(", ")") or tok.startswith("LicenseRef-")
                for tok in lic.replace("(", " ( ").replace(")", " ) ").split()):
            out.append({"expression": lic})
        else:
            out.append({"license": {"name": lic[:200]}})
    if any("expression" in x for x in out):
        # CycloneDX forbids mixing expressions with named licenses
        return [next(x for x in out if "expression" in x)]
    return out


def component_json(c: Component, max_occurrences: int = 200) -> dict[str, Any]:
    d: dict[str, Any] = {"type": c.type if c.type in {
        "application", "framework", "library", "container", "platform", "operating-system", "device",
        "device-driver", "firmware", "file", "machine-learning-model", "data", "cryptographic-asset"} else "library",
        "bom-ref": c.bom_ref, "name": c.name}
    if c.version:
        d["version"] = c.version
    if c.supplier:
        d["supplier"] = {"name": c.supplier}
    if c.description:
        d["description"] = c.description[:1000]
    if c.hashes.get("SHA-256"):
        d["hashes"] = [{"alg": "SHA-256", "content": c.hashes["SHA-256"]}]
    lic = _licenses(c.licenses)
    if lic:
        d["licenses"] = lic
    if c.purl:
        d["purl"] = c.purl
    if c.cpe:
        d["cpe"] = c.cpe
    props = [{"name": "firmbom:origin", "value": c.origin}, {"name": "firmbom:confidence", "value": str(c.confidence)}]
    for k, v in sorted(c.properties.items()):
        if k == "firmbom:crypto_properties":
            if c.type == "cryptographic-asset":
                try:
                    d["cryptoProperties"] = json.loads(v)
                except ValueError:
                    pass
            continue
        props.append({"name": k, "value": str(v)[:2000]})
    if c.version_conflicts:
        props.append({"name": "firmbom:version_conflicts", "value": ", ".join(c.version_conflicts)})
    if len(c.files) > max_occurrences:
        props.append({"name": "firmbom:file_count", "value": str(len(c.files))})
    d["properties"] = props
    methods: dict[str, float] = {}
    for e in c.evidence:
        t = technique(e.method)
        methods[t] = max(methods.get(t, 0.0), e.confidence)
    identity = {
        "field": "purl" if c.purl else "name",
        "confidence": c.confidence,
        "methods": [{"technique": t, "confidence": round(cf, 3),
                     "value": "; ".join(f"{e.method}: {e.quote or e.detail}" for e in c.evidence if technique(e.method) == t)[:1000]}
                    for t, cf in sorted(methods.items(), key=lambda x: -x[1])],
    }
    if c.purl:
        identity["concludedValue"] = c.purl
    occ = []
    for f in c.files[:max_occurrences]:
        occ.append({"location": f})
    d["evidence"] = {"identity": [identity]}
    if occ:
        d["evidence"]["occurrences"] = occ
    return d


def to_cyclonedx(components: list[Component], root: Component, deps: dict[str, list[str]],
                 scan_info: dict[str, Any]) -> dict[str, Any]:
    now = document_time(root)
    comps_json = [component_json(c) for c in components]
    by_ref = {c.bom_ref: c for c in components}
    dep_list = [{"ref": root.bom_ref, "dependsOn": sorted(c.bom_ref for c in components)}]
    for c in components:
        d = set(deps.get(c.bom_ref, [])) | set(c.contains)
        d &= set(by_ref)
        dep_list.append({"ref": c.bom_ref, "dependsOn": sorted(d)} if d else {"ref": c.bom_ref})
    root_json = component_json(root)
    root_json.pop("evidence", None)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{document_uuid(root, 'cyclonedx')}",
        "version": 1,
        "metadata": {
            "timestamp": now,
            "lifecycles": [{"phase": "post-build"}],
            "tools": {"components": [{"type": "application", "name": "firmbom", "version": __version__}]},
            "component": root_json,
            "properties": [{"name": f"firmbom:scan:{k}", "value": str(v)} for k, v in scan_info.items()],
        },
        "components": comps_json,
        "dependencies": dep_list,
    }
