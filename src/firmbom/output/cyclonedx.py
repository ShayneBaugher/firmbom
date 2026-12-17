"""CycloneDX 1.6 JSON writer."""

from __future__ import annotations

import json
from typing import Any

from .. import __version__
from ..model import Component
from .docid import document_time, document_uuid
from ..core.licenses import SPDX_IDS, combine, normalize  # noqa: F401 - SPDX_IDS re-exported

# evidence method prefix -> CycloneDX 1.6 identity technique
TECHNIQUE = {
    "package-db": "manifest-analysis",
    "package-metadata": "manifest-analysis",
    "package-doc": "manifest-analysis",
    "package-lock": "manifest-analysis",
    "license-manifest": "manifest-analysis",
    "embedded-sbom": "manifest-analysis",
    "android-notice": "manifest-analysis",
    "os-release": "manifest-analysis",
    "manifest": "manifest-analysis",
    "android": "manifest-analysis",
    "fs": "manifest-analysis",
    "license": "manifest-analysis",
    "signature": "binary-analysis",
    "elf": "binary-analysis",
    "pe": "binary-analysis",
    "macho": "binary-analysis",
    "java-classes": "binary-analysis",
    "java-strings": "binary-analysis",  # a release or message string of a library whose classes were renamed
    "flutter": "binary-analysis",  # Dart package URIs, the Dart SDK version and the engine library
    "react-native": "binary-analysis",  # the Hermes bytecode header of the JavaScript bundle
    "binary": "binary-analysis",
    "frozen": "binary-analysis",
    "rust": "binary-analysis",
    "build-path": "binary-analysis",
    "framework-layout": "binary-analysis",  # a framework's source layout (ESP-IDF components, Zephyr kernel and modules)
    "install-path": "filename",
    "version-string": "binary-analysis",
    "perl-xs-version": "binary-analysis",
    "perl-xs-dist": "binary-analysis",
    "busybox": "binary-analysis",
    "kernel": "binary-analysis",
    "crypto": "binary-analysis",
    "secure-boot": "binary-analysis",
    "container": "binary-analysis",
    "font": "binary-analysis",  # the family and version a font's name table states  # a filesystem/image header's own fields (a QNX boot loader, IFS startup)
    "device-tree": "binary-analysis",
    "microcode": "binary-analysis",
    "intel-me": "binary-analysis",
    "uefi": "binary-analysis",
    "firmware": "binary-analysis",
    "copyright": "binary-analysis",
    "code-signature": "binary-analysis",
    "uboot-env": "binary-analysis",
    "autosar": "binary-analysis",
    "linker-map": "manifest-analysis",
    "vxworks": "binary-analysis",
    "package-file": "manifest-analysis",
    "installer": "manifest-analysis",  # installer:msi / nsis / inno / vib: the product identity an installer states
    "debian": "manifest-analysis",  # debian:changelog: a source package's own changelog
    "a2l": "manifest-analysis",
    "firmware-header": "binary-analysis",
    "arxml": "manifest-analysis",
    "odx-f": "manifest-analysis",
    "format": "binary-analysis",
    "web-asset": "source-code-analysis",
    "python": "source-code-analysis",  # a site-packages package without metadata: its module code and constants
    "firmware-layout": "filename",
    "filename": "filename",
    "filename-version": "filename",
    "project-member": "filename",
    "archive-member": "filename",
    "raw-code": "binary-analysis",
    "debug-link": "binary-analysis",
    "known-file": "hash-comparison",
    "unattributed": "other",
}

def technique(method: str) -> str:
    return TECHNIQUE.get(method.split(":", 1)[0], "other")


def ordered(components: list[Component]) -> list[Component]:
    """Components in bom-ref order: writers never depend on the order the composer produced them in."""
    return sorted(components, key=lambda c: c.bom_ref)


def ordered_evidence(c: Component) -> list:
    """A component's evidence in a fixed order (method, location, detail, quote, confidence)."""
    return sorted(c.evidence, key=lambda e: (e.method, e.location or "", e.detail or "", e.quote or "",
                                              e.confidence))


def _licenses(lics: list[str], ack: str | None = None) -> list[dict[str, Any]]:
    """One SPDX id per entry when every declared licence is a single id (or a named text); otherwise one
    expression for all of them (CycloneDX forbids mixing an expression with other entries), free texts as
    LicenseRefs."""
    out: list[dict[str, Any]] = []
    compound = False
    for lic in lics[:20]:
        expr, text = normalize(lic)
        if not expr:
            continue
        if text is None and expr in SPDX_IDS:
            item = {"license": {"id": expr}}
        elif text is not None:
            item = {"license": {"name": text[:200]}}
        else:
            compound = True  # an expression or a LicenseRef
            item = {"expression": expr}
        if item not in out:
            out.append(item)
    if compound:
        expr, _ = combine(lics[:20])
        out = [{"expression": expr}] if expr else []
        if ack and out:
            out[0]["acknowledgement"] = ack
        return out
    if ack:
        for item in out:
            item["license"]["acknowledgement"] = ack
    return out


def component_json(c: Component, max_occurrences: int = 200, exposure: dict[str, str] | None = None,
                   not_assessed: str | None = None) -> dict[str, Any]:
    d: dict[str, Any] = {"type": c.type if c.type in {
        "application", "framework", "library", "container", "platform", "operating-system", "device",
        "device-driver", "firmware", "file", "machine-learning-model", "data", "cryptographic-asset"} else "library",
        "bom-ref": c.bom_ref, "name": c.name}
    if c.version:
        d["version"] = c.version[:1024]  # the schema's limit
    if c.supplier:
        d["supplier"] = {"name": c.supplier}
        if c.properties.get("firmbom:supplier_url"):
            d["supplier"]["url"] = [c.properties["firmbom:supplier_url"]]
        if c.properties.get("firmbom:supplier_email"):
            d["supplier"]["contact"] = [{"email": c.properties["firmbom:supplier_email"]}]
    if c.description:
        d["description"] = c.description[:1000]
    if c.hashes.get("SHA-256"):
        d["hashes"] = [{"alg": "SHA-256", "content": c.hashes["SHA-256"]}]
    # declared: package metadata the supplier wrote says so; concluded: firmbom inferred it from the identity
    ack = "declared" if any(technique(e.method) == "manifest-analysis" for e in ordered_evidence(c)) else "concluded"
    lic = _licenses(c.licenses, ack)
    if lic:
        d["licenses"] = lic
    if c.copyright:
        d["copyright"] = "\n".join(c.copyright)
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
    # firmbom:exposure:* (identification.component_exposure): ordering facts, never a tier, count or finding
    for k, v in sorted((exposure or {}).items()):
        props.append({"name": k, "value": str(v)[:2000]})
    if len(c.files) > max_occurrences:
        props.append({"name": "firmbom:file_count", "value": str(len(c.files))})
    # V3: why no vulnerability assessment (the reason code, see vulns.match.NOT_ASSESSED_REASONS); only in a scan
    # that matched against a vulnerability database
    if not_assessed:
        props.append({"name": "firmbom:vuln:not_assessed", "value": not_assessed})
    d["properties"] = props
    methods: dict[str, float] = {}
    for e in ordered_evidence(c):
        t = technique(e.method)
        methods[t] = max(methods.get(t, 0.0), e.confidence)
    identity = {
        "field": "purl" if c.purl else "name",
        "confidence": c.confidence,
        "methods": [{"technique": t, "confidence": round(cf, 3),
                     "value": "; ".join(f"{e.method}: {e.quote or e.detail}" for e in ordered_evidence(c) if technique(e.method) == t)[:1000]}
                    for t, cf in sorted(methods.items(), key=lambda x: -x[1])],
    }
    if c.purl:
        identity["concludedValue"] = c.purl
    occ = []
    for f in sorted(c.files)[:max_occurrences]:
        occ.append({"location": f})
    d["evidence"] = {"identity": [identity]}
    if occ:
        d["evidence"]["occurrences"] = occ
    return d


def _nest_contained(components: list[Component], js: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Top-level component list with each copy that sits inside exactly one other component (a static zlib in a
    vendor library) nested in that component's ``components``: CycloneDX's own containment. A copy found
    inside several components stays at the top level (its firmbom:embedded_in property names them)."""
    parents: dict[str, list[str]] = {}
    for c in components:
        for k in c.contains:
            if k in js and k != c.bom_ref:
                parents.setdefault(k, []).append(c.bom_ref)
    nested = {k: ps[0] for k, ps in parents.items() if len(ps) == 1}
    # never nest into a cycle: a parent chain that returns to the child stays flat
    for k in sorted(nested):
        seen, p = {k}, nested.get(k)
        while p is not None and p not in seen:
            seen.add(p)
            p = nested.get(p)
        if p is not None:
            nested.pop(k, None)
    for c in components:  # in component order, so nested lists are deterministic
        p = nested.get(c.bom_ref)
        if p is not None:
            js[p].setdefault("components", []).append(js[c.bom_ref])
    return [js[c.bom_ref] for c in components if c.bom_ref not in nested]


SPEC_VERSIONS = ("1.6", "1.7")  # --cdx-version; 1.6 stays the default


def to_cyclonedx(components: list[Component], root: Component, deps: dict[str, list[str]],
                 scan_info: dict[str, Any], vulnerabilities: list[dict[str, Any]] | None = None,
                 spec_version: str = "1.6", exposure: dict[str, dict[str, str]] | None = None,
                 not_assessed: dict[str, str] | None = None, packs: dict[str, Any] | None = None) -> dict[str, Any]:
    if spec_version not in SPEC_VERSIONS:
        raise ValueError(f"unsupported CycloneDX version {spec_version!r} (choose from {', '.join(SPEC_VERSIONS)})")
    components = ordered(components)
    now = document_time(root)
    by_ref = {c.bom_ref: c for c in components}
    exposure = exposure or {}
    not_assessed = not_assessed or {}
    comps_json = _nest_contained(components, {c.bom_ref: component_json(c, exposure=exposure.get(c.bom_ref),
                                                                         not_assessed=not_assessed.get(c.bom_ref))
                                              for c in components})
    dep_list = [{"ref": root.bom_ref, "dependsOn": sorted(c.bom_ref for c in components)}]
    for c in components:
        # dependencies only: a copy compiled into a component is containment (nested above), not a dependency
        d = set(deps.get(c.bom_ref, [])) & set(by_ref)
        dep_list.append({"ref": c.bom_ref, "dependsOn": sorted(d)} if d else {"ref": c.bom_ref})
    root_json = component_json(root)
    root_json.pop("evidence", None)
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": spec_version,
        "serialNumber": f"urn:uuid:{document_uuid(root, 'cyclonedx')}",
        "version": 1,
        "metadata": {
            "timestamp": now,
            "lifecycles": [{"phase": "post-build"}],
            "authors": [{"name": f"firmbom {__version__} (automated analysis; no human author)"}],
            "tools": {"components": [{"type": "application", "name": "firmbom", "version": __version__}]},
            "component": root_json,
            "properties": [{"name": f"firmbom:scan:{k}", "value": str(v)} for k, v in scan_info.items()] + [
                # K6: the pack store's packs this scan used, and those it skipped with the reason (info.packs)
                *[{"name": "firmbom:pack", "value": f"{u['name']} kind={u['kind']} version={u['version']} "
                                                    f"sha256={u['sha256']}"} for u in (packs or {}).get("used", [])],
                *[{"name": "firmbom:pack-skipped", "value": f"{s['name']}: {s['reason']}"}
                  for s in (packs or {}).get("skipped", [])],
            ],
        },
        "components": comps_json,
        "dependencies": dep_list,
        # Binary analysis can't prove nothing was missed: say so rather than imply a complete inventory.
        "compositions": [{"aggregate": "incomplete", "assemblies": [root.bom_ref]}],
    }
    if vulnerabilities is not None:
        from .vulns import cdx_vulnerabilities
        doc["vulnerabilities"] = cdx_vulnerabilities(vulnerabilities)
    # identity is content: the timestamp (taken from the input's modification time) is acquisition metadata
    body = {k: v for k, v in doc.items() if k != "serialNumber"}
    body["metadata"] = {k: v for k, v in doc["metadata"].items() if k != "timestamp"}
    doc["serialNumber"] = f"urn:uuid:{document_uuid(root, 'cyclonedx', body)}"
    return doc
