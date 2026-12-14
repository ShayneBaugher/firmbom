"""SBOM operations: ``firmbom sbom import | compare | merge | validate``.

- ``read_sbom`` reads CycloneDX 1.4 to 1.7 JSON and SPDX 2.3 JSON or tag-value into one neutral record set
  (:class:`SbomDoc`). ``from_components`` builds the same record set from firmbom's own components, so a firmbom
  output and a vendor's SBOM compare with the same code.
- ``compare`` matches components by purl, then CPE, then name and version, and reports additions, removals,
  version changes, licence changes and supplier changes.
- ``merge`` combines a supplier SBOM with a firmbom scan. Every merged field names its source ("supplier" or
  "firmbom"); a field both sides state differently is kept as a conflict with both values. Supplier claims the
  binary does not support, and components the binary shows that the supplier omits, carry the firmbom evidence.
- ``validate`` runs the bundled published schema for the document's format, then the firmbom quality profiles.

Everything is sorted before output, so the same inputs give byte-identical JSON.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from ..model import Component
from ..output.licenses import combine, normalize

MATCH_ORDER = ("purl", "cpe", "name")
SPDX_VERSIONS = ("SPDX-2.2", "SPDX-2.3")  # read the same way; the bundled schema is SPDX 2.3's
CDX_TYPES = {"application", "framework", "library", "container", "platform", "operating-system", "device",
             "device-driver", "firmware", "file", "machine-learning-model", "data", "cryptographic-asset"}


@dataclass
class SbomComponent:
    key: str  # bom-ref or SPDXID inside its document
    name: str
    version: str | None = None
    purl: str | None = None
    cpe: str | None = None
    supplier: str | None = None
    licenses: list[str] = field(default_factory=list)
    sha256: str | None = None
    type: str = "library"
    evidence: list[str] = field(default_factory=list)  # firmbom evidence lines (firmbom's own outputs only)

    def identity(self) -> tuple[str, str]:
        if self.purl:
            return ("purl", self.purl)
        if self.cpe:
            return ("cpe", self.cpe)
        return ("name", f"{self.name.lower()}@{self.version or ''}")


@dataclass
class SbomDoc:
    format: str  # "cyclonedx-1.6", "spdx-2.3-json", "spdx-2.3-tag-value", "firmbom"
    name: str
    components: list[SbomComponent] = field(default_factory=list)
    relationships: list[tuple[str, str, str]] = field(default_factory=list)  # (from key, kind, to key)
    root_key: str | None = None
    spec_version: str | None = None


# --- reading ---------------------------------------------------------------------------------------

def _licence_list(values: Iterable[str]) -> list[str]:
    return sorted({v.strip() for v in values if v and v.strip()})


def _cdx_licences(entries: list[dict[str, Any]] | None) -> list[str]:
    out: list[str] = []
    for e in entries or []:
        if "expression" in e:
            out.append(str(e["expression"]))
        elif "license" in e:
            lic = e["license"]
            out.append(str(lic.get("id") or lic.get("name") or ""))
    return _licence_list(out)


def _cdx_evidence(c: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    for ident in (c.get("evidence") or {}).get("identity") or []:
        for m in ident.get("methods") or []:
            if m.get("value"):
                lines.append(f"{m.get('technique', '?')}: {m['value']}")
    return sorted(lines)


def _cdx_component(c: dict[str, Any]) -> SbomComponent:
    sha = next((h.get("content") for h in c.get("hashes") or [] if h.get("alg") == "SHA-256"), None)
    sup = c.get("supplier") or {}
    return SbomComponent(key=str(c.get("bom-ref") or c.get("name")), name=str(c.get("name") or ""),
                         version=c.get("version"), purl=c.get("purl"), cpe=c.get("cpe"),
                         supplier=sup.get("name") if isinstance(sup, dict) else None,
                         licenses=_cdx_licences(c.get("licenses")), sha256=sha, type=str(c.get("type") or "library"),
                         evidence=_cdx_evidence(c))


def _walk_cdx(components: list[dict[str, Any]]) -> Iterable[dict[str, Any]]:
    for c in components:
        yield c
        yield from _walk_cdx(c.get("components") or [])


def parse_cyclonedx(doc: dict[str, Any], name: str) -> SbomDoc:
    spec = str(doc.get("specVersion") or "")
    if spec not in {"1.2", "1.3", "1.4", "1.5", "1.6", "1.7"}:
        raise ValueError(f"CycloneDX specVersion {spec!r} is not supported (1.2 to 1.7)")
    out = SbomDoc(format=f"cyclonedx-{spec}", name=name, spec_version=spec)
    meta = (doc.get("metadata") or {}).get("component")
    root = _cdx_component(meta) if isinstance(meta, dict) else None
    if root is not None:
        out.root_key = root.key
    seen: dict[str, SbomComponent] = {}
    for c in _walk_cdx(doc.get("components") or []):
        rec = _cdx_component(c)
        seen.setdefault(rec.key, rec)
    out.components = [seen[k] for k in sorted(seen)]
    for dep in doc.get("dependencies") or []:
        for to in dep.get("dependsOn") or []:
            out.relationships.append((str(dep.get("ref")), "dependsOn", str(to)))
    out.relationships.sort()
    return out


_SPDX_PREFIX = re.compile(r"^(Organization|Person): ")
_SPDX_EMAIL = re.compile(r" \(([^()]*@[^()]*)\)$")


def _spdx_supplier(text: str | None) -> str | None:
    if not text or text.strip() in {"NOASSERTION", "NONE"}:
        return None
    s = _SPDX_PREFIX.sub("", text.strip())
    return _SPDX_EMAIL.sub("", s)


def _spdx_licence(text: str | None) -> list[str]:
    if not text or text.strip() in {"NOASSERTION", "NONE"}:
        return []
    return [text.strip()]


def _spdx_package(p: dict[str, Any]) -> SbomComponent:
    purl = cpe = sha = None
    for ref in p.get("externalRefs") or []:
        kind = ref.get("referenceType")
        if kind == "purl":
            purl = ref.get("referenceLocator")
        elif kind in ("cpe23Type", "cpe22Type"):
            cpe = ref.get("referenceLocator")
    for chk in p.get("checksums") or []:
        if chk.get("algorithm") == "SHA256":
            sha = chk.get("checksumValue")
    lic = _spdx_licence(p.get("licenseDeclared")) or _spdx_licence(p.get("licenseConcluded"))
    return SbomComponent(key=str(p.get("SPDXID")), name=str(p.get("name") or ""), version=p.get("versionInfo"),
                         purl=purl, cpe=cpe, supplier=_spdx_supplier(p.get("supplier")), licenses=lic, sha256=sha,
                         type="application" if "APPLICATION" == p.get("primaryPackagePurpose") else "library")


def parse_spdx_json(doc: dict[str, Any], name: str) -> SbomDoc:
    version = str(doc.get("spdxVersion") or "")
    if version not in SPDX_VERSIONS:
        raise ValueError(f"SPDX version {version!r} is not supported (SPDX-2.2 or SPDX-2.3)")
    out = SbomDoc(format=f"spdx-{version[5:]}-json", name=name, spec_version=version)
    pkgs = [_spdx_package(p) for p in doc.get("packages") or []]
    described = [r.get("relatedSpdxElement") for r in doc.get("relationships") or []
                 if r.get("relationshipType") == "DESCRIBES"]
    out.root_key = described[0] if described else None
    out.components = sorted((p for p in pkgs if p.key != out.root_key), key=lambda p: p.key)
    for r in doc.get("relationships") or []:
        kind = r.get("relationshipType")
        if kind in ("CONTAINS", "DEPENDS_ON"):
            out.relationships.append((str(r.get("spdxElementId")), kind, str(r.get("relatedSpdxElement"))))
    out.relationships.sort()
    return out


def parse_spdx_tag_value(text: str, name: str) -> SbomDoc:
    """SPDX 2.3 tag-value: package blocks start at ``PackageName:``; multi-line ``<text>`` blocks are skipped."""
    out = SbomDoc(format="spdx-tag-value", name=name, spec_version="SPDX-2.3")
    packages: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    in_text = False
    for raw in text.splitlines():
        if in_text:
            in_text = "</text>" not in raw
            continue
        if ": " not in raw and not raw.endswith(":"):
            continue
        key, _, value = raw.partition(":")
        value = value.strip()
        if "<text>" in value and "</text>" not in value:
            in_text = True
        if key == "SPDXVersion":
            if value not in SPDX_VERSIONS:
                raise ValueError(f"SPDX version {value!r} is not supported (SPDX-2.2 or SPDX-2.3)")
            out.spec_version = value
        elif key == "PackageName":
            cur = {"name": value, "externalRefs": [], "checksums": []}
            packages.append(cur)
        elif key == "DocumentDescribes" or (key == "Relationship" and value.endswith("DESCRIBES")):
            pass
        elif key == "Relationship":
            parts = value.split()
            if len(parts) == 3 and parts[1] in ("CONTAINS", "DEPENDS_ON"):
                out.relationships.append((parts[0], parts[1], parts[2]))
        elif cur is None:
            continue
        elif key == "SPDXID":
            cur["SPDXID"] = value
        elif key == "PackageVersion":
            cur["versionInfo"] = value
        elif key == "PackageSupplier":
            cur["supplier"] = value
        elif key in ("PackageLicenseDeclared", "PackageLicenseConcluded"):
            cur.setdefault(key, value)
        elif key == "ExternalRef":
            parts = value.split()
            if len(parts) >= 3:
                cur["externalRefs"].append({"referenceType": parts[1], "referenceLocator": parts[2]})
        elif key == "PackageChecksum" and value.startswith("SHA256:"):
            cur["checksums"].append({"algorithm": "SHA256", "checksumValue": value.split(":", 1)[1].strip()})
        elif key == "PackagePurpose":
            cur["primaryPackagePurpose"] = value
    recs = []
    for p in packages:
        p.setdefault("SPDXID", "SPDXRef-" + re.sub(r"[^A-Za-z0-9.-]", "-", p["name"]))
        if "PackageLicenseDeclared" in p:
            p["licenseDeclared"] = p.pop("PackageLicenseDeclared")
        if "PackageLicenseConcluded" in p:
            p["licenseConcluded"] = p.pop("PackageLicenseConcluded")
        recs.append(_spdx_package(p))
    out.components = sorted(recs, key=lambda c: c.key)
    out.relationships.sort()
    return out


def read_sbom(path: Path) -> SbomDoc:
    text = Path(path).read_text(encoding="utf-8-sig")
    stripped = text.lstrip()
    if stripped.startswith("{"):
        doc = json.loads(text)
        if doc.get("bomFormat") == "CycloneDX":
            return parse_cyclonedx(doc, Path(path).name)
        if "spdxVersion" in doc:
            return parse_spdx_json(doc, Path(path).name)
        raise ValueError(f"{path}: JSON is neither CycloneDX nor SPDX")
    if re.search(r"^SPDXVersion:", text, re.MULTILINE):
        return parse_spdx_tag_value(text, Path(path).name)
    raise ValueError(f"{path}: not a CycloneDX JSON or SPDX 2.3 document")


def from_components(components: list[Component], root: Component, deps: dict[str, list[str]]) -> SbomDoc:
    """The same record set for firmbom's own components (what a firmbom output would read back as)."""
    out = SbomDoc(format="firmbom", name=root.name, root_key=root.bom_ref)
    for c in sorted(components, key=lambda x: x.bom_ref):
        ev = [f"{e.method}: {e.quote or e.detail}" for e in c.evidence]
        out.components.append(SbomComponent(
            key=c.bom_ref, name=c.name, version=c.version, purl=c.purl, cpe=c.cpe, supplier=c.supplier,
            # the writers state licences in SPDX form (output.licenses.normalize); compare the same form
            licenses=_licence_list(normalize(lic)[0] or lic for lic in c.licenses),
            sha256=(c.hashes or {}).get("SHA-256"),
            type=c.type if c.type in CDX_TYPES else "library", evidence=sorted(ev)))
    for frm in sorted(deps):
        for to in sorted(set(deps[frm])):
            out.relationships.append((frm, "dependsOn", to))
    return out


def to_components(doc: SbomDoc) -> list[Component]:
    """Import into firmbom's component model (origin ``imported``; the source format is in the properties)."""
    out = []
    for c in doc.components:
        out.append(Component(bom_ref=c.key, name=c.name, version=c.version, type=c.type if c.type in CDX_TYPES
                             else "library", origin="imported", supplier=c.supplier, licenses=list(c.licenses),
                             purl=c.purl, cpe=c.cpe, hashes={"SHA-256": c.sha256} if c.sha256 else {},
                             properties={"firmbom:imported_from": doc.format}))
    return out


# --- comparison ------------------------------------------------------------------------------------

_LIC_TOKEN = re.compile(r"[A-Za-z0-9.+_-]+(?:-[A-Za-z0-9.+_-]+)*")
_LIC_OPS = {"AND", "OR", "WITH"}


def licence_key(lics: list[str]) -> tuple[str, ...]:
    """Licence identifiers as a sorted set of tokens: ``Apache-2.0 AND MIT`` and ``MIT, Apache-2.0`` compare equal."""
    toks: set[str] = set()
    for lic in lics:
        for t in _LIC_TOKEN.findall(lic):
            if t not in _LIC_OPS:
                toks.add(t)
    return tuple(sorted(toks))


def _index(doc: SbomDoc) -> tuple[dict[str, SbomComponent], dict[str, dict[str, list[SbomComponent]]]]:
    by_key = {c.key: c for c in doc.components}
    idx: dict[str, dict[str, list[SbomComponent]]] = {m: {} for m in MATCH_ORDER}
    for c in doc.components:
        if c.purl:
            idx["purl"].setdefault(c.purl, []).append(c)
        if c.cpe:
            idx["cpe"].setdefault(c.cpe, []).append(c)
        idx["name"].setdefault(f"{c.name.lower()}@{c.version or ''}", []).append(c)
    return by_key, idx


def match(a: SbomComponent, idx: dict[str, dict[str, list[SbomComponent]]], used: set[str]) -> tuple[SbomComponent | None, str]:
    """The component of the other side that matches ``a`` by purl, then cpe, then name and version (first unused)."""
    probes = []
    if a.purl:
        probes.append(("purl", a.purl))
    if a.cpe:
        probes.append(("cpe", a.cpe))
    probes.append(("name", f"{a.name.lower()}@{a.version or ''}"))
    for method, key in probes:
        for cand in idx[method].get(key, []):
            if cand.key not in used:
                return cand, method
    return None, ""


def compare(a: SbomDoc, b: SbomDoc) -> dict[str, Any]:
    """Differences from ``a`` to ``b``. Works across formats; all lists are sorted."""
    _, ia = _index(a)
    _, ib = _index(b)
    used_b: set[str] = set()
    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []
    matched_a: list[tuple[SbomComponent, SbomComponent, str]] = []
    for ca in sorted(a.components, key=lambda c: c.key):
        cb, how = match(ca, ib, used_b)
        if cb is None:
            removed.append({"name": ca.name, "version": ca.version, "purl": ca.purl, "key": ca.key})
            continue
        used_b.add(cb.key)
        matched_a.append((ca, cb, how))
    for cb in sorted(b.components, key=lambda c: c.key):
        if cb.key not in used_b:
            added.append({"name": cb.name, "version": cb.version, "purl": cb.purl, "key": cb.key})
    for ca, cb, how in matched_a:
        diffs: dict[str, Any] = {}
        if (ca.version or None) != (cb.version or None):
            diffs["version"] = {"from": ca.version, "to": cb.version}
        if licence_key(ca.licenses) != licence_key(cb.licenses):
            diffs["licenses"] = {"from": sorted(ca.licenses), "to": sorted(cb.licenses)}
        if (ca.supplier or None) != (cb.supplier or None):
            diffs["supplier"] = {"from": ca.supplier, "to": cb.supplier}
        if (ca.purl or None) != (cb.purl or None):
            diffs["purl"] = {"from": ca.purl, "to": cb.purl}
        if diffs:
            changed.append({"name": ca.name, "matched_by": how, "key_from": ca.key, "key_to": cb.key, "changes": diffs})
    rel_a, rel_b = _dependency_edges(a), _dependency_edges(b)
    return {
        "from": {"name": a.name, "format": a.format, "components": len(a.components)},
        "to": {"name": b.name, "format": b.format, "components": len(b.components)},
        "added": sorted(added, key=_row_key),
        "removed": sorted(removed, key=_row_key),
        "changed": sorted(changed, key=_row_key),
        "relationships_added": len(rel_b - rel_a),
        "relationships_removed": len(rel_a - rel_b),
        "differences": len(added) + len(removed) + len(changed),
    }


def _dependency_edges(doc: SbomDoc) -> set[tuple[str, str]]:
    """Dependency edges between components, as identities (purl, cpe, or name and version) so that the same
    graph reads the same in every format. The root's own "depends on everything" edges and containment (nested
    components in CycloneDX, CONTAINS in SPDX) are not counted: they describe the image, not a dependency."""
    ident = {c.key: "|".join(c.identity()) for c in doc.components}
    return {(ident.get(f, f), ident.get(t, t)) for f, kind, t in doc.relationships
            if kind in ("dependsOn", "DEPENDS_ON") and f != doc.root_key}


def _row_key(row: dict[str, Any]) -> tuple[str, str, str]:
    return (str(row.get("name") or ""), str(row.get("version") or ""), str(row.get("key") or row.get("key_from") or ""))


# --- merge ------------------------------------------------------------------------------------------

FIELDS = ("version", "purl", "cpe", "supplier", "licenses", "sha256")


def merge(supplier: SbomDoc, scan: SbomDoc) -> dict[str, Any]:
    """Supplier SBOM against a firmbom scan. Firmbom's value wins a field it states (binary evidence is what
    ships); the supplier fills a field firmbom leaves empty; a field both state differently is a conflict."""
    _, idx_scan = _index(scan)
    _, idx_sup = _index(supplier)
    used_scan: set[str] = set()
    merged: list[dict[str, Any]] = []
    unsupported: list[dict[str, Any]] = []
    for sc in sorted(supplier.components, key=lambda c: c.key):
        fc, how = match(sc, idx_scan, used_scan)
        if fc is None:
            # the binary shows nothing that matches this claim; say what it does show under the same name
            same = [c for c in scan.components if c.name.lower() == sc.name.lower()]
            unsupported.append({
                "name": sc.name, "version": sc.version, "purl": sc.purl, "supplier_key": sc.key,
                "reason": "no component in the binary has this purl, cpe, or name and version",
                "binary_same_name": [{"version": c.version, "purl": c.purl, "evidence": c.evidence[:5]}
                                     for c in sorted(same, key=lambda c: str(c.version))],
            })
            continue
        used_scan.add(fc.key)
        fields: dict[str, Any] = {"name": {"value": fc.name, "source": "firmbom"}}
        conflicts: list[dict[str, Any]] = []
        for f in FIELDS:
            fv = getattr(fc, f)
            sv = getattr(sc, f)
            if f == "licenses":
                fv_k, sv_k = licence_key(fv), licence_key(sv)
                if fv:
                    fields["licenses"] = {"value": sorted(fv), "source": "firmbom"}
                    if sv and fv_k != sv_k:
                        conflicts.append({"field": f, "firmbom": sorted(fv), "supplier": sorted(sv)})
                elif sv:
                    fields["licenses"] = {"value": sorted(sv), "source": "supplier"}
                continue
            if fv:
                fields[f] = {"value": fv, "source": "firmbom"}
                if sv and str(sv) != str(fv):
                    conflicts.append({"field": f, "firmbom": fv, "supplier": sv})
            elif sv:
                fields[f] = {"value": sv, "source": "supplier"}
        merged.append({"name": fc.name, "matched_by": how, "supplier_key": sc.key, "firmbom_key": fc.key,
                       "fields": fields, "conflicts": conflicts, "firmbom_evidence": fc.evidence[:10]})
    omitted = []
    for fc in sorted(scan.components, key=lambda c: c.key):
        if fc.key not in used_scan:
            omitted.append({"name": fc.name, "version": fc.version, "purl": fc.purl, "firmbom_key": fc.key,
                            "reason": "the binary shows this component; the supplier SBOM does not list it",
                            "firmbom_evidence": fc.evidence[:10]})
    return {
        "supplier": {"name": supplier.name, "format": supplier.format, "components": len(supplier.components)},
        "firmbom": {"name": scan.name, "format": scan.format, "components": len(scan.components)},
        "matched": merged,
        "supplier_claims_not_supported": unsupported,
        "binary_components_omitted_by_supplier": omitted,
        "counts": {"matched": len(merged), "supplier_only": len(unsupported), "firmbom_only": len(omitted),
                   "conflicts": sum(len(m["conflicts"]) for m in merged)},
    }


# --- validation -------------------------------------------------------------------------------------

def validate(path: Path, *, with_quality: bool = True) -> dict[str, Any]:
    from . import schemas
    from .quality import assess_document

    text = Path(path).read_text(encoding="utf-8-sig")
    result: dict[str, Any] = {"file": Path(path).name, "schema": None, "schema_errors": [], "quality": None}
    stripped = text.lstrip()
    if stripped.startswith("{"):
        doc = json.loads(text)
        key = schemas.cyclonedx_key(doc) if doc.get("bomFormat") == "CycloneDX" else None
        if doc.get("spdxVersion") == "SPDX-2.3":
            key = "spdx-2.3"
        elif doc.get("spdxVersion") == "SPDX-2.2":
            key = None  # no bundled SPDX 2.2 schema: the file is read but not schema-checked
        if key is None:
            result["schema"] = "no bundled schema for this specVersion"
        else:
            result["schema"] = key
            result["schema_errors"] = schemas.errors(key, doc)
        if with_quality and (doc.get("bomFormat") == "CycloneDX" or doc.get("spdxVersion") == "SPDX-2.3"):
            result["quality"] = assess_document(doc)
    else:
        result["schema"] = "spdx-2.3-tag-value (not schema-checked: the bundled schema is JSON)"
        read_sbom(Path(path))  # the parser must at least accept it
    result["valid"] = not result["schema_errors"]
    return result


def dump(obj: Any) -> str:
    return json.dumps(obj, indent=1, sort_keys=True, ensure_ascii=False) + "\n"


def licence_expression(lics: list[str]) -> str:
    return combine(lics)[0]
