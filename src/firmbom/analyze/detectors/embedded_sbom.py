"""SBOM documents shipped inside the image (SPDX 2.x JSON, CycloneDX JSON).

Vendors and build systems (Yocto create-spdx, container builders, CRA-driven release processes) put their
own SBOM into the firmware. Its packages are declarations, not observations: each becomes a file-less
sighting marked ``firmbom:declared``, which the composer reconciles with what was detected. A declared
package that matches a detected component corroborates it; one that matches nothing is reported as
declared-only.
"""

from __future__ import annotations

import json
import logging
import re
from urllib.parse import unquote

from ...model import ORIGIN_PROPRIETARY, Candidate, Evidence
from ._util import classify_origin, item

log = logging.getLogger("firmbom.detect.sbom")

SBOM_NAME = re.compile(r"(?i)(?:\.spdx\.json|\.cdx\.json|\.cyclonedx\.json|(?:^|[/._-])s?bom\.json|\.bom\.json)$")
MAX_SBOM = 64 << 20
MAX_PACKAGES = 20000
CDX_TYPES = {"application", "library", "framework", "operating-system", "firmware", "device", "device-driver",
             "container", "platform", "file"}
SPDX_PURPOSE = {"APPLICATION": "application", "LIBRARY": "library", "FRAMEWORK": "framework",
                "OPERATING_SYSTEM": "operating-system", "OPERATING-SYSTEM": "operating-system",  # the 2.3 schema's
                "FIRMWARE": "firmware", "DEVICE": "device",  # spelling and the specification's (2.3.1 schema)
                "CONTAINER": "container", "FILE": "file"}


def parse_purl(purl: str) -> tuple[str, str | None, str] | None:
    """pkg:type/namespace/name@version?q#s -> (type, namespace, name)."""
    m = re.match(r"^pkg:(?P<t>[A-Za-z][\w.+-]*)/(?P<rest>[^@?#]+)", purl or "")
    if not m:
        return None
    parts = [unquote(p) for p in m.group("rest").strip("/").split("/")]
    return m.group("t").lower(), "/".join(parts[:-1]) or None, parts[-1]


def parse_cpe(cpe: str) -> tuple[str, str] | None:
    """cpe:2.3:a:vendor:product:... -> ("vendor:product", part)."""
    p = (cpe or "").split(":")
    if len(p) >= 5 and p[0] == "cpe" and p[1] == "2.3" and p[3] not in ("*", "-") and p[4] not in ("*", "-"):
        return f"{p[3]}:{p[4]}", p[2]
    return None


def _supplier(s) -> str | None:
    if isinstance(s, dict):
        s = s.get("name")
    if not isinstance(s, str) or s.upper() in ("NOASSERTION", "NONE", ""):
        return None
    return re.sub(r"^(?:Organization|Person|Tool):\s*", "", s).strip() or None


def _spdx_packages(doc: dict) -> list[dict]:
    described = set(doc.get("documentDescribes") or ())
    out = []
    for p in (doc.get("packages") or [])[:MAX_PACKAGES]:
        if not isinstance(p, dict) or not isinstance(p.get("name"), str):
            continue
        refs = {r.get("referenceType"): r.get("referenceLocator") for r in p.get("externalRefs") or ()
                if isinstance(r, dict)}
        lic = [x for x in (p.get("licenseDeclared"), p.get("licenseConcluded"))
               if isinstance(x, str) and x.upper() not in ("NOASSERTION", "NONE", "")][:1]
        out.append({"name": p["name"], "version": p.get("versionInfo"), "purl": refs.get("purl"),
                    "cpe": refs.get("cpe23Type"), "licenses": lic, "supplier": _supplier(p.get("supplier")),
                    "type": SPDX_PURPOSE.get(str(p.get("primaryPackagePurpose") or "").upper()),
                    "root": p.get("SPDXID") in described})
    return out


def _cdx_licenses(lics) -> list[str]:
    out = []
    for item in lics or ():
        if not isinstance(item, dict):
            continue
        if isinstance(item.get("expression"), str):
            out.append(item["expression"])
        lic = item.get("license")
        if isinstance(lic, dict):
            v = lic.get("id") or lic.get("name")
            if isinstance(v, str):
                out.append(v)
    return out


def _cdx_components(comps, out: list[dict]) -> None:
    for c in comps or ():
        if len(out) >= MAX_PACKAGES:
            return
        if not isinstance(c, dict) or not isinstance(c.get("name"), str):
            continue
        name = c["name"] if not c.get("group") else f"{c['group']}/{c['name']}"
        out.append({"name": c["name"] if c.get("purl") else name, "version": c.get("version"), "purl": c.get("purl"),
                    "cpe": c.get("cpe"), "licenses": _cdx_licenses(c.get("licenses")),
                    "supplier": _supplier(c.get("supplier")), "type": c.get("type") if c.get("type") in CDX_TYPES
                    else None, "root": False})
        _cdx_components(c.get("components"), out)


def _ours(doc: dict) -> bool:
    """A document firmbom wrote (an earlier scan's output inside a scanned directory) is not a declaration."""
    tools = ((doc.get("metadata") or {}).get("tools") or {}) if isinstance(doc.get("metadata"), dict) else {}
    comps = tools.get("components") if isinstance(tools, dict) else tools
    if any(isinstance(t, dict) and t.get("name") == "firmbom" for t in comps or ()):
        return True
    creators = (doc.get("creationInfo") or {}).get("creators") if isinstance(doc.get("creationInfo"), dict) else None
    return any(isinstance(c, str) and c.startswith("Tool: firmbom") for c in creators or ())


def _spdx3_packages(doc: dict) -> list[dict]:
    """Packages of an SPDX 3 JSON-LD document (Yocto's create-spdx-3.0): ``software_Package`` elements with
    ``software_packageVersion`` and ``software_packageUrl``; the subject of the document is the element its
    SBOM names in ``rootElement``."""
    graph = doc.get("@graph") or doc.get("element") or []
    roots = set()
    for el in graph:
        if isinstance(el, dict) and str(el.get("type", "")).endswith("software_Sbom"):
            roots.update(r for r in el.get("rootElement") or [] if isinstance(r, str))
    out = []
    for el in graph[:MAX_PACKAGES]:
        if not isinstance(el, dict) or str(el.get("type", "")).split("/")[-1] != "software_Package":
            continue
        name = el.get("name")
        if not isinstance(name, str):
            continue
        ext = {str(i.get("externalIdentifierType", "")): i.get("identifier") for i in el.get("externalIdentifier") or []
               if isinstance(i, dict)}
        out.append({"name": name, "version": el.get("software_packageVersion"),
                    "purl": el.get("software_packageUrl") or ext.get("packageUrl"), "cpe": ext.get("cpe23"),
                    "licenses": [], "supplier": None,
                    "type": SPDX_PURPOSE.get(str(el.get("software_primaryPurpose") or "").upper()),
                    "root": el.get("spdxId") in roots})
    return out


def sbom_packages(doc) -> tuple[str, list[dict]] | None:
    """("spdx"|"cyclonedx", declared packages) of a parsed SBOM document."""
    if not isinstance(doc, dict) or _ours(doc):
        return None
    ctx = doc.get("@context")
    if isinstance(doc.get("@graph"), list) and "spdx.org/rdf/3" in json.dumps(ctx if ctx is not None else "")[:400]:
        return "spdx", _spdx3_packages(doc)
    if isinstance(doc.get("spdxVersion"), str) and doc["spdxVersion"].startswith("SPDX-2"):
        return "spdx", _spdx_packages(doc)
    if doc.get("bomFormat") == "CycloneDX":
        out: list[dict] = []
        _cdx_components(doc.get("components"), out)
        return "cyclonedx", out
    return None


def detect_embedded_sbom(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for node in view.leaf_files():
        with item(facts, node.path):
            rel = node.rel or node.path
            if not SBOM_NAME.search(rel) or not 0 < (node.size or 0) <= MAX_SBOM:
                continue
            try:
                parsed = sbom_packages(json.loads(view.read(node, MAX_SBOM).decode("utf-8", "replace")))
            except (ValueError, OSError, RecursionError, TypeError, AttributeError):
                # deep nesting, or fields of an unexpected type (an unhashable id, a number where a list belongs):
                # this document is skipped, not every other one in the image
                continue
            if not parsed:
                continue
            fmt, pkgs = parsed
            for p in pkgs:
                if p["root"]:
                    continue  # the document's subject (the product itself), not a component of it
                version = p["version"] if isinstance(p["version"], str) and p["version"].upper() != "NOASSERTION" else None
                purl = parse_purl(p["purl"]) if isinstance(p["purl"], str) else None
                cpe = parse_cpe(p["cpe"]) if isinstance(p["cpe"], str) else None
                lic = [x for x in p["licenses"] if x]
                origin = classify_origin(lic)
                if origin != ORIGIN_PROPRIETARY and not lic and purl and purl[0] in ("npm", "pypi", "cargo", "golang", "maven",
                                                                                     "gem", "nuget", "deb", "rpm", "apk"):
                    origin = "open-source"  # public ecosystem packages
                out.append(Candidate(
                    name=purl[2] if purl else p["name"], version=version, type=p["type"] or "library",
                    supplier=p["supplier"], origin=origin, licenses=lic, purl_type=purl[0] if purl else None,
                    namespace=purl[1] if purl else None, cpe=cpe[0] if cpe else None, files=[], owns_files=False,
                    evidence=[Evidence("embedded-sbom", f"declared in a {fmt} document shipped in the image", node.path,
                                       f"{p['name']} {version or ''}".strip()[:200], 0.6)],
                    properties={"firmbom:declared": "true", "firmbom:declared_in": node.path}))
    return out


_LIC_MANIFEST = re.compile(r"(?:^|/)license\.manifest$")
_MANIFEST_KEYS = {"PACKAGE NAME": "name", "PACKAGE VERSION": "version", "RECIPE NAME": "recipe", "LICENSE": "license"}


def parse_license_manifest(text: str) -> list[dict[str, str]]:
    """Yocto license.manifest: blank-line separated 'PACKAGE NAME: x / PACKAGE VERSION: v / RECIPE NAME: r /
    LICENSE: expr' records (COPY_LIC_MANIFEST installs it in /usr/share/common-licenses)."""
    out: list[dict[str, str]] = []
    cur: dict[str, str] = {}
    for line in text.splitlines() + [""]:
        key, sep, val = line.partition(":")
        k = _MANIFEST_KEYS.get(key.strip()) if sep else None
        if k:
            cur[k] = val.strip()
        elif not line.strip():
            if cur.get("name"):
                out.append(cur)
            cur = {}
    return out


def detect_license_manifest(view, facts) -> list[Candidate]:
    """Images built without package management keep no package database; the Yocto license manifest still
    declares every installed package with its version, recipe and licence."""
    out: list[Candidate] = []
    for node in view.leaf_files():
        with item(facts, node.path):
            if not _LIC_MANIFEST.search(node.rel or node.path) or not 0 < (node.size or 0) <= MAX_SBOM:
                continue
            try:
                recs = parse_license_manifest(view.read(node, MAX_SBOM).decode("utf-8", "replace"))
            except OSError:
                continue
            for r in recs:
                lic = [r["license"]] if r.get("license") else []
                props = {"firmbom:declared": "true", "firmbom:declared_in": node.path}
                if r.get("recipe") and r["recipe"] != r["name"]:
                    props["firmbom:source_package"] = r["recipe"]
                out.append(Candidate(
                    name=r["name"], version=r.get("version") or None, type="library", supplier=None,
                    origin=classify_origin(lic), licenses=lic, purl_type="generic", files=[], owns_files=False,
                    evidence=[Evidence("license-manifest", "package listed in the Yocto license manifest", node.path,
                                       f"PACKAGE NAME: {r['name']}\nPACKAGE VERSION: {r.get('version', '')}", 0.7)],
                    properties=props))
    return out


DETECTORS = [detect_embedded_sbom, detect_license_manifest]
