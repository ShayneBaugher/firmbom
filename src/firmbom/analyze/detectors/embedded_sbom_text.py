"""SBOM documents in SPDX tag-value and CycloneDX XML syntax, shipped inside the image.

Companion to embedded_sbom.py, which reads the JSON syntaxes. Two more are common in shipped SBOMs:

- SPDX 2.x tag-value (``*.spdx``, ``*.spdx.txt``; https://spdx.github.io/spdx-spec/v2.3/). The document starts
  with ``SPDXVersion: SPDX-2.x``. Each package is a block that starts at ``PackageName:``; this reads its
  ``SPDXID``, ``PackageVersion``, ``PackageSupplier``, ``PackageLicenseDeclared`` (else
  ``PackageLicenseConcluded``), ``PrimaryPackagePurpose`` and its ``ExternalRef: PACKAGE-MANAGER purl`` and
  ``ExternalRef: SECURITY cpe23Type`` references. Multi-line ``<text>`` values are skipped.
- CycloneDX XML (``bom.xml``, ``*.cdx.xml``, ``*.bom.xml``; https://cyclonedx.org/docs/1.4/xml/). The root is
  ``bom`` in the ``http://cyclonedx.org/schema/bom/1.x`` namespace; the ``component`` elements under
  ``components`` (nested ones too) give name, group, version, type, purl, cpe, licences and supplier name.

The package the document DESCRIBES (SPDX) and ``metadata`` (CycloneDX) name the product itself and are not
reported, as in embedded_sbom.py. Every other package is a declaration: a file-less sighting marked
``firmbom:declared``, reconciled by the composer like the JSON ones. An XML document with a DOCTYPE or ENTITY
declaration is refused.
"""

from __future__ import annotations

import codecs
import logging
import re
import xml.etree.ElementTree as ET

from ...model import ORIGIN_PROPRIETARY, Candidate, Evidence
from ._util import classify_origin
from .embedded_sbom import CDX_TYPES, SPDX_PURPOSE, _supplier, parse_cpe, parse_purl

log = logging.getLogger("firmbom.detect.sbom_text")

SBOM_NAME = re.compile(r"(?i)(?:\.spdx(?:\.txt)?|\.cdx\.xml|\.bom\.xml|(?:^|/)bom\.xml)$")
MAX_SBOM = 64 << 20
MAX_PACKAGES = 20000
MAX_NAME = 256
MAX_VERSION = 128
SPDX_HEAD = re.compile(r"^SPDXVersion:\s*SPDX-2\.\d", re.M)
CDX_ROOT = re.compile(r"^\{http://cyclonedx\.org/schema/bom/1\.\d+\}bom$")
XML_UNSAFE = re.compile(r"<!(?:DOCTYPE|ENTITY)", re.I)
NOT_SET = ("NOASSERTION", "NONE", "")
# ecosystems whose packages are public even when the document states no licence (as embedded_sbom.py)
PUBLIC_ECOSYSTEMS = ("npm", "pypi", "cargo", "golang", "maven", "gem", "nuget", "deb", "rpm", "apk")
_TAG_FIELDS = {"SPDXID": "spdxid", "PackageVersion": "version", "PackageSupplier": "supplier",
               "PackageLicenseDeclared": "declared", "PackageLicenseConcluded": "concluded",
               "PrimaryPackagePurpose": "purpose"}
# tag-value fields that end a package block: the file, snippet, licence and relationship sections
_TAG_END = {"FileName", "SnippetSPDXID", "LicenseID", "Relationship"}


# --- SPDX tag-value ---------------------------------------------------------------------

def _tag_add(cur: dict, key: str, val: str) -> None:
    if key in _TAG_FIELDS:
        cur.setdefault(_TAG_FIELDS[key], val)
    elif key == "ExternalRef":
        parts = val.split(None, 2)
        if len(parts) == 3:
            category, kind, locator = parts[0].upper(), parts[1].lower(), parts[2].strip()
            if category == "PACKAGE-MANAGER" and kind == "purl":
                cur.setdefault("purl", locator)
            elif category == "SECURITY" and kind == "cpe23type":
                cur.setdefault("cpe", locator)


def parse_tag_value(text: str) -> tuple[list[dict], set[str]]:
    """(package blocks, SPDXIDs the document DESCRIBES). Each block holds the fields of _TAG_FIELDS plus
    ``purl``, ``cpe`` and ``name``; a value spanning lines in ``<text>`` markers is not read."""
    pkgs: list[dict] = []
    described: set[str] = set()
    cur: dict | None = None
    in_text = False
    for raw in text.splitlines():
        if in_text:
            in_text = "</text>" not in raw
            continue
        line = raw.strip()
        if "<text>" in line and "</text>" not in line:
            in_text = True
            continue
        key, sep, val = line.partition(":")
        if not sep or not line or line.startswith("#"):
            continue
        key, val = key.strip(), val.strip()
        if key == "Relationship":
            parts = val.split()
            if len(parts) == 3 and parts[0] == "SPDXRef-DOCUMENT" and parts[1] == "DESCRIBES":
                described.add(parts[2])
            cur = None
        elif key == "PackageName":
            if len(pkgs) >= MAX_PACKAGES:
                break
            cur = {"name": val}
            pkgs.append(cur)
        elif key in _TAG_END:
            cur = None
        elif cur is not None:
            _tag_add(cur, key, val)
    return pkgs, described


def _spdx_packages(text: str) -> list[dict]:
    pkgs, described = parse_tag_value(text)
    out: list[dict] = []
    for p in pkgs:
        name = p.get("name") or ""
        if not name:
            continue
        lic = [x for x in (p.get("declared"), p.get("concluded")) if x and x.upper() not in NOT_SET][:1]
        out.append({"name": name, "version": p.get("version"), "purl": p.get("purl"), "cpe": p.get("cpe"),
                    "licenses": lic, "supplier": _supplier(p.get("supplier")),
                    "type": SPDX_PURPOSE.get((p.get("purpose") or "").upper()),
                    "root": p.get("spdxid") in described})
    return out


# --- CycloneDX XML ----------------------------------------------------------------------

def _text_of(el: ET.Element, path: str) -> str | None:
    v = el.findtext(path)
    return v.strip() if v and v.strip() else None


def _cdx_licenses(comp: ET.Element) -> list[str]:
    out: list[str] = []
    for item in comp.findall("{*}licenses/*"):
        tag = item.tag.rpartition("}")[2]
        if tag == "expression" and item.text and item.text.strip():
            out.append(item.text.strip())
        elif tag == "license":
            v = _text_of(item, "{*}id") or _text_of(item, "{*}name")
            if v:
                out.append(v)
    return out


def _cdx_packages(components: ET.Element) -> list[dict]:
    out: list[dict] = []

    def walk(parent: ET.Element) -> None:
        for comp in parent.findall("{*}component"):
            if len(out) >= MAX_PACKAGES:
                return
            name = _text_of(comp, "{*}name")
            if name:
                group, purl = _text_of(comp, "{*}group"), _text_of(comp, "{*}purl")
                label = name if purl or not group else f"{group}/{name}"
                ctype = comp.get("type")
                out.append({"name": label, "version": _text_of(comp, "{*}version"), "purl": purl,
                            "cpe": _text_of(comp, "{*}cpe"), "licenses": _cdx_licenses(comp),
                            "supplier": _text_of(comp, "{*}supplier/{*}name"),
                            "type": ctype if ctype in CDX_TYPES else None, "root": False})
            sub = comp.find("{*}components")
            if sub is not None:
                walk(sub)

    walk(components)
    return out


def _cdx_xml(raw: bytes) -> tuple[str, list[dict]] | None:
    # a DTD can define entities that expand without bound: such a document is refused, not expanded
    probe = raw.decode("utf-16", "replace") if raw[:2] in (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE) \
        else raw.decode("latin-1")
    if XML_UNSAFE.search(probe):
        return None
    root = ET.fromstring(raw)
    if not CDX_ROOT.match(root.tag):
        return None
    comps = root.find("{*}components")
    return "cyclonedx", _cdx_packages(comps) if comps is not None else []


def parse_document(raw: bytes) -> tuple[str, list[dict]] | None:
    """("spdx"|"cyclonedx", declared packages) of an SPDX tag-value or CycloneDX XML document, else None."""
    if raw.lstrip(b"\xef\xbb\xbf \t\r\n")[:1] == b"<":
        return _cdx_xml(raw)
    text = raw.decode("utf-8", "replace").lstrip("﻿")
    if SPDX_HEAD.search(text[:65536]):
        return "spdx", _spdx_packages(text)
    return None


# --- sightings --------------------------------------------------------------------------

def _sighting(path: str, fmt: str, p: dict) -> Candidate | None:
    name = p["name"]
    if not name or len(name) > MAX_NAME:
        return None  # a field of hostile size is not a package name
    version = p["version"] if isinstance(p["version"], str) and p["version"].upper() != "NOASSERTION" else None
    if version and len(version) > MAX_VERSION:
        version = None
    purl = parse_purl(p["purl"]) if isinstance(p["purl"], str) else None
    cpe = parse_cpe(p["cpe"]) if isinstance(p["cpe"], str) else None
    lic = [x for x in p["licenses"] if x]
    origin = classify_origin(lic)
    if origin != ORIGIN_PROPRIETARY and not lic and purl and purl[0] in PUBLIC_ECOSYSTEMS:
        origin = "open-source"  # public ecosystem packages
    return Candidate(
        name=purl[2] if purl else name, version=version, type=p["type"] or "library",
        supplier=p["supplier"], origin=origin, licenses=lic, purl_type=purl[0] if purl else None,
        namespace=purl[1] if purl else None, cpe=cpe[0] if cpe else None, files=[], owns_files=False,
        evidence=[Evidence("embedded-sbom", f"declared in a {fmt} document shipped in the image", path,
                           f"{name} {version or ''}".strip()[:200], 0.6)],
        properties={"firmbom:declared": "true", "firmbom:declared_in": path})


def detect_embedded_sbom_text(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for node in view.leaf_files():
        rel = node.rel or node.path
        if not SBOM_NAME.search(rel) or not 0 < (node.size or 0) <= MAX_SBOM:
            continue
        try:
            parsed = parse_document(view.read(node, MAX_SBOM))
        except Exception:  # noqa: BLE001 - a malformed or hostile document is skipped, not the others
            log.debug("skipping malformed SBOM %s", node.path, exc_info=True)
            continue
        if not parsed:
            continue
        fmt, pkgs = parsed
        for p in pkgs:
            if p["root"]:
                continue  # the document's subject (the product itself), not a component of it
            try:
                c = _sighting(node.path, fmt, p)
            except Exception:  # noqa: BLE001
                log.debug("skipping package %r of %s", p.get("name"), node.path, exc_info=True)
                continue
            if c is not None:
                out.append(c)
    return out


DETECTORS = [detect_embedded_sbom_text]
