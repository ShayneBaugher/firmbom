"""Supplier SBOM check (``firmbom sbom check``): what a supplier's SBOM claims that the binary does not support, and
the reverse.

For each supplier claim one verdict, with its evidence:

- ``confirmed``: a scan component with the same identity at confirmed or likely tier, and the same version (or no
  version claimed, or the binary states none);
- ``version_differs``: the same identity at confirmed or likely tier, but the binary shows another version;
- ``hash_matches``: the claim states file hashes and a file in the image has the same SHA-256 (and no identity verdict
  above applies);
- ``lead_only``: only a lead (tiers.py) names the claim: the scan has a name, not an identity;
- ``not_found``: no scan component identifies the claim. ``kind_known_detectable`` says whether the claim itself shows
  a binary kind (a CycloneDX application, library or firmware with file hashes, a purl of a code-shipping ecosystem, or
  a shared-object name). When false the kind is unknown: the SBOM alone cannot say whether the package has a binary
  to find, so the absence is no evidence;
- ``not_found_undetectable``: no scan component, and the kind is one firmbom does not detect from binaries (header
  only, static library, host build tool, test dependency, data, ...). The reason is named. Not a contradiction.

The reverse: each confirmed or likely scan component that no claim accounts for is ``missing_from_sbom``, with its
evidence and its vulnerability count when the scan has vulnerability findings. When both the scan component and the
claims carry binary package identity (a deb, rpm or apk purl), the match is package-level: a binary package that is not
in the SBOM is not accounted for by its sibling binary packages. If its source package is in the SBOM the row is
``missing_binary_package`` with ``listed_source``. Cryptographic assets (certificates, keys) are counted in
``crypto_assets_not_in_sbom`` and listed only with ``include_crypto``.

Identity matching is generic, in this order: purl (type, namespace and name, normalised); CPE vendor and product;
normalised name (lib prefix, trailing release digits and the alias table of compose/aliases.json), where the
binary's name, its source package (``firmbom:source_package``) and its purl name all count; the claim's source package
(CycloneDX property ``firmbom:source_package``); and last the claim's name with a -dev, -devel, -headers or -bin suffix
removed.

Everything is sorted; the output is byte-identical for the same inputs (no clock is read).
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core.names import ALIASES, base_name as _base
from ..package_identity import package_identity
from .sbom_ops import SbomComponent, SbomDoc, read_sbom

CONFIRMED = "confirmed"
VERSION_DIFFERS = "version_differs"
HASH_MATCHES = "hash_matches"
LEAD_ONLY = "lead_only"
NOT_FOUND = "not_found"
NOT_FOUND_UNDETECTABLE = "not_found_undetectable"
VERDICTS = (CONFIRMED, VERSION_DIFFERS, HASH_MATCHES, NOT_FOUND, NOT_FOUND_UNDETECTABLE, LEAD_ONLY)
# reverse-list verdicts
MISSING_FROM_SBOM = "missing_from_sbom"
MISSING_BINARY_PACKAGE = "missing_binary_package"

MATCH_LEVELS = ("purl", "cpe", "name", "source-package", "stripped-name")
# levels a claim of an undetectable kind may be identified by (a -dev package's runtime name is not its identity)
STRONG_LEVELS = 2
TIER_PROPERTY = "firmbom:tier"
SOURCE_PROPERTY = "firmbom:source_package"
LEAD = "lead"
EVIDENCE_LIMIT = 3
CRYPTO_TYPE = "cryptographic-asset"

# purl types whose packages are binary packages (a deb, rpm or apk name is a binary package identity)
BINARY_PURL_TYPES = frozenset({"deb", "rpm", "apk"})
# purl types whose packages ship code (a claim of these shows a binary kind); binary package types do not, since a
# deb or rpm package can be data only
CODE_PURL_TYPES = frozenset({"maven", "npm", "pypi", "gem", "cargo", "golang", "nuget", "hex", "composer", "cocoapods",
                             "pub", "swift", "conan", "hackage", "cran"})
# a shared object's file name, or a shared-library package name (lib prefix, release digit at the end)
_SHARED_OBJECT_RE = re.compile(r"\.so(\.\d+)*$|^lib[a-z0-9+_.-]*\d$")

# claim kinds firmbom does not read from binaries (CycloneDX component types)
_UNDETECTABLE_TYPES = {
    "data": "data",
    "machine-learning-model": "machine-learning model",
    "cryptographic-asset": "cryptographic asset",
    "device": "hardware device description",
    "platform": "platform description",
}
_HEADER_RE = re.compile(r"-(dev|devel|headers)$")
_STATIC_RE = re.compile(r"(-static|-staticdev)$|\.a$")
_DOC_RE = re.compile(r"-(doc|docs|man|info|locale|l10n|src)$")
_STRIP_SUFFIXES = ("-dev", "-devel", "-headers", "-bin")


# --- identity normalisation -------------------------------------------------------------------------

_SEP = re.compile(r"[_.\s]+")


def _nname(s: str) -> str:
    return _SEP.sub("-", s.strip().lower())


def purl_identity(purl: str | None) -> tuple[str, str, str] | None:
    """(type, namespace, name) of a purl, normalised. The version and qualifiers are not part of the identity."""
    pi = package_identity(purl)
    if not pi:
        return None
    kind, parts = pi
    if not parts or not parts[-1]:
        return None
    ns = "/".join(_nname(p) for p in parts[:-1])
    return kind.lower(), ns, _nname(parts[-1])


def _binary_name(pid: tuple[str, str, str] | None) -> str | None:
    """The binary package name of a purl identity (deb, rpm or apk), else None."""
    return pid[2] if pid and pid[0] in BINARY_PURL_TYPES else None


def _cnorm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower().replace("\\", ""))


def cpe_identity(cpe: str | None) -> tuple[str, str] | None:
    """(vendor, product) of a CPE 2.2 or 2.3 string, normalised. A wildcard vendor is the empty string."""
    if not cpe:
        return None
    if cpe.startswith("cpe:/"):
        parts = cpe[5:].split(":")
        if len(parts) < 3:
            return None
        vendor, product = parts[1], parts[2]
    elif cpe.startswith("cpe:2.3:"):
        parts = cpe.split(":")
        if len(parts) < 5:
            return None
        vendor, product = parts[3], parts[4]
    else:
        return None
    product_n = _cnorm(product)
    if not product_n or product_n == "any":
        return None
    vendor_n = _cnorm(vendor)
    return ("" if vendor_n == "any" else vendor_n), product_n


def _cpe_vendor_compatible(a: tuple[str, str], b: tuple[str, str]) -> bool:
    return a[1] == b[1] and (not a[0] or not b[0] or a[0] == b[0])


def _canon_map() -> dict[str, str]:
    out: dict[str, str] = {}
    for canon, aliases in ALIASES.items():
        base = _base(canon)
        for a in sorted(set(aliases) | {base}):
            out.setdefault(a, base)
    return out


_CANON = _canon_map()


def name_group(name: str | None) -> str:
    """The normalised name the alias machinery compares by: lib prefix, release digits and aliases dropped."""
    if not name or not name.strip():
        return ""
    key = _base(name)
    return _CANON.get(key, key)


def stripped_name(name: str) -> str:
    """The name without a development or binary package suffix (-dev, -devel, -headers, -bin)."""
    n = name.strip().lower()
    for suf in _STRIP_SUFFIXES:
        if n.endswith(suf) and len(n) > len(suf) + 1:
            return n[: -len(suf)]
    return n


def _strip_revision(s: str) -> str:
    """Drop an Alpine ``-rN`` or a distribution/release revision: the part after the last hyphen when it starts with a
    digit (Debian ``-1ubuntu1.30``, ``-1~deb13u1``, RPM ``-1.fc40``, a plain ``-2``). ``1.0-rc1`` keeps its suffix."""
    s = re.sub(r"-r\d+$", "", s)
    if "-" in s:
        head, tail = s.rsplit("-", 1)
        if tail[:1].isdigit():
            return head
    return s


def version_keys(v: str | None) -> set[str]:
    """The versions a version string may mean, for comparison: the epoch is dropped, the revision is dropped, and a
    build suffix is read both as a suffix (``6.5+20250216`` is ``6.5``) and as a part (it is ``6.5.20250216``).
    Two version strings are the same when their key sets meet."""
    if not v or not v.strip():
        return set()
    s = v.strip().lower()
    if ":" in s:
        s = s.split(":", 1)[1]
    return {_strip_revision(s.split("+", 1)[0]) or s, _strip_revision(s.replace("+", ".")) or s}


def _version_rel(claimed: str | None, binary: str | None) -> str:
    """same | unstated (no version claimed) | unknown (the binary shows none) | differs."""
    if not claimed or not claimed.strip():
        return "unstated"
    if not binary or not binary.strip():
        return "unknown"
    if claimed.strip() == binary.strip() or version_keys(claimed) & version_keys(binary):
        return "same"
    return "differs"


_REL_RANK = {"same": 0, "unstated": 0, "unknown": 1, "differs": 2}


def undetectable_reason(name: str, purl_name: str | None, kind: str | None, scope: str | None) -> str | None:
    """Why firmbom would not find a claim of this kind in a binary image, or None when it would (a generic rule on
    the CycloneDX scope, the component type and the package-name convention; never a named component)."""
    if scope == "excluded":
        return "test or build dependency (CycloneDX scope excluded): not shipped in the product"
    if kind in _UNDETECTABLE_TYPES:
        return f"{_UNDETECTABLE_TYPES[kind]}: not a file firmbom reads from binaries"
    n = (purl_name or name or "").strip().lower()
    if _HEADER_RE.search(n):
        return "header-only package (development files; no shipped binary carries them)"
    if _STATIC_RE.search(n):
        return "static library: its code is linked into programs and is not a file of its own"
    if n.endswith("-native"):
        return "host build tool (a -native recipe, not a program of the target)"
    if _DOC_RE.search(n):
        return "documentation, manual, locale or source package (no executable code)"
    return None


def kind_known_detectable(c: SbomComponent, pid: tuple[str, str, str] | None) -> bool:
    """Whether the claim itself shows a binary kind: a CycloneDX application, library or firmware with a file hash, a
    purl of a code-shipping ecosystem, or a shared-object name. Anything else is an unknown kind."""
    if c.type in ("application", "library", "firmware") and c.sha256:
        return True
    if pid and pid[0] in CODE_PURL_TYPES:
        return True
    names = [c.name] + ([pid[2]] if pid else [])
    return any(_SHARED_OBJECT_RE.search(n.strip().lower()) for n in names if n)


# --- the scan ---------------------------------------------------------------------------------------

@dataclass
class ScanComp:
    ref: str
    name: str
    version: str | None
    purl: str | None
    cpe: str | None
    type: str
    tier: str | None
    source: str | None
    evidence: list[dict[str, str]]
    pid: tuple[str, str, str] | None = None
    cid: tuple[str, str] | None = None
    groups: set[str] = field(default_factory=set)

    @property
    def lead(self) -> bool:
        return self.tier == LEAD

    @property
    def binary(self) -> str | None:
        return _binary_name(self.pid)


@dataclass
class ScanInput:
    name: str
    components: list[ScanComp]
    default_count: int
    lead_count: int
    file_hashes: dict[str, list[tuple[str, str | None]]]  # SHA-256 -> [(location, owning bom-ref or None)]
    vulnerability_counts: dict[str, int] | None  # bom-ref -> findings; None when the scan has no vulnerabilities
    source: str


def _evidence_rows(c: dict[str, Any]) -> list[dict[str, str]]:
    rows = []
    for e in c.get("evidence") or []:
        row = {"method": str(e.get("method") or "")}
        if e.get("location"):
            row["location"] = str(e["location"])
        rows.append(row)
    rows.sort(key=lambda r: (r.get("location", ""), r["method"]))
    return rows[:EVIDENCE_LIMIT]


def _scan_comp(c: dict[str, Any]) -> ScanComp:
    props = c.get("properties") or {}
    pid = purl_identity(c.get("purl"))
    src = props.get(SOURCE_PROPERTY) or None
    sc = ScanComp(ref=str(c.get("bom_ref") or c.get("purl") or c.get("name")), name=str(c.get("name") or ""),
                  version=c.get("version") or None, purl=c.get("purl") or None, cpe=c.get("cpe") or None,
                  type=str(c.get("type") or "library"), tier=props.get(TIER_PROPERTY), source=src,
                  evidence=_evidence_rows(c), pid=pid, cid=cpe_identity(c.get("cpe")))
    groups = {name_group(sc.name)}
    if pid:
        groups.add(name_group(pid[2]))
    if src:
        groups.add(name_group(src))
    sc.groups = {g for g in groups if g}
    return sc


def load_scan(path: Path) -> ScanInput:
    """A scan directory (its scan.json, and tree.jsonl when present) or a scan.json file."""
    p = Path(path)
    if p.is_dir():
        scan_path, tree_path = p / "scan.json", p / "tree.jsonl"
    else:
        scan_path, tree_path = p, p.parent / "tree.jsonl"
    doc = json.loads(scan_path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or not isinstance(doc.get("components"), list):
        raise ValueError(f"{scan_path}: not a firmbom scan.json (no components list)")
    comps = [_scan_comp(c) for c in doc["components"] if isinstance(c, dict)]
    comps.sort(key=lambda s: s.ref)
    hashes: dict[str, list[tuple[str, str | None]]] = {}
    if tree_path.is_file():
        with open(tree_path, encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                rec = json.loads(line)
                if rec.get("kind") != "file" or not rec.get("sha256"):
                    continue
                loc = str(rec.get("path") or "")
                hashes.setdefault(str(rec["sha256"]).lower(), []).append((loc, rec.get("component")))
    else:
        for c in doc["components"]:
            sha = ((c.get("hashes") or {}).get("SHA-256") or "").lower()
            if sha:
                loc = (c.get("files") or [""])[0]
                hashes.setdefault(sha, []).append((loc, c.get("bom_ref")))
    for lst in hashes.values():
        lst.sort(key=lambda t: (t[0], str(t[1])))
    vulns = None
    vdoc = doc.get("vulnerabilities")
    if isinstance(vdoc, dict) and isinstance(vdoc.get("findings"), list):
        vulns = {}
        for f in vdoc["findings"]:
            for ref in f.get("affects") or [f.get("component")]:
                if ref:
                    vulns[str(ref)] = vulns.get(str(ref), 0) + 1
    root = doc.get("root") or {}
    default = [c for c in comps if not c.lead]
    return ScanInput(name=str(root.get("name") or scan_path.parent.name), components=comps,
                     default_count=len(default), lead_count=len(comps) - len(default), file_hashes=hashes,
                     vulnerability_counts=vulns, source=scan_path.name)


# --- the supplier -----------------------------------------------------------------------------------

@dataclass
class Supplier:
    doc: SbomDoc
    info: dict[str, dict[str, str]]  # claim key -> {"scope": CycloneDX scope, "source_package": name}
    raw: dict[str, Any] | None  # the supplier JSON when CycloneDX (for annotations)


def load_supplier(path: Path) -> Supplier:
    doc = read_sbom(Path(path))
    info: dict[str, dict[str, str]] = {}
    raw = None
    if doc.format.startswith("cyclonedx"):
        raw = json.loads(Path(path).read_text(encoding="utf-8-sig"))

        def walk(cs: list[dict[str, Any]]) -> None:
            for c in cs or []:
                ref = c.get("bom-ref")
                if ref:
                    entry = {}
                    if c.get("scope"):
                        entry["scope"] = str(c["scope"])
                    for p in c.get("properties") or []:
                        if isinstance(p, dict) and p.get("name") == SOURCE_PROPERTY and p.get("value"):
                            entry["source_package"] = str(p["value"])
                    if entry:
                        info[str(ref)] = entry
                walk(c.get("components") or [])

        walk(raw.get("components") or [])
    return Supplier(doc=doc, info=info, raw=raw)


# --- matching ---------------------------------------------------------------------------------------

@dataclass
class _Claim:
    comp: SbomComponent
    pid: tuple[str, str, str] | None
    cid: tuple[str, str] | None
    groups: set[str]
    source_groups: set[str]
    stripped_groups: set[str]
    scope: str | None
    reason: str | None
    hash_hits: list[tuple[str, str | None]]

    @property
    def binary(self) -> str | None:
        return _binary_name(self.pid)


def _claim(c: SbomComponent, info: dict[str, str], scan: ScanInput) -> _Claim:
    pid = purl_identity(c.purl)
    purl_name = pid[2] if pid else None
    groups = {name_group(c.name)}
    if purl_name:
        groups.add(name_group(purl_name))
    source = info.get("source_package")
    source_groups = {name_group(source)} - groups if source else set()
    stripped = stripped_name(c.name)
    stripped_groups = {name_group(stripped)} - groups if stripped != c.name.strip().lower() else set()
    reason = undetectable_reason(c.name, purl_name, c.type, info.get("scope"))
    hits = scan.file_hashes.get((c.sha256 or "").lower(), []) if c.sha256 else []
    return _Claim(comp=c, pid=pid, cid=cpe_identity(c.cpe), groups={g for g in groups if g},
                  source_groups={g for g in source_groups if g}, stripped_groups={g for g in stripped_groups if g},
                  scope=info.get("scope"), reason=reason, hash_hits=hits)


def _level(cl: _Claim, s: ScanComp) -> int | None:
    """0 purl, 1 cpe, 2 name (the binary's name, source package or purl name), 3 the claim's source package,
    4 the claim's name without a -dev, -devel, -headers or -bin suffix. None: no identity match."""
    if cl.pid and s.pid and cl.pid == s.pid:
        return 0
    if cl.cid and s.cid and _cpe_vendor_compatible(cl.cid, s.cid):
        return 1
    if cl.groups & s.groups:
        return 2
    if cl.source_groups & s.groups:
        return 3
    if cl.stripped_groups & s.groups:
        return 4
    return None


def _ev(s: ScanComp) -> list[dict[str, str]]:
    return s.evidence


def _binary_block(s: ScanComp) -> dict[str, Any]:
    return {"bom_ref": s.ref, "name": s.name, "version": s.version, "purl": s.purl, "tier": s.tier or None,
            "evidence": _ev(s)}


def check(supplier: SbomDoc, scancomps: ScanInput, info: dict[str, dict[str, str]] | None = None,
          include_crypto: bool = False) -> dict[str, Any]:
    """The check of one supplier document against one scan. ``info`` is per claim key: ``scope`` (CycloneDX) and
    ``source_package`` (the claim's source package, when the supplier states it). Pure: the same inputs give the same
    result."""
    info = info or {}
    rows: list[dict[str, Any]] = []
    covered: set[str] = set()
    reason_counts: dict[str, int] = {}
    claim_groups: list[tuple[str, set[str]]] = []  # (claim name, its identity groups) for the reverse's source test
    for comp in sorted(supplier.components, key=lambda c: (c.key, c.name, c.version or "")):
        cl = _claim(comp, info.get(comp.key, {}), scancomps)
        claim_groups.append((comp.name, cl.groups | cl.source_groups))
        matches = []
        for s in scancomps.components:
            lvl = _level(cl, s)
            if lvl is not None:
                matches.append((lvl, s))
        # a -dev or -headers claim is not identified by its runtime package: only a purl, cpe or name counts
        usable = [(lvl, s) for lvl, s in matches if lvl <= STRONG_LEVELS or cl.reason is None]
        nonlead = [(lvl, s) for lvl, s in usable if not s.lead]
        leads = [(lvl, s) for lvl, s in usable if s.lead]
        row: dict[str, Any] = {"key": comp.key, "name": comp.name, "version": comp.version, "purl": comp.purl,
                               "cpe": comp.cpe, "type": comp.type, "sha256": comp.sha256, "matched_by": None,
                               "binary": None, "hash_match": None, "reason": None}
        if cl.hash_hits:
            loc, owner = cl.hash_hits[0]
            row["hash_match"] = {"location": loc, "owner": owner}
        if nonlead:
            # a candidate that agrees on the version decides for confirmed; else a candidate that shows another
            # version decides for version_differs (a version-less duplicate does not excuse it); else the binary
            # names the identity without a version and nothing contradicts the claim
            ranked = sorted(nonlead, key=lambda t: (_REL_RANK[_version_rel(comp.version, t[1].version)], t[0],
                                                    t[1].ref))
            agree = [t for t in ranked if _version_rel(comp.version, t[1].version) in ("same", "unstated")]
            differ = [t for t in ranked if _version_rel(comp.version, t[1].version) == "differs"]
            lvl, best = (agree or differ or ranked)[0]
            rel = _version_rel(comp.version, best.version)
            row["matched_by"] = MATCH_LEVELS[lvl]
            row["binary"] = _binary_block(best)
            for _, s in nonlead:
                # package level when both sides name a binary package: a sibling binary package does not account for
                # this one; a claim without binary identity (or a scan component without it) is product level
                if cl.binary and s.binary and cl.binary != s.binary:
                    continue
                covered.add(s.ref)
            if not agree and differ:
                row["verdict"] = VERSION_DIFFERS
                row["claimed_version"] = comp.version
                row["binary_version"] = best.version
                row["detail"] = (f"the binary shows {best.name} {best.version}; the supplier claims "
                                 f"{comp.version}")
            else:
                row["verdict"] = CONFIRMED
                note = ("" if rel in ("same", "unstated") else "; the binary states no version")
                note = "; no version claimed" if rel == "unstated" else note
                row["detail"] = f"the binary has {best.name} at {best.tier or 'default'} tier{note}"
        elif cl.hash_hits:
            row["verdict"] = HASH_MATCHES
            for _, owner in cl.hash_hits:
                if owner:
                    covered.update(s.ref for s in scancomps.components if s.ref == owner and not s.lead)
            row["detail"] = f"a file in the image has the claimed SHA-256 ({cl.hash_hits[0][0]})"
        elif leads:
            lvl, best = sorted(leads, key=lambda t: (t[0], t[1].ref))[0]
            row["verdict"] = LEAD_ONLY
            row["matched_by"] = MATCH_LEVELS[lvl]
            row["binary"] = _binary_block(best)
            row["detail"] = (f"only a {best.tier or 'lead'} names it ({best.name}); no identity is settled")
        elif cl.reason is not None:
            row["verdict"] = NOT_FOUND_UNDETECTABLE
            row["reason"] = cl.reason
            row["detail"] = f"not expected in a binary image: {cl.reason}"
            reason_counts[cl.reason] = reason_counts.get(cl.reason, 0) + 1
        else:
            known = kind_known_detectable(comp, cl.pid)
            row["verdict"] = NOT_FOUND
            row["kind_known_detectable"] = known
            row["detail"] = ("no file in the image identifies it; its kind is known to be a binary"
                             if known else "no file in the image identifies it; the claim does not show its kind "
                                           "(no evidence either way)")
        rows.append(row)

    missing: list[dict[str, Any]] = []
    crypto_not_in_sbom = 0
    for s in sorted(scancomps.components, key=lambda s: (s.name.lower(), s.version or "", s.ref)):
        if s.lead or s.ref in covered:
            continue
        crypto = s.type == CRYPTO_TYPE
        if crypto:
            crypto_not_in_sbom += 1
            if not include_crypto:
                continue
        count = None
        if scancomps.vulnerability_counts is not None:
            count = scancomps.vulnerability_counts.get(s.ref, 0)
        out = {"bom_ref": s.ref, "name": s.name, "version": s.version, "purl": s.purl, "type": s.type,
               "tier": s.tier or None, "evidence": _ev(s), "vulnerabilities": count,
               "verdict": MISSING_FROM_SBOM}
        if s.binary and s.source:
            # its binary package is not listed, but its source package is: the SBOM lists the product
            src = name_group(s.source)
            via = sorted(name for name, groups in claim_groups if src in groups)
            if via:
                out["verdict"] = MISSING_BINARY_PACKAGE
                out["listed_source"] = s.source
                out["via_claim"] = via[0]
        missing.append(out)

    verdicts = {v: sum(1 for r in rows if r["verdict"] == v) for v in VERDICTS}
    not_found_known = sum(1 for r in rows if r["verdict"] == NOT_FOUND and r.get("kind_known_detectable"))
    n = len(rows)
    summary = {
        "claims": n,
        "verdicts": verdicts,
        "confirmed_share": round(verdicts[CONFIRMED] / n, 3) if n else None,
        # a contradiction is a version the binary shows otherwise, or an absence where the claim shows a binary kind
        "contradicted": verdicts[VERSION_DIFFERS] + not_found_known,
        "not_found_kind_known": not_found_known,
        "no_evidence_kind_unknown": verdicts[NOT_FOUND] - not_found_known,
        "missing_from_sbom": sum(1 for m in missing if m["verdict"] == MISSING_FROM_SBOM),
        "missing_binary_package": sum(1 for m in missing if m["verdict"] == MISSING_BINARY_PACKAGE),
        "crypto_assets_not_in_sbom": crypto_not_in_sbom,
        "undetectable_reasons": dict(sorted(reason_counts.items())),
    }
    return {
        "supplier": {"name": supplier.name, "format": supplier.format, "components": len(supplier.components)},
        "scan": {"name": scancomps.name, "source": scancomps.source, "components": scancomps.default_count,
                 "leads_not_counted": scancomps.lead_count,
                 "vulnerability_findings": scancomps.vulnerability_counts is not None},
        "options": {"include_crypto": include_crypto},
        "summary": summary,
        "claims": sorted(rows, key=lambda r: (r["key"], r["name"], r["version"] or "")),
        "missing_from_sbom": missing,
    }


# --- rendering --------------------------------------------------------------------------------------

def _cell(v: Any) -> str:
    if v is None or v == "":
        return "-"
    return str(v).replace("|", "\\|").replace("\n", " ")


def to_markdown(result: dict[str, Any]) -> str:
    s = result["summary"]
    lines = [f"# Supplier SBOM check: {result['supplier']['name']} against {result['scan']['name']}", "",
             f"Supplier SBOM: {result['supplier']['format']}, {result['supplier']['components']} components. "
             f"Scan: {result['scan']['components']} components counted, {result['scan']['leads_not_counted']} "
             f"leads not counted.", "",
             "| verdict | claims |", "|---|---|"]
    for v in VERDICTS:
        lines.append(f"| {v} | {s['verdicts'][v]} |")
    share = "-" if s["confirmed_share"] is None else f"{s['confirmed_share'] * 100:.1f}%"
    lines += ["", f"Claims confirmed: {share} of {s['claims']}.",
              f"Contradicted: {s['contradicted']} (version differs, plus not found where the claim shows a binary "
              f"kind: {s['not_found_kind_known']}).",
              f"No evidence (kind unknown): {s['no_evidence_kind_unknown']}.",
              f"In the scan but not accounted for by the supplier SBOM: {s['missing_from_sbom']} components, "
              f"{s['missing_binary_package']} binary packages whose source the SBOM lists.",
              f"Cryptographic assets not in the SBOM: {s['crypto_assets_not_in_sbom']}"
              + ("" if result["options"]["include_crypto"] else " (not listed; --include-crypto lists them)")
              + ".", ""]
    for v in VERDICTS:
        rows = [r for r in result["claims"] if r["verdict"] == v]
        if not rows:
            continue
        lines += [f"## {v} ({len(rows)})", "", "| claim | version | binary | detail |", "|---|---|---|---|"]
        for r in rows:
            b = r.get("binary") or {}
            binary = f"{b.get('name', '')} {b.get('version') or ''}".strip() if b else "-"
            lines.append(f"| {_cell(r['name'])} | {_cell(r['version'])} | {_cell(binary)} | {_cell(r['detail'])} |")
        lines.append("")
    if result["missing_from_sbom"]:
        lines += [f"## missing from the SBOM ({len(result['missing_from_sbom'])})", "",
                  "| component | version | tier | verdict | listed source | vulnerabilities |",
                  "|---|---|---|---|---|---|"]
        for m in result["missing_from_sbom"]:
            lines.append(f"| {_cell(m['name'])} | {_cell(m['version'])} | {_cell(m['tier'])} | "
                         f"{_cell(m['verdict'])} | {_cell(m.get('listed_source'))} | {_cell(m['vulnerabilities'])} |")
        lines.append("")
    return "\n".join(lines)


# --- CycloneDX annotations --------------------------------------------------------------------------

def _reference_time(supplier: Supplier, scan_path: Path) -> str:
    """The document time for annotations: SOURCE_DATE_EPOCH, else the supplier's own timestamp, else the scan's
    recorded input time, else the epoch. Never the clock (the output must be byte-identical)."""
    from ..vex_io import iso_time
    sde = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if sde.isdigit():
        return iso_time(int(sde))
    stamp = str(((supplier.raw or {}).get("metadata") or {}).get("timestamp") or "")
    if stamp:
        return stamp if stamp.endswith("Z") else stamp + "Z"
    p = Path(scan_path)
    scan_json = p / "scan.json" if p.is_dir() else p
    try:
        doc = json.loads(scan_json.read_text(encoding="utf-8"))
        mtime = str(((doc.get("root") or {}).get("properties") or {}).get("firmbom:input_mtime", ""))
    except (OSError, ValueError):
        mtime = ""
    if mtime.isdigit():
        return iso_time(int(mtime))
    return iso_time(0)


def _walk_refs(components: list[dict[str, Any]]) -> set[str]:
    out: set[str] = set()
    for c in components or []:
        if c.get("bom-ref"):
            out.add(str(c["bom-ref"]))
        out |= _walk_refs(c.get("components") or [])
    return out


def annotate(supplier: Supplier, result: dict[str, Any], timestamp: str) -> dict[str, Any]:
    """The supplier's CycloneDX 1.6 document with one annotation per claim whose component has a bom-ref. The
    supplier's own content is kept; annotations are appended after any it already has."""
    if supplier.raw is None or supplier.doc.format != "cyclonedx-1.6":
        raise ValueError("annotations need a CycloneDX 1.6 supplier SBOM "
                         f"(this one is {supplier.doc.format})")
    doc = json.loads(json.dumps(supplier.raw))
    refs = _walk_refs(doc.get("components") or [])
    out = list(doc.get("annotations") or [])
    for r in result["claims"]:
        if r["key"] not in refs:
            continue
        text = f"firmbom supplier check: {r['verdict']}. {r['detail']}"
        out.append({"subjects": [r["key"]], "annotator": {"organization": {"name": "firmbom"}},
                    "timestamp": timestamp, "text": text})
    if out:
        doc["annotations"] = out
    return doc


def dump(obj: Any) -> str:
    return json.dumps(obj, indent=1, sort_keys=True, ensure_ascii=False) + "\n"


def run(supplier_path: Path, scan_path: Path, *, annotate_to: Path | None = None,
        include_crypto: bool = False) -> tuple[dict[str, Any], str | None]:
    """Load both inputs and check. Returns (result, annotated document as text or None)."""
    sup = load_supplier(supplier_path)
    scan = load_scan(scan_path)
    result = check(sup.doc, scan, sup.info, include_crypto=include_crypto)
    annotated = None
    if annotate_to is not None:
        ts = _reference_time(sup, scan_path)
        annotated = dump(annotate(sup, result, ts))
    return result, annotated
