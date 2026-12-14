"""Match SBOM components against the local vulnerability database.

- A distribution package is checked against its release's tracker using the feed's package name and version
  coordinates. The tracker can identify backported fixes. A missing package entry leaves coverage unknown.
- A language package (``pkg:pypi``, ``npm``, ``golang``, ``cargo``, ``maven``, ``gem``, ``composer``, ``nuget``,
  ``hex``, ``pub``) is looked up in its ecosystem's OSV advisories.
- Everything else with a CPE and a version (binaries identified by their own strings, OpenWrt and Yocto packages,
  kernels, RTOSes) is matched against NVD CPE criteria and CVE List V5 claims using the upstream version.
  NVD precedence applies when its criteria cover the same product and platform.

When no release is established, only supported candidate assessments can decide exposure.
"""

from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass, field
from functools import cmp_to_key, lru_cache
from typing import Any, Callable, Iterable

from ..core.identifiers import norm_hashes
from ..package_identity import deb_source, rpm_source
from . import product_map
from .versions import cmp_generic, cmp_semver, comparator, compare_ecosystem

_LANG_ECO = {"pypi": "PyPI", "npm": "npm", "golang": "Go", "cargo": "crates.io", "maven": "Maven",
             "gem": "RubyGems", "composer": "Packagist", "nuget": "NuGet", "hex": "Hex", "pub": "Pub"}
_ANY = ("*", "")


@dataclass
class Finding:
    id: str  # CVE id, or the advisory id when it has none (GHSA-..., PYSEC-...)
    component: str  # bom-ref of the component the finding is reported on
    name: str
    version: str
    source: str  # "nvd" or the OSV ecosystem ("Debian:12")
    advisories: list[str] = field(default_factory=list)  # OSV ids that state it (DEBIAN-CVE-..., DSA-..., GHSA-...)
    fixed: str | None = None  # published fixed release or inferred exclusive boundary
    basis: str = ""  # how the match was made, for the reader
    severity: str | None = None
    score: float | None = None
    vector: str | None = None
    rating_source: str | None = None
    cwes: list[str] = field(default_factory=list)
    description: str = ""
    kev: bool = False
    epss: float | None = None
    published: str | None = None
    # every component that ships the same vulnerable code (a kernel and its module packages, the binary
    # packages of one source package), the reported one first
    affects: list[str] = field(default_factory=list)
    # the vulnerable project as the source names it: the NVD product (the applicability checks look it up)
    project: str | None = None
    # VEX analysis when firmbom can show the component is not affected: {"state": "not_affected",
    # "justification": "code_not_present", "detail": ...} (a kernel CVE in code the kernel configuration leaves out)
    analysis: dict[str, str] | None = None
    # what each applicability check said (firmbom.applic): [{"layer", "check", "result", "detail", ...}]
    applicability: list[dict[str, Any]] = field(default_factory=list)
    # reachability signals: they rank a finding, they never decide it
    signals: dict[str, Any] | None = None
    # prioritisation (V6): EPSS percentile; CISA KEV due date and ransomware flag; public exploits ("exploitdb:<id>",
    # "metasploit:<module>"); the upstream project's release cycle of this component (endoflife.date)
    epss_percentile: float | None = None
    kev_due: str | None = None
    kev_ransomware: str | None = None
    exploits: list[str] = field(default_factory=list)
    eol: dict[str, Any] | None = None
    # V5: the other sources' claims on this version that disagree with the one reported (see _disagreements)
    range_disagreements: list[dict[str, Any]] = field(default_factory=list)
    # 1 = first to act on among the findings not marked not affected (see _priority_key)
    priority: int | None = None
    # an unversioned component matched on every release its fingerprint allows (version is then ""), oldest first
    candidate_versions: list[str] = field(default_factory=list)
    # V2/K5: a distribution's package matched on the release's candidate versions: "affected" when every candidate
    # has the CVE, "possibly_affected" when only some do (update level unknown); None for a single known version
    tier: str | None = None
    range_end: str | None = None  # exclusive range boundary, with no published fix attached to it
    has_upper_bound: bool = False  # an advisory supplies a bound, even if it supplies no usable fix version
    affected_versions: dict[str, str] | None = None  # installed versions that differ from the advisory lookup
    _targets: set[str] = field(default_factory=set, repr=False)

    def to_dict(self) -> dict[str, Any]:
        d = {k: v for k, v in self.__dict__.items() if not k.startswith("_") and v not in (None, "", [], False)}
        if self.fixed:
            d["fixed_in"] = self.fixed  # the same release as "fixed", under the name the outputs use
            d["fix_basis"] = "range_end" if self.fixed == self.range_end else "published"
            if self.source in ("nvd", "cve5") and d["fix_basis"] == "published":
                d["fixed_evidence"] = "published"  # distinguishes this from inferred fixes in older reports
            d.pop("has_upper_bound", None)  # the fixed version already describes the bound
        return d


@dataclass
class Subject:
    """What the matcher needs of a component."""
    ref: str
    name: str
    version: str | None
    purl: str | None
    cpe: str | None
    source_package: str | None = None
    upstream_version: str | None = None
    image: str | None = None
    # releases the binary's features allow when no version was established (firmbom:possible_versions)
    possible_versions: tuple[str, ...] = ()
    # the component's hashes as {algorithm: hex} (vex_io.norm_hashes); a VEX statement that names hashes is compared
    hashes: dict[str, str] | None = None
    changelog_cves: frozenset[str] = frozenset()  # CVEs the package's own changelog says it fixed
    # the versions a distribution's package recorded by its files (firmbom:recorded_versions, contradicted builds)
    recorded_versions: tuple[str, ...] = ()
    # K5: (ecosystem, source package) when the component is the distribution's build with an unknown update level;
    # its possible_versions are then the source versions the release ships with its upstream version
    distro_inferred: tuple[str, str] | None = None
    # the component came from a package database (a source package or a package-db evidence method): the gate the
    # reviewed product map follows too (compose._cpe_by_name); a file-named grouping is not judged by a name map
    package_db: bool = False
    source_version: str | None = None
    source_raw: str | None = None


def _purl_parts(purl: str) -> tuple[str, str, str, str | None, dict[str, str]] | None:
    m = re.match(r"^pkg:([a-z0-9.+-]+)/(.+?)(?:@([^?#]+))?(?:\?([^#]*))?(?:#.*)?$", purl or "")
    if not m:
        return None
    from urllib.parse import unquote
    t, path, ver, q = m.group(1), m.group(2), m.group(3), m.group(4)
    segs = [unquote(s) for s in path.split("/")]
    name = segs[-1]
    ns = "/".join(segs[:-1])
    quals = {}
    for kv in (q or "").split("&"):
        if "=" in kv:
            k, v = kv.split("=", 1)
            quals[k] = unquote(v)
    return t, ns, name, unquote(ver) if ver else None, quals


_DISTRO_PACKAGE_TYPES = ("deb", "apk", "rpm", "opkg", "alpm", "ebuild")


def _source_coordinate(subj: Subject, p: tuple) -> tuple[str | None, str | None, bool]:
    """Read source coordinates from inventory and supplier purls, including older scan reports."""
    kind, _ns, _name, _pver, quals = p
    name, version = subj.source_package, subj.source_version
    if kind == "rpm" and (subj.source_raw or (name or "").endswith(".rpm")):
        raw_name, raw_version, raw_release = rpm_source(subj.source_raw or name or "")
        if raw_name:
            if (name and not name.endswith(".rpm") and name != raw_name) or (
                    version and raw_version and version.split(":")[-1] != f"{raw_version}-{raw_release}"):
                return None, None, True
            name = raw_name
            version = version or f"{raw_version}-{raw_release}"
        elif name and name.endswith(".rpm"):
            name = None  # an older report stored the whole source tag here
    elif kind == "deb" and subj.source_raw:
        raw_name, raw_version = deb_source(subj.source_raw)
        if not raw_name or (name and name != raw_name) or (version and raw_version and version != raw_version):
            return None, None, True
        name, version = raw_name, version or raw_version
    other_name, _, other_version = (quals.get("upstream") or "").strip().partition("@")
    if (other_name and name and name != other_name) or (other_version and version and version != other_version):
        return None, None, True
    return name or other_name or None, version or other_version or None, False


class Matcher:
    def __init__(self, con: sqlite3.Connection):
        self.con = con
        self.ecosystems = {r[0] for r in con.execute("SELECT DISTINCT ecosystem FROM osv")}
        self._cve_cache: dict[str, tuple] = {}
        self.os_families: dict[str | None, set[str]] = {}  # per image: the OS families it runs (platform checks)
        self._tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self._exploit_cache: dict[str, list[str]] = {}
        self._eol_rows: dict[str, list[tuple]] = {}
        # CVEs some but not all of an unversioned component's candidate releases have (not reported; see candidates)
        self.candidate_partial = 0
        # CVEs every candidate release has but through a range with a lower bound (not reported; see candidates)
        self.candidate_lower_bound = 0
        # the day the endoflife.date document was retrieved: release status is judged as of that day, so a
        # build and its matches are the same on every run
        self._as_of = _feed_date(con, "source:eol.json")
        # V3: CVE List V5 claims the NVD's verdict disagreed with and that could not be reported on a finding (the
        # NVD has no affected release there); and the CVEs the NVD has a configuration for (computed on first need)
        self.cve5_unreported = 0
        self._cve5_cache: dict[str, tuple | None] = {}
        self._last_indeterminate: set[str] = set()
        self._last_conflicts: dict[str, list[dict[str, Any]]] = {}
        self._checking_target = False
        self._osv_packages: dict[tuple[str, str], bool] = {}

    def has_osv_package(self, ecosystem: str, name: str) -> bool:
        key = ecosystem, name
        if key not in self._osv_packages:
            self._osv_packages[key] = self.con.execute(
                "SELECT 1 FROM osv WHERE ecosystem=? AND name=? LIMIT 1", key).fetchone() is not None
        return self._osv_packages[key]

    def _kev_detail(self, cid: str) -> tuple[str | None, str | None]:
        if "kevx" not in self._tables:
            return None, None
        row = self.con.execute("SELECT due, ransomware FROM kevx WHERE cve=?", (cid,)).fetchone()
        return (row[0] or None, row[1] or None) if row else (None, None)

    def _exploits(self, cid: str) -> list[str]:
        if "exploit" not in self._tables:
            return []
        if cid not in self._exploit_cache:
            self._exploit_cache[cid] = [f"{s}:{r}" for s, r in self.con.execute(
                "SELECT DISTINCT source, ref FROM exploit WHERE cve=? ORDER BY source, ref", (cid,))]
        return self._exploit_cache[cid]

    def eol_status(self, subj: Subject, version: str | None) -> dict[str, Any] | None:
        """The release cycle of the component's upstream project that its version belongs to, and whether that
        cycle had reached end of life as of the feed's retrieval date (no "eol" key when that date is unknown)."""
        if not version or "eol" not in self._tables:
            return None
        product = _eol_product(subj)
        if product is None:
            return None
        if product not in self._eol_rows:
            self._eol_rows[product] = self.con.execute(
                "SELECT cycle, eol_from FROM eol WHERE product=?", (product,)).fetchall()
        nums = [int(x) for x in re.findall(r"\d+", version)]
        best = None
        for cycle, eol_from in self._eol_rows[product]:
            seg = [int(x) for x in re.findall(r"\d+", cycle or "")]
            if seg and nums[:len(seg)] == seg and (best is None or len(seg) > len(best[0])):
                best = (seg, cycle, eol_from)
        if best is None:
            return None
        _seg, cycle, eol_from = best
        out: dict[str, Any] = {"product": product, "cycle": cycle}
        if eol_from:
            out["eol_from"] = eol_from
        if self._as_of:
            out["eol"] = bool(eol_from) and eol_from <= self._as_of
        return out

    def annotate_eol(self, f: Finding, subj: Subject) -> None:
        """A distribution's package is supported by its distribution's tracker: no upstream release status is
        stated for it (only NVD- and language-ecosystem-matched components carry one)."""
        if f.source.split(":")[0] in _DISTRO_SOURCES:
            return
        st = self.eol_status(subj, f.version)
        if st:
            f.eol = st

    # ---- distribution context ----------------------------------------------------------------------------
    def distro_ecosystem(self, os_id: str | None, os_version: str | None) -> str | None:
        """The OSV ecosystem of a distribution release, when the database has it."""
        if not os_id or not os_version:
            return None
        os_id = os_id.lower()
        cands = []
        if os_id == "debian":
            m = re.match(r"(\d+)", os_version)
            if m:
                cands.append(f"Debian:{m.group(1)}")
        elif os_id == "ubuntu":
            m = re.match(r"(\d+\.\d+)", os_version)
            if m:
                cands += [f"Ubuntu:{m.group(1)}:LTS", f"Ubuntu:{m.group(1)}"]
        elif os_id == "alpine":
            m = re.match(r"(\d+\.\d+)", os_version)
            if m:
                cands.append(f"Alpine:v{m.group(1)}")
        elif os_id in ("almalinux", "rocky"):
            m = re.match(r"(\d+)", os_version)
            if m:
                cands.append(f"{'AlmaLinux' if os_id == 'almalinux' else 'Rocky Linux'}:{m.group(1)}")
        return next((c for c in cands if c in self.ecosystems), None)

    # ---- lookups -------------------------------------------------------------------------------------------
    def _cve(self, cid: str) -> tuple | None:
        if cid not in self._cve_cache:
            self._cve_cache[cid] = self.con.execute(
                "SELECT description, cvss3_score, cvss3_vector, cvss3_severity, cvss2_score, cwes, kev, epss, "
                "published, status, cvss2_vector, epss_percentile FROM cve WHERE id=?", (cid,)).fetchone()
        return self._cve_cache[cid]

    def _cve5(self, cid: str) -> tuple | None:
        """(description, score, vector, severity, rating source, cwes, published) from the CVE List V5, or None."""
        if "cve5" not in self._tables:
            return None
        if cid not in self._cve5_cache:
            row = self.con.execute("SELECT description, cvss_score, cvss_vector, cvss_severity, cvss_source, cwes, "
                                   "published FROM cve5 WHERE cve=?", (cid,)).fetchone()
            self._cve5_cache[cid] = row
        return self._cve5_cache[cid]

    def _cve5_claims(self, vendor: str, product: str, version: str) -> dict[str, list[dict[str, Any]]]:
        """V3: the CNA's and CISA's affected ranges for this vendor:product (CPE names, aliases included), per CVE,
        as claims on ``version``. Keep comparable rows with an unknown default for fix selection too."""
        out: dict[str, list[dict[str, Any]]] = {}
        for v, p in [(vendor, product), *_vendor_aliases().get((vendor, product), ())]:
            for cid, source, org, cv, cp, default, versions in self.con.execute(
                    "SELECT cve, source, org, cpe_vendor, cpe_product, default_status, versions FROM cve5_affected "
                    "WHERE cpe_vendor=? AND cpe_product=? ORDER BY cve, source, org, default_status, versions", (v, p)):
                entries = json.loads(versions or "[]")
                ok, end, text, lower, published, bounded = _cve5_row(version, default or "", entries)
                if ok is None:
                    self._last_indeterminate.add(cid)
                    if self._checking_target or _cve5_row(version, "unaffected", entries)[0] is None:
                        continue
                rng = f"cpe:2.3:*:{cv}:{cp} {text}"
                label = f"CNA {org}" if source == "CNA" else "CISA ADP"
                out.setdefault(cid, []).append({
                    "source": label, "affected": ok, "fixed": end if ok and published else None,
                    "range_end": end if ok and not published else None, "range": rng,
                    "basis": f"{label} affected range: {rng}", "lower": lower,
                    "bounded": bounded, "entries": entries, "default": default})
        return out

    def _enrich(self, f: Finding, osv_severity: str | None = None, osv_summary: str = "") -> Finding:
        if self._checking_target:
            return f
        row = self._cve(f.id) if f.id.startswith("CVE-") else None
        if f.id.startswith("CVE-"):
            f.exploits = self._exploits(f.id)
        if row:
            desc, s3, v3, sev3, s2, cwes, kev, epss, pub, _status, v2, pct = row
            f.epss_percentile = pct
            if kev:
                f.kev_due, f.kev_ransomware = self._kev_detail(f.id)
            f.description = desc or osv_summary
            if s3 is not None:
                f.score, f.vector = s3, v3
                f.severity = (sev3 or "").lower() or _severity(s3)
                f.rating_source = "NVD"
            elif s2 is not None:
                # only a CVSS v2 rating: v2 has its own bands (no "critical"; high from 7.0), and the vector
                # reported is the v2 vector the score belongs to
                f.score, f.vector = s2, v2
                f.severity = _severity_v2(s2)
                f.rating_source = "NVD (CVSS v2)"
            f.cwes = [c for c in (cwes or "").split(",") if c]
            f.kev = bool(kev)
            f.epss = epss
            f.published = pub
        else:
            f.description = osv_summary
            f.vector = osv_severity
            # V3: a CVE the NVD has no record of takes its description, dates and CVSS from the CVE List V5
            # (CISA's ADP rating first, then the CNA's), where that exists
            c5 = self._cve5(f.id) if f.id.startswith("CVE-") else None
            if c5:
                desc5, s5, v5, sev5, src5, cwes5, pub5 = c5
                f.description = desc5 or osv_summary
                f.published = pub5
                f.cwes = [c for c in (cwes5 or "").split(",") if c]
                if s5 is not None:
                    f.score, f.vector = s5, v5
                    f.severity = (sev5 or "").lower() or _severity(s5)
                    f.rating_source = src5
        if f.score is None and osv_severity:
            from cvss import CVSS2, CVSS3, CVSS4
            from cvss.exceptions import CVSSError

            f.vector = osv_severity
            if osv_severity.startswith("CVSS:4.0/"):
                calculator = CVSS4
            elif osv_severity.startswith(("CVSS:3.0/", "CVSS:3.1/")):
                calculator = CVSS3
            else:
                calculator = CVSS2
            try:
                rating = calculator(osv_severity)
                f.score = rating.scores()[0]
                f.severity = rating.severities()[0].lower()
                f.rating_source = "OSV"
            except CVSSError:
                pass
        return f

    def osv(self, subj: Subject, ecosystem: str, name: str, version: str) -> list[Finding]:
        def cmp(a, b):
            return compare_ecosystem(a, b, ecosystem)

        found: dict[str, Finding] = {}
        claims: dict[str, list[dict[str, Any]]] = {}
        records: dict[str, list[tuple[list[dict], list[str]]]] = {}
        targets: dict[str, set[str]] = {}
        bounded: set[str] = set()
        rows = self.con.execute("SELECT o.id, a.aliases, o.ranges, o.versions, a.summary, a.severity FROM osv o "
                                "JOIN advisory a ON a.id = o.id WHERE o.ecosystem=? AND o.name=? "
                                "ORDER BY o.id, o.ranges, o.versions",
                                (ecosystem, name)).fetchall()
        for rid, aliases, ranges, versions, summary, sev in rows:
            rng = json.loads(ranges)
            vers = json.loads(versions) if versions else []
            hit, fixed, has_bound = _osv_assessment(version, rng, vers, cmp)
            ids = [a for a in (aliases or "").split(",") if a] or [rid]
            ends = {e["fixed"] for r in rng for e in r.get("events") or []
                    if isinstance(e, dict) and isinstance(e.get("fixed"), str)}
            for cid in ids:
                if not self._checking_target:
                    claims.setdefault(cid, []).append({"source": rid, "affected": hit, "fixed": fixed,
                                                       "range": _range_text(rng, vers)})
                    records.setdefault(cid, []).append((rng, vers))
                    targets.setdefault(cid, set()).update(ends)
                    if has_bound:
                        bounded.add(cid)
                if hit is None:
                    self._last_indeterminate.add(cid)
            if not hit:
                continue
            for cid in ids:
                f = found.get(cid)
                if f is None:
                    f = Finding(cid, subj.ref, subj.name, version, ecosystem,
                                basis=f"{ecosystem} advisory for {name} {version}")
                    found[cid] = self._enrich(f, sev, summary)
                if rid not in f.advisories:
                    f.advisories.append(rid)
        if self._checking_target:
            return list(found.values())
        for cid, f in found.items():
            # SEMVER events also have their own order when the named ecosystem has no version comparator.
            schemes = {r.get("type") for ranges, _ in records[cid] for r in ranges}
            order = cmp_semver if schemes == {"SEMVER"} else cmp
            f._targets.update(x for x in targets[cid] if order(x, version) == 1)
            f.fixed = next((x for x in _sort_versions(f._targets, order)
                            if all(_osv_affected(x, rng, vers, cmp)[0] is False for rng, vers in records[cid])), None)
            f.has_upper_bound = cid in bounded or bool(f._targets)
            f.range_disagreements = _disagreements(claims.get(cid, []), f.fixed)
        return list(found.values())

    def nvd(self, subj: Subject, vendor: str, product: str, version: str) -> list[Finding]:
        found: dict[str, Finding] = {}
        cna: dict[str, dict] = {}
        self._last_conflicts = {}
        # for candidates(): per CVE found, the lower bounds of the ranges that make ``version`` affected, and the
        # CVEs counted in cve5_unreported by this call
        self._last_lower: dict[str, list[LowerBound]] = {}
        self._last_unreported: set[str] = set()
        if (vendor, product) == ("linux", "linux_kernel") and self._has("kver"):
            # the kernel CNA's own record decides: it lists the stable-branch fixes and is there before the NVD
            # has analysed the CVE
            cna = getattr(self, "_kernel_cna", None)
            if cna is None:  # read and parsed once per matcher: the rows do not depend on the candidate version
                cna = {}
                for cid, data in self.con.execute("SELECT cve, data FROM kver"):
                    rec = json.loads(data)
                    if _cna_usable(rec):  # else the NVD's criteria decide
                        cna[cid] = rec
                cna = dict(sorted(cna.items()))
                self._kernel_cna = cna
            for cid, rec in cna.items():
                hit, fixed, basis = _kernel_cna_affected(version, rec)
                if hit:
                    f = Finding(cid, subj.ref, subj.name, version, "nvd", fixed=fixed,
                                basis=f"Linux kernel CNA: {basis}")
                    if not self._checking_target:
                        f._targets.update(_kernel_cna_targets(version, rec))
                        f.has_upper_bound = bool(f._targets)
                        if fixed and _kernel_cna_affected(fixed, rec)[0]:
                            f.fixed = None
                            f.basis = f"Linux kernel CNA: {version} affected by overlapping branch ranges"
                    found[cid] = self._enrich(f)
                    self._last_lower.setdefault(cid, []).append(_LB_UNKNOWN)
        parts = re.split(r"(?<!\\):", subj.cpe or "")
        part = parts[2] if len(parts) > 2 else "*"
        target_sw = parts[10].lower() if len(parts) > 10 else "*"
        fams = self.os_families.get(subj.image) or set()
        rows = []
        for v, p in [(vendor, product), *_vendor_aliases().get((vendor, product), ())]:
            rows += [(v, p, *r) for r in self.con.execute(
                "SELECT cve, part, version, upd, vsi, vse, vei, vee, target_sw FROM cpe "
                "WHERE product=? AND vendor=? ORDER BY cve, part, version, upd, vsi, vse, vei, vee, target_sw",
                (p, v))]
        platforms = {}
        scopes_by_id: dict[str, list[str]] = {}
        scoped: set[str] = set()
        scope_unknown: set[str] = set()
        nvd_ranges: dict[str, list[tuple]] = {}
        nvd_claims: dict[str, list[dict[str, Any]]] = {}
        for v, p, cid, row_part, cv, upd, vsi, vse, vei, vee, tsw in rows:
            tsw = (tsw or "").lower()
            if part not in ("", "*") and row_part not in (part, "*", "", None):
                continue
            if tsw in _FOREIGN_TARGET_SW and tsw != target_sw and tsw not in fams:
                continue
            if tsw not in ("", "*", "-") and target_sw not in ("", "*", "-") and tsw != target_sw:
                continue
            scope_key = cid, v, p
            if scope_key not in platforms:
                platforms[scope_key] = [r[0] for r in self.con.execute(
                    "SELECT platforms FROM cpe_platform WHERE cve=? AND vendor=? AND product=? ORDER BY platforms",
                    scope_key)] if "cpe_platform" in self._tables else []
                scopes_by_id.setdefault(cid, []).extend(platforms[scope_key] or [""])
            scope = platforms[scope_key]
            criteria = cv, upd, vsi, vse, vei, vee
            ok, basis, endpoint = _cpe_affected(version, *criteria)
            if not _platform_mismatch(scope, fams):
                if _cpe_decidable(version, *criteria):
                    if _platform_established(scope, fams) and (tsw in ("", "*", "-") or tsw == target_sw or tsw in fams):
                        scoped.add(cid)
                    else:
                        scope_unknown.add(cid)
                    nvd_ranges.setdefault(cid, []).append(criteria)
                else:
                    scope_unknown.add(cid)
            if cid in cna:
                if self._checking_target and ok and not _platform_mismatch(scope, fams):
                    self._last_indeterminate.add(cid)
                nvd_claims.setdefault(cid, []).append({
                    "source": "NVD", "affected": ok, "fixed": None, "range_end": endpoint,
                    "range": f"cpe:2.3:*:{v}:{p} {_cpe_range(*criteria)}"})
                continue
            if not ok:
                continue
            self._last_lower.setdefault(cid, []).append(_cpe_lower(cv, upd, vsi, vse))
            f = found.get(cid)
            if f is None:
                found[cid] = f = self._enrich(Finding(cid, subj.ref, subj.name, version, "nvd",
                                                      basis=f"cpe:2.3:*:{vendor}:{product} {basis}"))
            if endpoint:
                f._targets.add(endpoint)
            f.has_upper_bound |= bool(vei or vee)
        for cid, f in found.items():
            if cid in cna and cid in nvd_claims:
                cna_claim = {"source": "Linux kernel CNA", "affected": True, "fixed": f.fixed, "range": f.basis}
                f.range_disagreements = _disagreements([cna_claim, *nvd_claims[cid]], f.fixed)
            if cid not in cna and not self._checking_target:
                for row in nvd_ranges.get(cid, ()):
                    if row[5] and row[0] in _ANY:
                        endpoint = row[5] + (row[1] if row[1] not in (*_ANY, "-", None) else "")
                        if cmp_generic(endpoint, version) > 0:
                            f._targets.add(endpoint)
                f.range_end = next((v for v in _sort_versions(f._targets, cmp_generic)
                                    if not any(_cpe_affected(v, *row)[0] for row in nvd_ranges.get(cid, ()))), None)
                f.fixed = f.range_end
        self._last_indeterminate.update(scope_unknown)
        # NVD precedence applies only when its range and platform cover this product.
        if "cve5_affected" in self._tables:
            scoped -= scope_unknown
            for cid, claims in sorted(self._cve5_claims(vendor, product, version).items()):
                aff = sorted((c for c in claims if c["affected"]), key=lambda c: c["source"])
                if cid in cna:
                    if self._checking_target and aff:
                        self._last_indeterminate.add(cid)
                    continue  # the kernel CNA's record decided the finding
                if cid in scoped:
                    f = found.get(cid)
                    if f is not None and not self._checking_target:
                        nvd_claim = {"source": "NVD", "affected": True, "fixed": None,
                                     "range_end": f.range_end, "range": f.basis}
                        f.range_disagreements = _disagreements([nvd_claim, *claims], f.range_end)
                        _select_cve5_fix(f, claims, nvd_ranges.get(cid, ()))
                    elif f is None and aff:
                        self.cve5_unreported += 1
                        self._last_unreported.add(cid)
                        self._last_indeterminate.add(cid)
                        self._last_conflicts[cid] = [
                            {"version": version, **{k: c[k] for k in ("source", "range", "affected")}} for c in aff]
                    continue
                if not aff:
                    continue
                self._last_lower[cid] = [c["lower"] for c in aff]
                f = self._enrich(Finding(cid, subj.ref, subj.name, version, "cve5", basis=aff[0]["basis"]))
                if not self._checking_target:
                    _select_cve5_fix(f, claims, nvd_ranges.get(cid, ()))
                    f.range_disagreements = _disagreements(claims, f.fixed)
                found[cid] = f
        if fams and found:
            for cid, f in found.items():
                if f.analysis or f.source == "cve5":
                    continue
                why = _platform_mismatch(scopes_by_id.get(cid, []), fams)
                if why:
                    # a step only: applic.decide derives the verdict (and none in applicability "off"), so the
                    # default verdict and the env-table check (applicability "all") are weighed in one place
                    f.applicability.append({"layer": "environment", "check": "platform-and", "result": "does_not_apply",
                                            "justification": "requires_environment", "detail": why})
        return list(found.values())

    def _has(self, table: str) -> bool:
        return self.con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone() \
            is not None

    # ---- a component ---------------------------------------------------------------------------------------
    def distro_keys(self, subj: Subject, eco: str) -> tuple[tuple, ...]:
        p = _purl_parts(subj.purl or "")
        if p is None or p[0] not in ("deb", "apk", "rpm"):
            return ()
        kind, _ns, name, pver, _quals = p
        binary = pver or subj.version
        source, source_version, conflict = _source_coordinate(subj, p)
        if conflict:
            return ()
        if kind == "deb" and not source_version and binary and re.search(r"\+b[0-9]+$", binary):
            return ()  # a binary-only rebuild needs the source version
        if kind == "rpm" and binary:
            binary_key = ("osv", eco, name, binary)
            if not source or source == name or not source_version:
                return (binary_key,)
            if ":" not in source_version and ":" in binary and binary.split(":", 1)[1] == source_version:
                source_version = binary  # same Version-Release, with the recorded epoch
            source_key = ("osv", eco, source, source_version)
            return (binary_key, source_key)
        if binary or source_version:
            return (("osv", eco, source or name, source_version or binary),)
        return ()

    def plan(self, subj: Subject, distro_eco: str | None) -> tuple[str, tuple | None]:
        """How a component is matched: ("osv"|"nvd", lookup key) or ("unversioned"|"unmatched", None).
        Components with the same key ship the same code and share their findings."""
        p = _purl_parts(subj.purl) if subj.purl else None
        if p:
            t, ns, name, pver, quals = p
            version = pver or subj.version
            if t in ("deb", "apk", "rpm") and distro_eco and distro_eco.split(":")[0].lower() == \
                    ("alpine" if t == "apk" else {"rocky": "rocky linux"}.get(ns.lower(), ns.lower())):
                keys = self.distro_keys(subj, distro_eco)
                if keys:
                    return "osv", next((k for k in keys if self.has_osv_package(k[1], k[2])), keys[0])
                src, _, conflict = _source_coordinate(subj, p)
                if conflict:
                    return "version_conflict", None
                if t == "deb" and not version and subj.possible_versions:
                    return "osv_candidates", ("osv_candidates", distro_eco, src or name, subj.possible_versions)
                if version:
                    return "no_source_version", None
            eco = _LANG_ECO.get(t)
            if eco and eco in self.ecosystems:
                if not version:
                    return "unversioned", None
                full = name
                if t == "maven" and ns:
                    full = f"{ns}:{name}"
                elif t in ("golang", "npm", "composer") and ns:
                    full = f"{ns}/{name}"
                return "osv", ("osv", eco, full, version)
        if subj.distro_inferred and subj.possible_versions:
            # K5: the distribution's build, update level unknown: its tracker decides, never NVD ranges by upstream
            eco, src = subj.distro_inferred
            return "osv_candidates", ("osv_candidates", eco, src, tuple(subj.possible_versions))
        if subj.version and subj.package_db:
            # V1: a package-database component the reviewed product map gives a distribution source package is judged
            # by its own distribution's tracker, before any NVD match by upstream version (false positives there)
            src = product_map.distro_source_for(subj.name)
            if src and distro_eco and distro_eco.split(":")[0].lower() == src[0]:
                if subj.source_package and subj.source_package != src[1]:
                    return "version_conflict", None
                return "osv", ("osv", distro_eco, src[1], subj.source_version or subj.version)
        nk = _nvd_key(subj)
        if nk is not None:
            if _cpe_version_evidence(subj)[1]:
                return "version_conflict", None
            if nk[3]:
                return "nvd", nk
            if subj.possible_versions:
                return "candidates", ("candidates", nk[1], nk[2], subj.possible_versions)
            return "unversioned", None
        if subj.version and subj.package_db:
            # V1: a package-database component the reviewed product map gives an OSV package is judged by that ecosystem
            osv = product_map.osv_for(subj.name)
            if osv and osv[0] in self.ecosystems:
                return "osv", ("osv", osv[0], osv[1], subj.version)
        return ("unversioned" if not subj.version else "unmatched"), None

    def candidates(self, subj: Subject, vendor: str, product: str, versions: tuple[str, ...],
                   floor: str | None = None) -> list[Finding]:
        """A component whose release is one of ``versions`` (fingerprint features) but not known: the CVEs that
        affect every one of them affect it, whichever it is. A CVE that only some candidates have is not reported
        (it is counted in the matcher's stats); the candidates can be too new (backports add a later release's
        features), never too old: the true release can be older than every candidate. So a CVE is reported only when
        a range that affects the newest candidate reaches down from there with no lower bound (or, given ``floor``,
        an oldest release the evidence establishes, with its lower bound at or below it); a bounded range could start
        above the true release (counted in candidate_lower_bound). A CVE List V5 claim the NVD contradicts is counted
        once in cve5_unreported however many candidates it has."""
        ordered = sorted(sorted(versions), key=cmp_to_key(cmp_generic))  # lexical presort: ties ("1.0", "1.0.0") stable
        per = []
        unreported: set[str] = set()
        conflicts: dict[str, list[dict[str, Any]]] = {}
        before = self.cve5_unreported
        newest_lower: dict[str, list[LowerBound]] = {}
        for v in ordered:
            per.append({f.id: f for f in self.nvd(subj, vendor, product, v)})
            unreported |= self._last_unreported
            for cid, claims in self._last_conflicts.items():
                conflicts.setdefault(cid, []).extend(claims)
            newest_lower = self._last_lower
        self.cve5_unreported = before + len(unreported)
        self._last_conflicts = conflicts
        common = set(per[0]).intersection(*per[1:]) if per else set()
        self.candidate_partial += len(set().union(*per) - common) if per else 0
        bounded = {cid for cid in common
                   if not any(_bound_at_or_below(lb, floor) for lb in newest_lower.get(cid, [_LB_UNKNOWN]))}
        self.candidate_lower_bound += len(bounded)
        common -= bounded
        shown = ", ".join(ordered) if len(ordered) <= 6 else f"{ordered[0]} … {ordered[-1]} ({len(ordered)} releases)"
        out = []
        for cid in sorted(common):
            f = per[-1][cid]  # the newest candidate's reading: its fixed release and range are the binding ones
            f.version = ""
            f.candidate_versions = list(ordered)
            f.basis = (f"affects every release the binary's fingerprint allows ({shown}); "
                       f"newest: {ordered[-1]} {f.basis}").strip()
            out.append(f)
        return out

    def nvd_key(self, subj: Subject) -> tuple | None:
        """The NVD lookup of a component's CPE and upstream version, whatever else plan() chose for it."""
        key = _nvd_key(subj)
        return key if key and key[3] else None

    def tracker_ids(self, ecosystem: str, name: str) -> set[str]:
        """Every CVE a distribution's tracker states for a package, whether its fix reaches a version or not."""
        ids: set[str] = set()
        for aliases, rid in self.con.execute("SELECT a.aliases, o.id FROM osv o JOIN advisory a ON a.id = o.id "
                                             "WHERE o.ecosystem=? AND o.name=?", (ecosystem, name)):
            ids.update(a for a in (aliases or "").split(",") if a)
            ids.add(rid)
        return ids

    def osv_candidates(self, subj: Subject, ecosystem: str, name: str, versions: tuple[str, ...]) -> list[Finding]:
        """A distribution's package whose release is one of ``versions`` (source versions): the tracker's advisories
        for each candidate. A CVE every candidate has is "affected" (fixed in none of them, or above the highest);
        one only some have is "possibly_affected" (the fix lies inside the candidate range: update level unknown).
        A CVE fixed at or below the lowest candidate is in no candidate's list, so it is not reported."""
        cmp = comparator(ecosystem)
        ordered = _sort_versions(versions, cmp)
        per =[{f.id: f for f in self.osv(subj, ecosystem, name, v)} for v in ordered]
        union = set().union(*per) if per else set()
        common = set(per[0]).intersection(*per[1:]) if per else set()
        shown = ", ".join(ordered) if len(ordered) <= 6 else f"{ordered[0]} … {ordered[-1]} ({len(ordered)} versions)"
        out = []
        for cid in sorted(union):
            newest = next(p[cid] for p in reversed(per) if cid in p)  # the newest candidate that has it
            newest.version = ""
            newest.candidate_versions = list(ordered)
            newest.tier = "affected" if cid in common else "possibly_affected"
            if newest.tier == "affected":
                newest.basis = (f"{ecosystem} advisory for {name}: affects every candidate ({shown}); "
                                f"{newest.basis}").strip()
            else:
                have = [v for v, p in zip(ordered, per) if cid in p]
                newest.basis = (f"{ecosystem} advisory for {name}: affects {', '.join(have)} of the candidates "
                                f"({shown}); the update level is unknown: possibly affected. {newest.basis}").strip()
            out.append(newest)
        return out

    def lookup(self, key: tuple, subj: Subject) -> list[Finding]:
        self._last_indeterminate = set()
        self._last_conflicts = {}
        if key[0] == "candidates":
            return self.candidates(subj, key[1], key[2], key[3])
        if key[0] == "osv_candidates":
            return self.osv_candidates(subj, key[1], key[2], key[3])
        if key[0] == "osv":
            found = self.osv(subj, key[1], key[2], key[3])
            if key[1].startswith("Alpine:"):
                found += self._alpine_unlisted(subj, key[1], key[2], {f.id for f in found})
            return found
        return self.nvd(subj, key[1], key[2], key[3])

    def blockers(self, key: tuple, subj: Subject) -> set[str]:
        """Recheck the original package or product lookup at a proposed release."""
        self._checking_target = True
        try:
            return {f.id for f in self.lookup(key, subj)} | self._last_indeterminate
        finally:
            self._checking_target = False

    def _alpine_unlisted(self, subj: Subject, ecosystem: str, name: str, have: set[str]) -> list[Finding]:
        """Alpine's security database (secfixes) lists only the CVEs Alpine has fixed: a CVE it does not list for
        the package is not known to be fixed. The NVD's verdict on the upstream release stands for those; a CVE
        Alpine lists is decided by Alpine (fixed at or before this package revision, or reported above)."""
        nk = _nvd_key(subj)
        if nk is None or not nk[3]:
            return []
        listed: set[str] = set()
        for rid, aliases in self.con.execute("SELECT o.id, a.aliases FROM osv o JOIN advisory a ON a.id = o.id "
                                             "WHERE o.ecosystem=? AND o.name=?", (ecosystem, name)):
            listed.add(rid)
            listed.update(a for a in (aliases or "").split(",") if a)
        out = []
        for f in self.nvd(subj, nk[1], nk[2], nk[3]):
            if f.id in listed or f.id in have:
                continue
            f.basis += f" (not in Alpine's security database for {name}: not known to be fixed)"
            out.append(f)
        return out


_LINUX_VENDORS = {"linux", "openwrt", "debian", "canonical", "alpinelinux", "redhat", "fedoraproject", "suse",
                  "opensuse", "yoctoproject", "archlinux", "gentoo", "buildroot", "centos", "rockylinux", "almalinux",
                  "oracle", "amazon", "linuxfoundation"}


def _os_family(part: str, vendor: str, product: str) -> str | None:
    """The operating-system family a CPE names (for NVD platform conditions), or None when it names none."""
    if part != "o":
        return None
    v, p = vendor.lower(), product.lower()
    if v == "microsoft" and p.startswith("windows"):
        return "windows"
    if v == "apple" and p.startswith(("mac_os", "macos", "iphone_os", "ipados", "watchos", "tvos", "visionos")):
        return "apple"
    if v == "google" and p.startswith("android"):
        return "android"
    if p.startswith("qnx") or v == "qnx":
        return "qnx"
    if (v, p) == ("linux", "linux_kernel") or v in _LINUX_VENDORS:
        return "linux"
    if v == "freebsd" or p == "freebsd":
        return "freebsd"
    return None


# os-release IDs of known families; any other ID names no family (it decides no platform condition)
_LINUX_DISTRO_IDS = {"debian", "ubuntu", "raspbian", "linuxmint", "pop", "kali", "devuan", "alpine", "postmarketos",
                     "rhel", "centos", "fedora", "rocky", "almalinux", "ol", "amzn", "sles", "sled", "opensuse",
                     "opensuse-leap", "opensuse-tumbleweed", "suse", "arch", "archarm", "manjaro", "gentoo", "void",
                     "nixos", "openwrt", "lede", "poky", "yocto", "buildroot", "photon", "mariner", "azurelinux",
                     "wrlinux", "openembedded", "slackware", "clear-linux-os", "chromeos", "endless", "tizen",
                     "webos", "openmandriva", "mageia", "solus", "rocky-linux", "cbl-mariner", "wolfi", "chainguard"}
_OTHER_DISTRO_IDS = {"android": "android", "freebsd": "freebsd", "qnx": "qnx", "netbsd": "netbsd",
                     "openbsd": "openbsd", "dragonfly": "dragonfly"}


def _distro_family(distro_id: str) -> str | None:
    d = distro_id.strip().lower()
    if not d:
        return None
    if d in _OTHER_DISTRO_IDS:
        return _OTHER_DISTRO_IDS[d]
    if d in _LINUX_DISTRO_IDS or "linux" in d:
        return "linux"
    return None


def image_os_families(subjects: Iterable[Subject], distro_ids: Iterable[str | None] = ()) -> set[str]:
    """OS families an image's identified components show (a kernel, an operating-system CPE, an os-release)."""
    fams: set[str] = set()
    for s in subjects:
        parts = re.split(r"(?<!\\):", s.cpe or "")
        if len(parts) >= 5:
            f = _os_family(parts[2], parts[3], parts[4])
            if f:
                fams.add(f)
    for d in distro_ids:
        f = _distro_family(d or "")
        if f:
            fams.add(f)
    if "android" in fams:
        fams.add("linux")
    return fams


def _nvd_key(subj: Subject) -> tuple[str, str, str, str | None] | None:
    """("nvd", vendor, product, version or None) from the component's CPE, or None without a usable CPE."""
    parts = re.split(r"(?<!\\):", subj.cpe or "")
    if len(parts) < 6 or any(x in ("", "*", "-") for x in parts[3:5]):
        return None
    version, conflict = _cpe_version_evidence(subj)
    return "nvd", parts[3].lower(), parts[4].lower(), None if conflict else version


def _cpe_version_evidence(subj: Subject) -> tuple[str | None, dict[str, str]]:
    parts = re.split(r"(?<!\\):", subj.cpe or "")
    if len(parts) < 6:
        return None, {}
    cver = parts[5].replace("\\", "")
    purl = _purl_parts(subj.purl or "")
    distribution = bool(purl and purl[0] in _DISTRO_PACKAGE_TYPES) or subj.package_db
    versions = {}
    if subj.upstream_version:
        versions["upstream"] = subj.upstream_version
    if cver not in ("*", "-", ""):
        versions["cpe"] = cver
    # A component release fills an unspecified CPE only when it looks like an upstream release.
    # Distro revisions, commits, and date-stamped snapshots require separate upstream evidence.
    if not distribution:
        semver = bool(purl and purl[0] in ("npm", "golang", "cargo", "hex", "pub"))
        for label, v in (("component", subj.version), ("purl", purl[3] if purl else None)):
            if v and _upstream_release(v, semver=semver):
                versions[label] = v
    if not versions or cver == "-" and "upstream" not in versions:
        return None, {}
    version = next(iter(versions.values()))

    def agrees(a: str, b: str) -> bool:
        if a.lower().removeprefix("v") == b.lower().removeprefix("v"):
            return True
        if cmp_semver(a, b) == 0:
            return True
        return all(re.fullmatch(r"v?[0-9]+(?:\.[0-9]+)*", v, re.I) for v in (a, b)) and cmp_generic(a, b) == 0

    update = parts[6].replace("\\", "") if len(parts) > 6 else "*"
    readings = [v for label, v in versions.items() if label != "cpe"]
    if (not all(agrees(readings[0], v) for v in readings[1:])
            or ("cpe" in versions and readings and not (agrees(cver, readings[0]) or
                (update not in ("*", "-", "") and agrees(cver + update, readings[0]))))):
        return None, versions
    return version, {}


def _upstream_release(version: str, *, semver: bool = False) -> bool:
    numbered = r"v?[0-9]{1,8}(?:\.[0-9]{1,8})*(?:[a-z]|p[0-9]+|[-_.]?(?:alpha|beta|rc|pre|dev)[.0-9]*)?"
    return bool(re.fullmatch(numbered, version, re.I) or (semver and cmp_semver(version, version) == 0))


def _platform_mismatch(rows: list[str], fams: set[str]) -> str | None:
    """Why a CVE does not apply on this image's OS families, or None. ``rows``: the platform alternatives of
    every NVD configuration naming the software (none recorded: any platform). Only operating systems of a
    known family decide; any other platform (a hardware model, an unknown OS) keeps the finding."""
    if not rows or "" in rows or not fams:
        return None
    alts = sorted({a for r in rows for a in r.split(",") if a})
    pf = set()
    for a in alts:
        q = a.split(":")
        f = _os_family(*q[:3]) if len(q) >= 3 else None
        if f is None:
            return None
        pf.add(f)
    if pf & fams:
        return None
    shown = ", ".join(alts[:4]) + (f" (+{len(alts) - 4} more)" if len(alts) > 4 else "")
    return (f"the NVD lists it only when running on {shown} (AND configuration); the image runs "
            f"{', '.join(sorted(fams))}")


def _platform_established(rows: list[str], fams: set[str]) -> bool:
    if not rows or "" in rows:
        return True
    for row in rows:
        for platform in row.split(","):
            parts = platform.split(":")
            if len(parts) >= 3 and _os_family(*parts[:3]) in fams:
                return True
    return False


@lru_cache(maxsize=1)
def _vendor_aliases() -> dict[tuple[str, str], list[tuple[str, str]]]:
    """vendor:product -> the other NVD names of the same project (data/cpe_vendor_aliases.json)."""
    from pathlib import Path
    raw = json.loads((Path(__file__).resolve().parent.parent / "data" / "cpe_vendor_aliases.json").read_text(encoding="utf-8"))
    graph = {}
    for key, values in raw.items():
        if key.startswith("_"):
            continue
        family = {tuple(a.lower().split(":", 1)) for a in (key, *values)}
        for member in family:
            graph.setdefault(member, set()).update(family)
    aliases = {}
    for member in sorted(graph):
        if member in aliases:
            continue
        group, pending = set(), {member}
        while pending:
            group.update(pending)
            pending = set().union(*(graph[m] for m in pending)) - group
        for m in group:
            aliases[m] = sorted(group - {m})
    return aliases


@lru_cache(maxsize=1)
def _also_table() -> list[tuple[str, list[tuple[str, str]]]]:
    from pathlib import Path
    raw = json.loads((Path(__file__).resolve().parent.parent / "data" / "cpe_also.json").read_text(encoding="utf-8"))
    return [(k.lower(), [tuple(a.split(":", 1)) for a in v]) for k, v in raw.items() if not k.startswith("_")]


def _also_cpes(name: str) -> list[tuple[str, str]]:
    """Further NVD products a package's one binary is built from (data/cpe_also.json, by name prefix)."""
    n = (name or "").lower()
    return [c for pre, cs in _also_table() if n == pre or n.startswith(pre + "-") for c in cs]


def _severity_v2(score: float) -> str:
    """CVSS v2 qualitative bands (NVD): low 0.0-3.9, medium 4.0-6.9, high 7.0-10.0."""
    return "high" if score >= 7.0 else ("medium" if score >= 4.0 else "low")


_FOREIGN_TARGET_SW = frozenset({
    "node.js", "nodejs", "wordpress", "joomla\\!", "joomla!", "drupal", "moodle", "magento", "jenkins",
    "windows", "microsoft_windows", "macos", "mac_os_x", "mac_os", "ios", "iphone_os", "ipados", "tvos", "watchos",
    "chrome", "firefox", "safari", "edge", "internet_explorer"})


def _severity(score: float | None) -> str | None:
    if score is None:
        return None
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "none"


_DISTRO_SOURCES = ("Debian", "Ubuntu", "Alpine", "AlmaLinux", "Rocky Linux", "Red Hat", "SUSE", "openSUSE")


def _feed_date(con: sqlite3.Connection, key: str) -> str | None:
    """The retrieval date a database records for one feed (its meta ``source:<file>`` entry)."""
    row = con.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    if not row:
        return None
    try:
        return json.loads(row[0]).get("retrieved") or None
    except (ValueError, AttributeError):
        return None


@lru_cache(maxsize=1)
def _eol_table() -> dict[str, str]:
    from .db import eol_products
    return {k.lower(): v for k, v in eol_products().items()}


def _eol_product(subj: Subject) -> str | None:
    """The endoflife.date product of a component: by its CPE product, its source package, then its name."""
    table = _eol_table()
    nk = _nvd_key(subj)
    for cand in (nk[2] if nk else None, subj.source_package, subj.name):
        if cand and cand.lower() in table:
            return table[cand.lower()]
    return None


def _range_text(ranges: list[dict], versions: list[str]) -> str:
    """An advisory's stated range as text for the reader (the events in the order the record lists them)."""
    parts = []
    for r in ranges:
        start = None
        for ev in r.get("events") or []:
            if not isinstance(ev, dict):
                continue
            if "introduced" in ev:
                start = str(ev["introduced"])
            elif "fixed" in ev:
                parts.append(f"[{start or '0'}, {ev['fixed']})")
                start = None
            elif "last_affected" in ev:
                parts.append(f"[{start or '0'}, {ev['last_affected']}]")
                start = None
            elif "limit" in ev:
                parts.append(f"< {ev['limit']}")
        if start is not None:
            parts.append(f"[{start}, ...)")
    if versions:
        parts.append("versions " + ", ".join(str(v) for v in versions[:5]) + (" ..." if len(versions) > 5 else ""))
    return "; ".join(parts) or "no range"


def _cpe_range(cv: str, upd: str, vsi, vse, vei, vee) -> str:
    cv = (cv or "").replace("\\", "")
    upd = (upd or "").replace("\\", "")
    if cv not in _ANY and cv != "-":
        return f"= {cv}" + (upd if upd not in _ANY and upd != "-" else "")
    lo = f">= {vsi}" if vsi else (f"> {vse}" if vse else "")
    hi = f"<= {vei}" if vei else (f"< {vee}" if vee else "")
    return " ".join(x for x in (lo, hi) if x) or "all versions"


def _disagreements(claims: list[dict[str, Any]], reported: str | None) -> list[dict[str, Any]]:
    """Report comparable claims that disagree on affected status or the endpoint."""
    if not claims:
        return []
    any_affected = any(c["affected"] is True for c in claims)
    out = []
    for c in claims:
        endpoint = c.get("fixed") or c.get("range_end")
        differs = (c["affected"] is False and any_affected) or (c["affected"] is True and endpoint != reported)
        if differs:
            entry: dict[str, Any] = {"source": c["source"], "range": c["range"], "affected": c["affected"]}
            if c.get("fixed"):
                entry["fixed"] = c["fixed"]
            if c.get("range_end"):
                entry["range_end"] = c["range_end"]
            out.append(entry)
    return sorted(out, key=lambda d: (d["source"], d["range"]))


def _priority_key(f: Finding) -> tuple:
    """The order to act in (a plain sort, no score): known exploited first, then a public exploit, then the EPSS
    percentile, then CVSS; ties by identifier, component and version."""
    return (0 if f.kev else 1, 0 if f.exploits else 1,
            -(f.epss_percentile if f.epss_percentile is not None else -1.0),
            -(f.score if f.score is not None else -1.0), f.id, f.component, f.version or "")


def _osv_intervals(events: list[dict], cmp) -> list[tuple[str, str, str | None]] | None:
    """Read each OSV interval, keeping its endpoint kind and list order."""
    intervals = []
    start = previous = None
    if not events:
        return None
    for event in events:
        if not isinstance(event, dict) or len(event) != 1:
            return None
        kind, value = next(iter(event.items()))
        if not isinstance(value, str) or not value or kind not in ("introduced", "fixed", "last_affected", "limit"):
            return None
        if kind == "introduced" and value == "0":
            if previous is not None:
                return None
        elif cmp(value, value) is None or (previous not in (None, "0") and cmp(value, previous) in (None, -1)):
            return None
        if kind == "introduced":
            if start is not None:
                return None
            start = value
        elif start is None:
            return None
        else:
            intervals.append((start, kind, value))
            start = None
        previous = value
    if start is not None:
        intervals.append((start, "", None))
    return intervals


def _osv_affected(version: str, ranges: list[dict], versions: list[str], cmp) -> tuple[bool | None, str | None]:
    return _osv_assessment(version, ranges, versions, cmp)[:2]


def _osv_assessment(version: str, ranges: list[dict], versions: list[str], cmp) -> tuple[bool | None, str | None, bool]:
    """Match the union of explicit releases and comparable intervals. None means indeterminate."""
    hits = []
    unknown = False
    for r in ranges:
        kind = r.get("type")
        rc = cmp_semver if kind == "SEMVER" else cmp if kind == "ECOSYSTEM" else None
        intervals = _osv_intervals(r.get("events") or [], rc) if rc and rc(version, version) is not None else None
        if intervals is None:
            unknown = True
            continue
        for start, end_kind, end in intervals:
            lower = 1 if start == "0" else rc(version, start)
            upper = rc(version, end) if end else -1
            if lower is None or upper is None:
                unknown = True
                continue
            if lower >= 0 and (upper < 0 or (upper == 0 and end_kind == "last_affected")):
                hits.append((end_kind, end))
    if hits or version in versions:
        fixed = next((end for kind, end in hits if kind == "fixed"), None)
        return True, fixed, any(end for _, end in hits)
    return (None if unknown else False), None, False


def _block_usable(b: dict) -> bool:
    return b.get("default") in ("affected", "unaffected") and any(
        re.match(r"\d", str(e.get("version") or "")) for e in b.get("versions") or [])


def _cna_usable(rec: dict) -> bool:
    """A CNA record states versions: a block with a known default and at least one numbered release."""
    return any(_block_usable(b) for b in rec.get("blocks") or [rec])


def _kernel_cna_affected(version: str, rec: dict) -> tuple[bool, str | None, str]:
    """Whether a kernel release is affected under the Linux kernel CNA's record: affected when any of its blocks
    says so (one block follows the bug from mainline on, another lists stable releases a backport broke)."""
    hits = [r for b in (rec.get("blocks") or [rec]) if _block_usable(b) for r in [_cna_block(version, b)] if r[0]]
    if not hits:
        return False, None, ""
    return next((h for h in hits if h[1]), hits[0])


def _kernel_cna_targets(version: str, rec: dict) -> set[str]:
    """Keep the recorded fixed releases on each branch for target verification."""
    return {v for b in rec.get("blocks") or [rec] if _block_usable(b)
            for e in b.get("versions") or [] if e.get("status") == "unaffected"
            for v in [e.get("version")] if _cve5_bound(v) and cmp_generic(v, version) > 0}


def _cna_block(version: str, rec: dict) -> tuple[bool, str | None, str]:
    """One block of version entries: affected or not, the release that fixes it on its branch (or in mainline),
    and how. Entries: ``{"version": "0", "lessThan": "6.8", "status":
    "unaffected"}`` (before the bug), ``{"version": "6.9.6", "lessThanOrEqual": "6.9.*", ...}`` (fixed on the
    6.9 branch from 6.9.6), ``{"version": "6.10", "lessThanOrEqual": "*", ...}`` (fixed in mainline 6.10)."""
    m = re.match(r"\d+\.\d+(?:\.\d+)?", version or "")
    if not m:
        return False, None, ""
    v = m.group(0)
    branch = ".".join(v.split(".")[:2])
    fixed = None
    mainline_fix = None

    def within(e: dict) -> bool:
        lo, lt, le = e.get("version", "0"), e.get("lessThan"), e.get("lessThanOrEqual")
        if lt and lt.endswith("*"):  # older records put the branch wildcard in lessThan ("4.9.*")
            lt, le = None, lt
        if lo != "0" and cmp_generic(v, lo) < 0:
            return False
        if lt:
            return cmp_generic(v, lt) < 0
        if le == "*":
            return True
        if le and le.endswith(".*"):
            pre = le[:-2]
            return v == pre or v.startswith(pre + ".")
        if le:
            return cmp_generic(v, le) <= 0
        return cmp_generic(v, lo) == 0

    for e in rec.get("versions") or []:
        if e.get("status") != "unaffected":
            continue
        if within(e):
            return False, None, ""
        le = e.get("lessThanOrEqual") or (e.get("lessThan") if (e.get("lessThan") or "").endswith("*") else "")
        if le.endswith(".*") and le[:-2] == branch:
            fixed = e.get("version")
        elif le == "*":
            mainline_fix = e.get("version") if mainline_fix is None or cmp_generic(e["version"], mainline_fix) < 0 \
                else mainline_fix
    if rec.get("default") != "affected":
        if not any(e.get("status") == "affected" and (e.get("lessThan") or e.get("lessThanOrEqual")) and within(e)
                   for e in rec.get("versions") or []):
            return False, None, ""
    fixed = fixed or mainline_fix
    return True, fixed, (f"{v} affected, fixed in {fixed}" if fixed else f"{v} affected, no fixed release listed")


def _cpe_lower(cv: str, upd: str, vsi, vse) -> LowerBound:
    """The lower bound of one NVD CPE criterion's range: its stated version, versionStart*, or none."""
    cv = (cv or "").replace("\\", "")
    if cv not in _ANY:
        upd = (upd or "").replace("\\", "")
        return cv + (upd if upd not in _ANY and upd != "-" else ""), True
    if vsi:
        return vsi, True
    if vse:
        return vse, False
    return None


def _cpe_affected(version: str, cv: str, upd: str, vsi, vse, vei, vee) -> tuple[bool, str, str | None]:
    """Whether a version matches an NVD criterion, its displayed range and any exclusive upper boundary."""
    cv = (cv or "").replace("\\", "")
    upd = (upd or "").replace("\\", "")
    if cv == "-":
        return False, "", None
    if cv not in _ANY:
        stated = cv + (upd if upd not in _ANY and upd != "-" else "")
        if cmp_generic(version, stated) == 0 or version.lower() == stated.lower():
            return True, f"= {stated}", None
        return False, "", None
    if not (vsi or vse or vei or vee):
        return False, "", None  # every version: NVD's way of saying "unknown", too broad to report
    if not re.match(r"(?i)v?\d", version):
        return False, "", None  # a snapshot or code name ("git-19.020.41695-6f6641d") has no place in a range
    if upd not in _ANY and upd != "-" and (vei or vee):
        # NVD puts a pre-release of the range end in the update field: dnsmasq:*:rc3 with versionEndIncluding
        # 2.73 means "up to 2.73rc3", so the release 2.73 itself is outside
        vei = vei + upd if vei else vei
        vee = vee + upd if vee else vee
    if vsi and cmp_generic(version, vsi) < 0:
        return False, "", None
    if vse and cmp_generic(version, vse) <= 0:
        return False, "", None
    if vei and cmp_generic(version, vei) > 0:
        return False, "", None
    if vee and cmp_generic(version, vee) >= 0:
        return False, "", None
    lo = f">= {vsi}" if vsi else (f"> {vse}" if vse else "")
    hi = f"<= {vei}" if vei else (f"< {vee}" if vee else "")
    return True, " ".join(x for x in (lo, hi) if x), vee


def _cpe_decidable(version: str, cv: str, upd: str, vsi, vse, vei, vee) -> bool:
    if cv not in (*_ANY, "-", None):
        return not any(x in cv for x in "*?") and _upstream_release(version, semver=True)
    bounds = [v for v in (vsi, vse, vei, vee) if v]
    return bool(bounds) and all(re.match(r"v?[0-9]", v, re.I) and not any(x in v for x in "*?")
                                for v in (version, *bounds))


def _sort_versions(versions: Iterable[str], cmp) -> list[str]:
    return sorted(sorted(set(versions)), key=cmp_to_key(lambda a, b: cmp(a, b) or 0))


_CVE5_RANGE_TYPES = ("semver", "custom")
_CVE5_NO_ORDER = ("git", "original_commit_id", "original_commit_for_fix")  # commit ids: no order, no claim


def _cve5_bound(x: Any) -> bool:
    """A version string firmbom can order: numeric, with no wildcard."""
    return isinstance(x, str) and bool(re.match(r"v?[0-9]", x, re.I)) and "*" not in x and "?" not in x


# A range's lower bound as (release, inclusive), None for no lower bound, or _LB_UNKNOWN when the source's verdict
# does not say where the affected releases start (a default status, the kernel CNA's branch blocks).
LowerBound = tuple[str, bool] | None
_LB_UNKNOWN: tuple[str, bool] = ("", False)


def _lower_bound_text(lower: LowerBound) -> str:
    if lower is None:
        return "none"
    if lower == _LB_UNKNOWN:
        return "unknown"
    return (">= " if lower[1] else "> ") + lower[0]


def _cve5_row_verdict(version: str, default: str, entries: list) -> tuple[bool | None, str | None, str]:
    """One CNA or CISA ADP affected row against one release: (affected, the fix that ends its range, range text),
    or (None, None, "") when the row does not decide. A version entry the release falls in decides: "affected"
    lists the fix (its lessThan), "unaffected" clears it; a release no entry covers takes the row's defaultStatus
    (none, or "unknown", abstains). An entry's ``changes`` ([{"at": "1.5", "status": "unaffected"}]) set the status
    from their release on, ordered under the entry's versionType: the release takes the last change at or before
    it (else the entry's status), and its fix is the first later "unaffected" change (else lessThan). Abstain
    conditions, all conservative: a release or an entry version that is not numeric, an entry with no comparable
    versionType (a range needs semver or custom; a commit id never orders), a change that cannot be ordered or that
    is on a single-version entry, an "unknown" entry the release falls in, two entries deciding oppositely, and a
    row with no entries."""
    return _cve5_row(version, default, entries)[:3]


def _cve5_semver(a: str, b: str) -> int | None:
    # Some CNA records label shortened numeric releases as semver. Pad only the bare numeric form.
    def padded(v):
        if re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", v):
            return v + ".0" * (2 - v.count("."))
        return v

    return cmp_semver(padded(a), padded(b))


def _select_cve5_fix(f: Finding, claims: list[dict], nvd_ranges: Iterable[tuple]) -> None:
    """Use a named fix or a boundary outside the known ranges. Remediation also checks abstentions."""
    published = set()
    boundaries = set(f._targets)
    for claim in claims:
        f.has_upper_bound |= claim["bounded"]
        for entry in claim["entries"]:
            if entry["status"] == "affected":
                boundaries.add(entry.get("lessThan"))
            if entry["status"] == "unaffected":
                published.add(entry["version"])
            published.update(c["at"] for c in entry.get("changes") or [] if c["status"] == "unaffected")
    f._targets.update(v for v in published | boundaries if _cve5_bound(v) and cmp_generic(v, f.version) > 0)
    f.fixed = f.range_end = None
    for v in _sort_versions(f._targets, cmp_generic):
        if any(_cpe_affected(v, *row)[0] for row in nvd_ranges):
            continue
        # An unlisted release can be outside a stated range even if its actual status is unknown.
        if any(_cve5_row(v, c["default"] if c["default"] == "affected" else "unaffected", c["entries"])[0]
               is not False for c in claims):
            continue
        explicit = v in published and any(_cve5_row(v, "unknown", c["entries"])[0] is False for c in claims)
        if explicit or v in boundaries:
            f.fixed = v
            f.range_end = None if explicit else v
            break


def _cve5_row(version: str, default: str, entries: list) -> tuple[bool | None, str | None, str, LowerBound, bool, bool]:
    """The verdict, candidate endpoint, range text, lower bound, and whether the endpoint states unaffected."""
    abstain = (None, None, "", None, False, False)
    if not _cve5_bound(version) or not entries:
        return abstain
    hit_aff: list[tuple[str | None, str, LowerBound, bool, bool]] = []
    hit_una: list[tuple[str | None, str, LowerBound, bool, bool]] = []
    for e in entries:
        if not isinstance(e, dict):
            return abstain
        status, lo = e.get("status"), e.get("version")
        kind = e.get("versionType")
        cmp = _cve5_semver if kind == "semver" else cmp_generic
        lt, le = e.get("lessThan"), e.get("lessThanOrEqual")
        if status not in ("affected", "unaffected", "unknown") or not _cve5_bound(lo):
            return abstain
        if any(cmp(v, v) is None for v in (version, lo)):
            return abstain
        published = False
        lower: LowerBound = None if re.fullmatch(r"0+(?:\.0+)*", lo) else (lo, True)
        if lt is not None or le is not None:
            if kind not in _CVE5_RANGE_TYPES or (lt is not None and le is not None):
                return abstain
            if not all(_cve5_bound(b) and cmp(b, b) is not None for b in (lt, le) if b is not None):
                return abstain
            inside = (lo == "0" or cmp(version, lo) >= 0) and (
                cmp(version, lt) < 0 if lt is not None else cmp(version, le) <= 0)
            text = f">= {lo}, " + (f"< {lt}" if lt is not None else f"<= {le}")
            fix = lt
            changes = e.get("changes")
            if changes is not None:
                # status changes inside the range ({"at": "1.5", "status": "unaffected"}: fixed from 1.5), ordered
                # by the entry's versionType (checked above); a change firmbom cannot order abstains
                if not isinstance(changes, list) or not all(
                        isinstance(c, dict) and _cve5_bound(c.get("at"))
                        and cmp(c["at"], c["at"]) is not None
                        and c.get("status") in ("affected", "unaffected", "unknown") for c in changes):
                    return abstain
                changes = sorted(sorted(changes, key=lambda c: (str(c["at"]), c["status"])),
                                 key=cmp_to_key(lambda a, b: cmp(a["at"], b["at"])))
                if inside:
                    for c in changes:
                        if cmp(version, c["at"]) >= 0:
                            status = c["status"]
                            lower = (c["at"], True)  # the status the release has starts here
                    later = [c["at"] for c in changes
                             if cmp(c["at"], version) > 0 and c["status"] == "unaffected"
                             and (cmp(c["at"], lt) < 0 if lt is not None else cmp(c["at"], le) <= 0)]
                    fix = later[0] if later else lt
                    published = bool(later)
                if changes:
                    text += " (" + ", ".join(f"{c['status']} from {c['at']}" for c in changes) + ")"
        else:
            if kind in _CVE5_NO_ORDER or e.get("changes"):
                return abstain  # changes need a range to apply to
            inside = cmp(version, lo) == 0
            text = f"= {lo}"
            fix = None
            lower = (lo, True)
        if not inside:
            continue
        if status == "unknown":
            return abstain
        (hit_aff if status == "affected" else hit_una).append((fix, text, lower, published, bool(lt or le)))
    if hit_aff and hit_una:
        return abstain
    if hit_una:
        return False, None, "; ".join(h[1] for h in hit_una), None, False, False
    if hit_aff:
        fixes = [h[0] for h in hit_aff if h[0] is not None]
        fixed = _sort_versions(fixes, cmp_generic)[-1] if len(fixes) == len(hit_aff) else None
        return (True, fixed, "; ".join(h[1] for h in hit_aff), _lowest_bound([h[2] for h in hit_aff]),
                bool(fixed) and any(h[0] == fixed and h[3] for h in hit_aff), any(h[4] for h in hit_aff))
    if default == "affected":
        return True, None, "release not listed, default status affected", _LB_UNKNOWN, False, False
    if default == "unaffected":
        return False, None, "release not listed, default status unaffected", None, False, False
    return abstain


def _lowest_bound(bounds: list[LowerBound]) -> LowerBound:
    """The lowest of several ranges' lower bounds that all include one release (None, no bound, is lowest)."""
    if not bounds or any(b is None for b in bounds):
        return None
    known = [b for b in bounds if b != _LB_UNKNOWN]
    if not known:
        return _LB_UNKNOWN
    return min(known, key=cmp_to_key(lambda a, b: cmp_generic(a[0], b[0]) or (int(b[1]) - int(a[1]))
                                      or (a[0] > b[0]) - (a[0] < b[0])))


def _bound_at_or_below(lower: LowerBound, floor: str | None) -> bool:
    """Whether a range with this lower bound includes every release from ``floor`` up (no floor: only an unbounded
    range does)."""
    if lower is None:
        return True
    if lower == _LB_UNKNOWN or floor is None:
        return False
    c = cmp_generic(lower[0], floor)
    return c < 0 or (c == 0 and lower[1])


MAX_CANDIDATES = 40  # more possible releases than this is no reading of the version at all


def _possible_versions(raw: str | None) -> tuple[str, ...]:
    vs = sorted({v.strip() for v in (raw or "").split(",") if v.strip()})
    return tuple(vs) if 0 < len(vs) <= MAX_CANDIDATES else ()


def subjects_from_components(components: Iterable) -> tuple[list[Subject], dict[str, Any]]:
    """Subjects from firmbom components (model objects or scan.json dicts), and the image's distribution."""
    subs = []
    os_id = os_ver = None
    distributions = {}
    for c in components:
        get = c.get if isinstance(c, dict) else (lambda k, _c=c: getattr(_c, k, None))
        props = get("properties") or {}
        image = props.get("firmbom:image")
        if get("type") == "operating-system" and props.get("firmbom:os_id"):
            distro = (props["firmbom:os_id"], get("version"))
            if image:
                distributions.setdefault(image, distro)
            elif os_id is None:
                os_id, os_ver = distro
        if get("type") == "cryptographic-asset":
            continue
        methods = [(e.get("method") if isinstance(e, dict) else getattr(e, "method", None)) or ""
                   for e in (get("evidence") or [])]
        subs.append(Subject(ref=get("bom_ref"), name=get("name"), version=get("version"), purl=get("purl"),
                            cpe=get("cpe"), source_package=props.get("firmbom:source_package"),
                            source_version=props.get("firmbom:source_version"),
                            source_raw=props.get("firmbom:rpm_sourcerpm") or props.get("firmbom:deb_source"),
                            upstream_version=props.get("firmbom:upstream_version"), image=image,
                            possible_versions=_possible_versions(props.get("firmbom:possible_versions")),
                            hashes=norm_hashes(get("hashes")) or None,
                            changelog_cves=frozenset((props.get("firmbom:changelog_cves") or "").split()),
                            recorded_versions=_csv(props.get("firmbom:recorded_versions")),
                            package_db=bool(props.get("firmbom:source_package")) or
                            any(str(m).startswith("package-db:") for m in methods)))
    return subs, {"os_id": os_id, "os_version": os_ver, "distributions": distributions}


def _purl_distro(subjects: Iterable[Subject]) -> tuple[str | None, str | None]:
    """The distribution release the SBOM's distribution packages name in their purls' "distro" qualifier
    ("debian-12", "ubuntu-24.04", "alpine-3.20.3"), when it does not list the operating system itself: the most
    frequent one."""
    from collections import Counter

    seen: Counter = Counter()
    for s in subjects:
        p = _purl_parts(s.purl) if s.purl else None
        if p and p[0] in ("deb", "apk"):
            dm = re.match(r"^([a-z][a-z0-9]*)-(\d[\w.]*)$", (p[4].get("distro") or "").strip().lower())
            if dm:
                seen[(dm.group(1), dm.group(2))] += 1
    if not seen:
        return None, None
    return min(seen.items(), key=lambda kv: (-kv[1], kv[0]))[0]


def match_all(con: sqlite3.Connection, subjects: list[Subject], os_id: str | None = None,
              os_version: str | None = None, kernel_configs: list[dict] | None = None,
              vex: list[dict] | None = None, distributions: dict | None = None, applicability: str = "standard",
              facts: Any = None, trust_configured: bool = False,
              distro_shipped: dict[str, set[str]] | None = None,
              plans: dict[str, str] | None = None) -> dict[str, Any]:
    """``applicability`` picks the checks that may rule a finding out (firmbom.applic.MODES); ``facts`` is what
    the scan recorded for them (firmbom.applic.Facts; built from ``kernel_configs`` when absent).
    ``distro_shipped``: source package -> the source versions the identified release ships (K5, see
    infer_distribution); None when the release's package set is not known. ``plans``: when given, filled with
    each subject's match plan (component bom-ref -> how it was matched, see Matcher.plan)."""
    from .. import applic
    from .vex import apply_vex, suppressed

    m = Matcher(con)
    if not os_id:
        os_id, os_version = _purl_distro(subjects)
    eco = m.distro_ecosystem(os_id, os_version)
    image_ecosystems = {k: m.distro_ecosystem(*v) for k, v in (distributions or {}).items()}
    by_image: dict[str | None, list[Subject]] = {}
    for s in subjects:
        by_image.setdefault(s.image, []).append(s)
    for img, subs in by_image.items():
        distro = (distributions or {}).get(img, (None, None))[0] if img else os_id
        m.os_families[img] = image_os_families(subs, [distro])
    findings: list[Finding] = []
    stats = {"components": 0, "matched_osv": 0, "matched_nvd": 0, "unversioned": 0, "not_covered": 0}
    groups: dict[tuple, list[Subject]] = {}
    lookup_keys: dict[str, list[tuple]] = {}
    version_issues = []
    indeterminate = []
    cve5_conflicts = []
    versionless: dict[str, Subject] = {}  # W6: no release established, so no affected finding (see needs_version)
    if distro_shipped:
        stats["distro_inferred"] = infer_distribution(subjects, distro_shipped,
                                                      lambda s: image_ecosystems.get(s.image, eco))
    for s in subjects:
        stats["components"] += 1
        distro = image_ecosystems.get(s.image, eco)
        how, key = m.plan(s, distro)
        has_osv = how in ("osv", "osv_candidates") and m.has_osv_package(key[1], key[2])
        if plans is not None:
            plans[s.ref] = "no_tracker_entry" if how in ("osv", "osv_candidates") and not has_osv else how
        if how in ("osv", "osv_candidates"):
            stat = "osv_package_covered" if has_osv else "osv_no_package_entry"
            stats[stat] = stats.get(stat, 0) + 1
        if how == "osv":
            stats["matched_osv"] += 1
        elif how == "osv_candidates":
            stats["matched_distro_candidates"] = stats.get("matched_distro_candidates", 0) + 1
        elif how == "nvd":
            stats["matched_nvd"] += 1
        elif how == "candidates":
            stats["matched_candidates"] = stats.get("matched_candidates", 0) + 1
        elif how == "unversioned":
            stats["unversioned"] += 1
        else:
            stats["not_covered"] += 1
        if how in ("version_conflict", "no_source_version"):
            row = {"component": s.ref, "reason": how}
            if how == "version_conflict":
                _, versions = _cpe_version_evidence(s)
                row["versions"] = versions or {"source_package": s.source_package, "source_version": s.source_version,
                                                "source_record": s.source_raw, "purl": s.purl}
            version_issues.append(row)
        if how in ("unversioned", "candidates") and not s.version:
            versionless.setdefault(s.ref, s)
        if key is None:
            continue
        keys = [key]
        if how == "osv" and distro == key[1] and (s.purl or "").startswith("pkg:rpm/"):
            keys += [k for k in m.distro_keys(s, distro)
                     if k != key and m.has_osv_package(k[1], k[2])]
        if how in ("nvd", "candidates"):
            keys += [(key[0], v, p, key[3]) for v, p in _also_cpes(s.name) if (v, p) != (key[1], key[2])]
        lookup_keys[s.ref] = keys
        for k in keys:
            cpe = re.split(r"(?<!\\):", s.cpe or "")
            scope = (cpe[2:3], cpe[10:11]) if k[0] in ("nvd", "candidates") else ([], [])
            groups.setdefault((s.image, k, tuple(scope[0] + scope[1])), []).append(s)
    for (_image, key, _scope), subs in groups.items():
        # reported on the component named like the matched project (the kernel, not kmod-nf-nat; the source
        # package's own binary when the image has it), then the shortest name
        target = key[2].lower()
        subs = sorted(subs, key=lambda s: (s.name.lower() != target, not target.startswith(s.name.lower()),
                                           len(s.name), s.name, s.ref))
        for f in m.lookup(key, subs[0]):
            f.affects = [s.ref for s in subs]
            if f.version:
                f.affected_versions = {s.ref: s.version for s in subs if s.version and s.version != f.version} or None
            f.project = key[2]
            m.annotate_eol(f, subs[0])
            findings.append(f)
        refs = [s.ref for s in subs]
        for cid in sorted(m._last_indeterminate - m._last_conflicts.keys()):
            indeterminate.append({"id": cid, "affects": refs, "package": key[2], "assessment": "unknown"})
        for cid, claims in sorted(m._last_conflicts.items()):
            cve5_conflicts.append({"id": cid, "affects": refs, "product": key[2], "assessment": "unknown",
                                   "claims": claims})
    findings.sort(key=lambda f: (-(f.score or 0), f.id, f.component))
    stats["kernel_configs"] = len(kernel_configs or [])
    if "cve5_affected" in m._tables:
        stats["cve5_findings"] = sum(1 for f in findings if f.source == "cve5")
        if m.cve5_unreported:
            stats["cve5_disagreements_unreported"] = m.cve5_unreported
    if m.candidate_partial:
        stats["candidate_partial_not_reported"] = m.candidate_partial
    if m.candidate_lower_bound:
        stats["candidate_lower_bound_not_reported"] = m.candidate_lower_bound
    if facts is None:
        facts = applic.Facts()
    # An unscoped kernel config, export table or module list cannot establish that code is absent from another
    # image: with independent images (subjects carry their image) none of them decides
    if any(s.image for s in subjects):
        facts.kernel_configs = []
        facts.kernel_symbols = []
        facts.kernel_module_files = {}
    elif not facts.kernel_configs:
        facts.kernel_configs = list(kernel_configs or [])
    from ..applic.checks.kernel_config import module_stem
    facts.kernel_modules |= {module_stem(s.name) for s in subjects
                             if s.name.lower().startswith(("kmod-", "kernel-module-"))
                             or s.name.lower().endswith(".ko")}
    done = applic.run(con, findings, facts, applicability, trust_configured)
    if done["mode"] not in ("config", "standard") or set(done["ruled_out"]) - {"kernel-config"}:
        stats["applicability"] = done
    # a changelog fix is an automatic verdict too: none in a raw ("off") assessment
    stats["changelog_fixed"] = changelog_vex(findings, subjects) if applicability != "off" else 0
    skipped: list[dict[str, Any]] = []
    stats["triaged"] = apply_vex(findings, vex, {s.ref: s for s in subjects}, skipped=skipped) if vex else 0  # the user's decisions override firmbom's
    if vex is not None:
        stats["not_carried_over"] = len(skipped)
    stats["not_affected"] = sum(1 for f in findings if suppressed(f))
    affected = [f for f in findings if not suppressed(f)]
    for i, f in enumerate(sorted(affected, key=_priority_key), 1):
        f.priority = i
    stats["range_disagreements"] = sum(1 for f in findings if f.range_disagreements)
    rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    worst: dict[str, str] = {}  # one count per CVE (its worst severity), so the breakdown sums to the total
    for f in affected:
        s = f.severity or "unknown"
        if f.id not in worst or rank.get(s, 0) > rank.get(worst[f.id], 0):
            worst[f.id] = s
    sev: dict[str, int] = {}
    for s in worst.values():
        sev[s] = sev.get(s, 0) + 1
    stats["findings"] = len(findings)
    stats["vulnerabilities"] = len({f.id for f in affected})
    stats["by_severity"] = sev
    stats["known_exploited"] = len({f.id for f in affected if f.kev})
    stats["distribution_tracker"] = eco
    if image_ecosystems:
        stats["distribution_trackers_by_image"] = image_ecosystems
    needs = needs_version(versionless.values())
    stats["needs_version"] = len(needs)
    by_ref = {s.ref: s for s in subjects}

    @lru_cache(maxsize=4096)
    def recheck(ref, target, installed):
        blocked = set()
        for key in lookup_keys.get(ref, ()):
            if key[0] not in ("osv", "nvd") or key[3] != installed:
                return None  # candidate releases and different lookup coordinates need their own upgrade evidence
            blocked.update(m.blockers((*key[:3], target), by_ref[ref]))
        return blocked if lookup_keys.get(ref) else None

    def clears(f, target):
        for ref in f.affects or [f.component]:
            blocked = recheck(ref, target, f.version)
            if blocked is None or f.id in blocked:
                return False
        return True

    out = {"summary": stats, "findings": [f.to_dict() for f in findings],
           "remediation": remediation(affected, clears=clears),
           "needs_version": needs}
    if version_issues:
        out["version_issues"] = sorted(version_issues, key=json_key)
    if indeterminate:
        stats["indeterminate_range_claims"] = len(indeterminate)
        out["indeterminate_ranges"] = sorted(indeterminate, key=json_key)
    if cve5_conflicts:
        out["cve5_disagreements_unreported"] = sorted(cve5_conflicts, key=json_key)
    if vex is not None:  # every inherited statement that did not apply, with the reason
        out["vex_not_carried_over"] = sorted(skipped, key=lambda x: json_key(x))
    return out


def upstream_of(version: str) -> str:
    """The upstream part of a distribution version: no epoch, no Debian or Ubuntu revision (2.35-0ubuntu3.18 -> 2.35)."""
    v = version.split(":", 1)[1] if ":" in version else version
    return v.rsplit("-", 1)[0] if "-" in v else v


def infer_distribution(subjects: list[Subject], shipped: dict[str, set[str]], eco_of: Callable[[Subject], str | None]) -> int:
    """K5: a component the identified release can explain, with no hash of its own, gets the release's candidates.

    ``shipped`` maps a source package to the source versions the release ships (the known-file pack of the release).
    A generic component whose project name is such a source package, and whose upstream version equals the upstream
    part of a shipped version, is that package's build with an unknown update level: its possible_versions are the
    shipped versions with that upstream version, and its distro_inferred is (ecosystem, source package). A distribution
    component with no single version gets the shipped versions of its source package, narrowed to the upstream
    versions its recorded files name when the pack records them. Returns how many components were inferred."""
    n = 0
    for s in subjects:
        eco = eco_of(s)
        if not eco or s.distro_inferred:
            continue
        p = _purl_parts(s.purl) if s.purl else None
        ptype = p[0] if p else None
        if ptype in (None, "generic") and s.version and not s.possible_versions:
            src = s.name.lower()
            if src not in shipped:
                continue
            cands = _ordered((v for v in shipped[src] if upstream_of(v) == s.version), eco)
            if cands:
                s.possible_versions, s.distro_inferred = cands, (eco, src)
                n += 1
        elif ptype == "deb" and not s.version and not s.possible_versions:
            src = (s.source_package or (p[2] if p else s.name)).lower()
            if src not in shipped:
                continue
            ups = {upstream_of(v) for v in s.recorded_versions}
            cands = _ordered((v for v in shipped[src] if not ups or upstream_of(v) in ups), eco)
            if cands:
                s.possible_versions, s.distro_inferred = cands, (eco, src)
                n += 1
    return n


def _ordered(versions: Iterable[str], eco: str) -> tuple[str, ...]:
    """The versions in the ecosystem's version order, oldest first."""
    return tuple(_sort_versions(versions, comparator(eco)))


def _csv(raw: str | None) -> tuple[str, ...]:
    return tuple(x.strip() for x in (raw or "").split(",") if x.strip())


_DECIDES = ("a version string, a package-database record or a known-file match in the component's own files")


def needs_version(subjects: Iterable[Subject]) -> list[dict[str, Any]]:
    """W6: the components whose release is not established, with what would decide it. A component with candidate
    releases (fingerprint) keeps the findings every candidate shares; one without any gets no affected finding."""
    out = []
    for s in sorted(subjects, key=lambda s: (s.name.lower(), s.ref)):
        row: dict[str, Any] = {"component": s.ref, "name": s.name}
        if s.image:
            row["image"] = s.image
        if s.possible_versions:
            row["candidate_versions"] = list(s.possible_versions)
            row["decided_by"] = (f"the release is one of the candidates; {_DECIDES} would state which")
        else:
            row["decided_by"] = f"no release is known; {_DECIDES} would state it"
        out.append(row)
    return out


def json_key(x: dict[str, Any]) -> str:
    return json.dumps(x, sort_keys=True)


def remediation(findings: list[Finding], *, clears: Callable[[Finding, str], bool] | None = None) -> list[dict[str, Any]]:
    """Per component, propose a target with verified clearances, preferring its release branch."""

    rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    by: dict[str, list[Finding]] = {}
    for f in findings:
        by.setdefault(f.component, []).append(f)
    out = []
    for ref, fs in by.items():
        fs = sorted(fs, key=lambda f: (f.source, f.id, f.version, f.basis))
        ids = {f.id for f in fs}
        cmp = comparator(fs[0].source)
        fixes = _sort_versions((v for f in fs for v in (f._targets | {f.fixed, f.range_end}) if v), cmp)
        unfixed = len(ids - {f.id for f in fs if f.fixed or f.range_end or f.has_upper_bound})
        # the release branch the component is on (5.10 for 5.10.110): its newest listed fix is the upgrade that
        # stays on the branch; CVEs fixed only on a later branch are counted apart
        m = re.match(r"v?(\d+\.\d+)[.\-+~_a-z]", (fs[0].version or "") + ".")
        branch = [x for x in fixes if m and x.startswith(m.group(1) + ".")]
        sev = {s: len({f.id for f in fs if f.severity == s}) for s in rank}
        # named after the project when no component of that name carries it: "glibc (ldd and 14 more)", not "ldd"
        label = fs[0].name
        proj = next((f.project for f in fs if f.project), None)
        shared = {a for f in fs for a in (f.affects or [f.component])}
        pn, ln = (re.sub(r"[^a-z0-9]", "", (x or "").lower()) for x in (proj, label))
        if pn and ln and pn not in ln and ln not in pn:  # "linux" for linux_kernel stays
            label = f"{proj} ({label}" + (f" and {len(shared) - 1} more" if len(shared) > 1 else "") + ")"
        def cleared(target):
            if clears is None:
                remaining = {f.id for f in fs if not f.fixed or cmp(target, f.fixed) not in (0, 1)}
            else:
                remaining = {f.id for f in fs if not f.version or not clears(f, target)}
            return len(ids - remaining)

        # Preserve the branch preference. Try later endpoints when the earlier ones still match or are unknown.
        choices = [(cleared(v), v) for v in (branch or fixes)]
        if branch and not any(n for n, _ in choices):
            choices = [(cleared(v), v) for v in fixes if v not in branch]
        count, upgrade = max(choices, key=lambda p: p[0], default=(0, None))
        if not count:
            upgrade = None
        # the target is a distribution's package when the findings come from a distribution tracker
        fix_kind = "distribution_update" if any(f.source.split(":")[0] in _DISTRO_SOURCES for f in fs) \
            else "upstream_release"
        row = {"component": ref, "name": fs[0].name, "label": label, "version": fs[0].version,
               "vulnerabilities": len(ids),
               **{k: v for k, v in sev.items() if v}, "known_exploited": len({f.id for f in fs if f.kev}),
               "upgrade_to": upgrade, "without_fix": unfixed, "clears": count, "fix_kind": fix_kind}
        if branch:
            row["newer_branch_only"] = len({f.id for f in fs if f.fixed and not f.fixed.startswith(m.group(1) + ".")})
        out.append(row)
    out.sort(key=lambda r: (-r["known_exploited"], -max((rank[s] for s in rank if r.get(s)), default=0),
                            -r["vulnerabilities"], r["name"], r["component"]))
    return out


def changelog_vex(findings: list[Finding], subjects: list[Subject]) -> int:
    """Resolve upstream-version findings that every affected package's own changelog says it fixed (a backport).
    Findings a distribution tracker decided are left to the tracker."""
    fixes = {s.ref: s.changelog_cves for s in subjects if s.changelog_cves}
    if not fixes:
        return 0
    n = 0
    for f in findings:
        refs = f.affects or [f.component]
        if f.analysis is None and str(f.basis).startswith("cpe:") and all(f.id in fixes.get(r, ()) for r in refs):
            f.analysis = {"state": "resolved", "detail": "the package changelog states a fix for this CVE",
                          "source": "package-changelog"}
            n += 1
    return n


# V3: why a component got no vulnerability assessment. The first reason that holds, in this order, is reported:
# a lead names a file or grouping, not an identity; a cryptographic asset is not software; an unattributed
# grouping has no owner; a component without a version cannot be matched; a proprietary component has no identity
# the public databases are keyed by; a name the reviewed product map lists as unmappable (V1) has none either;
# a name the map lists with an identity that this image's distribution does not cover (V1) has no database for it
# here ("reviewed_no_feed"); any other has no CPE and no purl the database is keyed by, and no reviewed mapping yet
# ("no_vulnerability_identity" means not reviewed yet).
NOT_ASSESSED_REASONS = ("lead", "cryptographic_asset", "unattributed", "no_version", "proprietary", "unmappable",
                        "reviewed_no_feed", "covered_by_kernel", "covered_by_sdk", "no_feed_entry",
                        "ambiguous_name", "no_vulnerability_identity")
DETAIL_CANDIDATES = 5  # the candidate vendor:product pairs an ambiguous_name row lists at most
_ASSESSED_HOW = frozenset({"osv", "osv_candidates", "nvd", "candidates"})


def _field(c: Any, key: str) -> Any:
    return c.get(key) if isinstance(c, dict) else getattr(c, key, None)


def _feed_keys(name: str | None) -> list[str]:
    """The spellings of a component name and its aliases searched in the vulnerability database: lower case, with
    "-" and "_" exchanged, with the separators removed, and each without a "lib" prefix."""
    n = (name or "").strip().lower()
    keys = {n, n.replace("-", "_"), n.replace("_", "-"), re.sub(r"[^a-z0-9+]", "", n)}
    keys |= {re.sub(r"^lib(?=[a-z0-9]{2})", "", k) for k in list(keys)}
    return sorted(k for k in keys if k)


class FeedLookup:
    """Whether the vulnerability database names a component's name or aliases at all: a CPE product, an OSV package
    or a distribution source package. Only indexed lookups (cpe(product), osv(ecosystem, name)); cached per name."""

    def __init__(self, con: sqlite3.Connection):
        self.con = con
        self._cache: dict[str, bool] = {}
        self._ready = False

    def _setup(self) -> None:
        """The tables, the OSV ecosystems and the build date: read on the first lookup, not at construction."""
        con = self.con
        self.tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.ecosystems = sorted(r[0] for r in con.execute("SELECT DISTINCT ecosystem FROM osv")) \
            if "osv" in self.tables else []
        row = con.execute("SELECT value FROM meta WHERE key='nvd:nvd-CVE-all.json.xz'").fetchone()
        self.build = row[0] if row else "unknown"
        self._ready = True

    def found(self, name: str | None) -> bool:
        if not name:
            return True  # nothing to search: no claim that the database lacks it
        if not self._ready:
            self._setup()
        if name not in self._cache:
            keys = _feed_keys(name)
            ph = ",".join("?" * len(keys))
            hit = "cpe" in self.tables and self.con.execute(
                f"SELECT 1 FROM cpe WHERE product IN ({ph}) LIMIT 1", keys).fetchone() is not None
            if not hit and self.ecosystems:
                eph = ",".join("?" * len(self.ecosystems))
                hit = self.con.execute(f"SELECT 1 FROM osv WHERE ecosystem IN ({eph}) AND name IN ({ph}) LIMIT 1",
                                       [*self.ecosystems, *keys]).fetchone() is not None
            self._cache[name] = hit
        return self._cache[name]

    def candidates(self, name: str | None) -> list[tuple[str, str]]:
        """The (vendor, product) CPE pairs the database names with this name or an alias, sorted. Empty when none."""
        if not name or "cpe" not in self._tables_or_setup():
            return []
        key = ("cand", name)
        if key not in self._cache:
            keys = _feed_keys(name)
            ph = ",".join("?" * len(keys))
            rows = self.con.execute(f"SELECT DISTINCT vendor, product FROM cpe WHERE product IN ({ph})", keys).fetchall()
            self._cache[key] = sorted((v, p) for v, p in rows if v and p)
        return self._cache[key]

    def _tables_or_setup(self) -> set[str]:
        if not self._ready:
            self._setup()
        return self.tables

    def describe(self, name: str | None) -> str:
        if not self._ready:
            self._setup()
        return (f"searched the vulnerability database (NVD data {self.build}) for the names {', '.join(_feed_keys(name))}: "
                f"no CPE product, OSV package or distribution source package of any of them")


def _is_kernel(c: Any) -> bool:
    """The image's Linux kernel component (its CPE is linux:linux_kernel)."""
    return "linux:linux_kernel" in str(_field(c, "cpe") or "")


def _is_kernel_module(c: Any) -> bool:
    """A module of the kernel, found in the image (firmbom:kernel_module, set by the kernel module detector)."""
    return bool((_field(c, "properties") or {}).get("firmbom:kernel_module"))


def _is_sdk(c: Any) -> bool:
    """An SDK or RTOS framework component (type "framework": ESP-IDF, Zephyr)."""
    return _field(c, "type") == "framework"


def _is_sdk_module(c: Any) -> bool:
    """A component of an SDK, released with the SDK's release (firmbom:host_release says which)."""
    return bool((_field(c, "properties") or {}).get("firmbom:host_release"))


def not_assessed_reason(c: Any, how: str | None, feed: FeedLookup | None = None) -> str | None:
    """The reason a component (model object or scan.json dict) was not assessed, given its match plan ``how``
    (None when it had none: a lead or a cryptographic asset); None when it was assessed, whatever it found. ``feed``
    (a FeedLookup) tells a name the vulnerability database has no entry for; without it that is not known."""
    from ..tiers import is_lead

    if how in _ASSESSED_HOW:
        return None
    if is_lead(c):
        return "lead"
    if _field(c, "type") == "cryptographic-asset":
        return "cryptographic_asset"
    if str(((_field(c, "properties") or {}).get("firmbom:origin_basis")) or "").startswith("unattributed"):
        return "unattributed"
    if how in ("unversioned", "version_conflict", "no_source_version"):
        return "no_version"
    if how == "no_tracker_entry":
        return "no_feed_entry"
    if _field(c, "origin") == "proprietary":
        return "proprietary"
    name = _field(c, "name")
    if product_map.unmappable_reason(name):
        return "unmappable"
    if product_map.is_mapped(name):
        return "reviewed_no_feed"
    if feed is not None and not feed.found(name):
        return "no_feed_entry"
    if feed is not None and feed.candidates(name) and not _tied(c, feed.candidates(name)):
        return "ambiguous_name"
    return "no_vulnerability_identity"


def _norm_vendor(s: str | None) -> str:
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def _tied(c: Any, candidates: list[tuple[str, str]]) -> bool:
    """True when the component's own metadata names one of the candidates' vendors: its supplier, its purl
    namespace, or the vendor of its own CPE. Only then could a candidate be its identity (none is taken here)."""
    vendors = {_norm_vendor(v) for v, _p in candidates}
    # a supplier is compared word by word ("Espressif Systems" names the vendor "espressif")
    words = set(re.findall(r"[a-z0-9]+", str(_field(c, "supplier") or "").lower()))
    if _field(c, "purl"):
        parts = _purl_parts(_field(c, "purl"))
        if parts and parts[1]:
            words |= set(re.findall(r"[a-z0-9]+", parts[1].lower()))
    cpe_parts = re.split(r"(?<!\\):", str(_field(c, "cpe") or ""))
    if len(cpe_parts) >= 5 and cpe_parts[3]:
        words.add(_norm_vendor(cpe_parts[3]))
    return any(v in words for v in vendors if v)


def not_assessed_rows(components: Iterable[Any], plans: dict[str, str],
                      feed: FeedLookup | None = None) -> list[dict[str, Any]]:
    """One row per component that got no vulnerability assessment (see NOT_ASSESSED_REASONS), by name then bom-ref.
    Every component of a scan is in exactly one of: these rows, or assessed (its plan is in ``plans``).
    A kernel module is covered_by_kernel when the image's kernel component is assessed, and a module of an SDK is
    covered_by_sdk when the SDK component is assessed: the release they ship with is judged there, not per module."""
    comps = list(components)
    assessed = [c for c in comps if plans.get(_field(c, "bom_ref")) in _ASSESSED_HOW]
    kernel_up = any(_is_kernel(c) for c in assessed)
    sdk_up = any(_is_sdk(c) for c in assessed)
    rows = []
    for c in comps:
        ref = _field(c, "bom_ref")
        reason = not_assessed_reason(c, plans.get(ref), feed)
        if reason in ("no_vulnerability_identity", "no_feed_entry"):
            if kernel_up and _is_kernel_module(c):
                reason = "covered_by_kernel"
            elif sdk_up and _is_sdk_module(c):
                reason = "covered_by_sdk"
        if reason:
            name = _field(c, "name")
            row = {"component": ref, "name": name, "version": _field(c, "version"), "reason": reason}
            if reason == "unmappable":
                row["detail"] = product_map.unmappable_reason(name)
            elif reason == "no_feed_entry" and feed is not None:
                row["detail"] = feed.describe(name)
            elif reason == "covered_by_kernel":
                row["detail"] = "a kernel module; the image's linux_kernel component is assessed"
            elif reason == "covered_by_sdk":
                row["detail"] = "a component of an SDK released with the image; the SDK component is assessed"
            elif reason == "ambiguous_name" and feed is not None:
                cands = feed.candidates(name)
                shown = ", ".join(f"{v}:{p}" for v, p in cands[:DETAIL_CANDIDATES])
                more = f" (+{len(cands) - DETAIL_CANDIDATES} more)" if len(cands) > DETAIL_CANDIDATES else ""
                row["detail"] = (f"the name matches {len(cands)} vulndb CPE product(s): {shown}{more}; the component's "
                                 f"supplier, purl namespace and CPE vendor tie it to none of them, so none is taken")
            rows.append(row)
    rows.sort(key=lambda r: (r["name"] or "", r["component"] or ""))
    return rows
