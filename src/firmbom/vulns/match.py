"""Match SBOM components against the local vulnerability database.

- A package a distribution installed (``pkg:deb``, ``pkg:apk``) is looked up in that distribution's security
  tracker (OSV ``Debian:12``, ``Ubuntu:24.04:LTS``, ``Alpine:v3.20``) by its *source* package and full version.
  The tracker knows the distribution's backported fixes, so the NVD's upstream ranges are not used for it: a
  package the tracker lists no advisory for has no known vulnerability in that release.
- A language package (``pkg:pypi``, ``npm``, ``golang``, ``cargo``, ``maven``, ``gem``, ``composer``, ``nuget``,
  ``hex``, ``pub``) is looked up in its ecosystem's OSV advisories.
- Everything else with a CPE and a version (binaries identified by their own strings, OpenWrt and Yocto packages,
  kernels, RTOSes) is matched against the NVD's CPE criteria and version ranges with the upstream version.

A component without a version is not matched (its exposure is unknown, not none); the summary counts them.
"""

from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Iterable

from .versions import cmp_generic, comparator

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
    fixed: str | None = None  # the first release that fixes it, when the source says
    basis: str = ""  # how the match was made, for the reader
    severity: str | None = None
    score: float | None = None
    vector: str | None = None
    cwes: list[str] = field(default_factory=list)
    description: str = ""
    kev: bool = False
    epss: float | None = None
    published: str | None = None
    # every component that ships the same vulnerable code (a kernel and its module packages, the binary
    # packages of one source package), the reported one first
    affects: list[str] = field(default_factory=list)
    # the vulnerable project as the source names it: the NVD product, the tracker's source package ("glibc"
    # for Yocto's ldd and libc6 packages)
    project: str | None = None
    # VEX analysis when firmbom can show the component is not affected: {"state": "not_affected",
    # "justification": "code_not_present", "detail": ...} (a kernel CVE in code the kernel configuration leaves out)
    analysis: dict[str, str] | None = None

    def to_dict(self) -> dict[str, Any]:
        d = {k: v for k, v in self.__dict__.items() if v not in (None, "", [], False)}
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
    changelog_cves: frozenset[str] = frozenset()  # CVEs the package's own changelog says it fixed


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


class Matcher:
    def __init__(self, con: sqlite3.Connection):
        self.con = con
        self.ecosystems = {r[0] for r in con.execute("SELECT DISTINCT ecosystem FROM osv")}
        self._cve_cache: dict[str, tuple] = {}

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
                "published, status FROM cve WHERE id=?", (cid,)).fetchone()
        return self._cve_cache[cid]

    def _enrich(self, f: Finding, osv_severity: str | None = None, osv_summary: str = "") -> Finding:
        row = self._cve(f.id) if f.id.startswith("CVE-") else None
        if row:
            desc, s3, v3, sev3, s2, cwes, kev, epss, pub, _status = row
            f.description = desc or osv_summary
            f.score = s3 if s3 is not None else s2
            f.vector = v3
            f.severity = (sev3 or "").lower() or _severity(f.score)
            f.cwes = [c for c in (cwes or "").split(",") if c]
            f.kev = bool(kev)
            f.epss = epss
            f.published = pub
        else:
            f.description = osv_summary
            f.vector = osv_severity
        if f.score is None and osv_severity:
            f.vector = f.vector or osv_severity
        return f

    def osv(self, subj: Subject, ecosystem: str, name: str, version: str) -> list[Finding]:
        cmp = comparator(ecosystem)
        found: dict[str, Finding] = {}
        rows = self.con.execute("SELECT o.id, a.aliases, o.ranges, o.versions, a.summary, a.severity FROM osv o "
                                "JOIN advisory a ON a.id = o.id WHERE o.ecosystem=? AND o.name=?",
                                (ecosystem, name)).fetchall()
        for rid, aliases, ranges, versions, summary, sev in rows:
            hit, fixed = _osv_affected(version, json.loads(ranges), json.loads(versions) if versions else [], cmp)
            if not hit:
                continue
            ids = [a for a in aliases.split(",") if a] or [rid]
            for cid in ids:
                f = found.get(cid)
                if f is None:
                    f = Finding(cid, subj.ref, subj.name, version, ecosystem,
                                basis=f"{ecosystem} advisory for {name} {version}")
                    found[cid] = self._enrich(f, sev, summary)
                if rid not in f.advisories:
                    f.advisories.append(rid)
                if fixed and (f.fixed is None or cmp(fixed, f.fixed) < 0):
                    f.fixed = fixed
        return list(found.values())

    def nvd(self, subj: Subject, vendor: str, product: str, version: str) -> list[Finding]:
        found: dict[str, Finding] = {}
        cna: dict[str, str] = {}
        if (vendor, product) == ("linux", "linux_kernel") and self._has("kver"):
            # the kernel CNA's own record decides: it lists the stable-branch fixes and is there before the NVD
            # has analysed the CVE
            cna = {}
            for cid, data in self.con.execute("SELECT cve, data FROM kver"):
                rec = json.loads(data)
                if _cna_usable(rec):  # else the NVD's criteria decide
                    cna[cid] = rec
            for cid, rec in sorted(cna.items()):
                hit, fixed, basis = _kernel_cna_affected(version, rec)
                if hit:
                    found[cid] = self._enrich(Finding(cid, subj.ref, subj.name, version, "nvd",
                                                      fixed=fixed, basis=f"Linux kernel CNA: {basis}"))
        rows = []
        for v, p in [(vendor, product), *_vendor_aliases().get((vendor, product), ())]:
            rows += self.con.execute("SELECT cve, version, upd, vsi, vse, vei, vee, target_sw FROM cpe "
                                     "WHERE product=? AND vendor=?", (p, v)).fetchall()
        for cid, cv, upd, vsi, vse, vei, vee, tsw in rows:
            if cid in cna:
                continue
            if (tsw or "").lower() in _FOREIGN_TARGET_SW:
                continue  # the criterion is for another runtime or platform (a Node.js or WordPress product of this
                # name, a Windows build), not the native code a firmware image carries
            ok, basis, fixed = _cpe_affected(version, cv, upd, vsi, vse, vei, vee)
            if not ok:
                continue
            f = found.get(cid)
            if f is None:
                found[cid] = f = self._enrich(Finding(cid, subj.ref, subj.name, version, "nvd",
                                                      basis=f"cpe:2.3:*:{vendor}:{product} {basis}"))
            if fixed and (f.fixed is None or cmp_generic(fixed, f.fixed) < 0):
                f.fixed = fixed
        return list(found.values())

    def _has(self, table: str) -> bool:
        return self.con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone() \
            is not None

    # ---- a component ---------------------------------------------------------------------------------------
    def plan(self, subj: Subject, distro_eco: str | None) -> tuple[str, tuple | None]:
        """How a component is matched: ("osv"|"nvd", lookup key) or ("unversioned"|"unmatched", None).
        Components with the same key ship the same code and share their findings."""
        p = _purl_parts(subj.purl) if subj.purl else None
        if p:
            t, ns, name, pver, quals = p
            version = pver or subj.version
            if t in ("deb", "apk", "rpm") and distro_eco and version and distro_eco.split(":")[0].lower() == \
                    ("alpine" if t == "apk" else {"rocky": "rocky linux"}.get(ns.lower(), ns.lower())):
                # the tracker keys on the source package: firmbom's property, else the purl's "upstream"
                # qualifier other SBOM tools write ("upstream=pam", "upstream=shadow@1:4.13+dfsg1-1": a source
                # version of its own after "@")
                src, sver = subj.source_package, None
                if not src and quals.get("upstream"):
                    src, _, sver = quals["upstream"].strip().partition("@")
                    src = src.split()[0] if src.split() else ""
                    sver = sver.strip() or None
                return "osv", ("osv", distro_eco, src or name, sver or version)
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
        if subj.cpe:
            parts = subj.cpe.split(":")
            if len(parts) >= 6:
                vendor, product, cver = parts[3], parts[4], parts[5]
                version = subj.upstream_version or (cver if cver not in ("*", "-", "") else None)
                if not version:
                    return "unversioned", None
                return "nvd", ("nvd", vendor, product, version.replace("\\", ""))
        return ("unversioned" if not subj.version else "unmatched"), None

    def nvd_key(self, subj: Subject) -> tuple | None:
        """The NVD lookup of a component's CPE and upstream version, whatever else plan() chose for it."""
        if not subj.cpe:
            return None
        parts = subj.cpe.split(":")
        if len(parts) < 6:
            return None
        version = subj.upstream_version or (parts[5] if parts[5] not in ("*", "-", "") else None)
        return ("nvd", parts[3], parts[4], version.replace("\\", "")) if version else None

    def tracker_ids(self, ecosystem: str, name: str) -> set[str]:
        """Every CVE a distribution's tracker states for a package, whether its fix reaches a version or not."""
        ids: set[str] = set()
        for aliases, rid in self.con.execute("SELECT a.aliases, o.id FROM osv o JOIN advisory a ON a.id = o.id "
                                             "WHERE o.ecosystem=? AND o.name=?", (ecosystem, name)):
            ids.update(a for a in (aliases or "").split(",") if a)
            ids.add(rid)
        return ids

    def lookup(self, key: tuple, subj: Subject) -> list[Finding]:
        if key[0] == "osv":
            return self.osv(subj, key[1], key[2], key[3])
        return self.nvd(subj, key[1], key[2], key[3])


@lru_cache(maxsize=1)
def _vendor_aliases() -> dict[tuple[str, str], list[tuple[str, str]]]:
    """vendor:product -> the other NVD names of the same project (data/cpe_vendor_aliases.json)."""
    from pathlib import Path
    raw = json.loads((Path(__file__).resolve().parent.parent / "data" / "cpe_vendor_aliases.json").read_text(encoding="utf-8"))
    return {tuple(k.split(":", 1)): [tuple(a.split(":", 1)) for a in v] for k, v in raw.items() if not k.startswith("_")}


@lru_cache(maxsize=1)
def _also_table() -> list[tuple[str, list[tuple[str, str]]]]:
    from pathlib import Path
    raw = json.loads((Path(__file__).resolve().parent.parent / "data" / "cpe_also.json").read_text(encoding="utf-8"))
    return [(k.lower(), [tuple(a.split(":", 1)) for a in v]) for k, v in raw.items() if not k.startswith("_")]


def _also_cpes(name: str) -> list[tuple[str, str]]:
    """Further NVD products a package's one binary is built from (data/cpe_also.json, by name prefix)."""
    n = (name or "").lower()
    return [c for pre, cs in _also_table() if n == pre or n.startswith(pre + "-") for c in cs]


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


def _osv_affected(version: str, ranges: list[dict], versions: list[str], cmp) -> tuple[bool, str | None]:
    """Whether ``version`` is affected under OSV's range semantics, and the fix that ends its range."""
    if version in versions:
        fixed = None
        for r in ranges:
            for ev in r.get("events") or []:
                if "fixed" in ev and cmp(ev["fixed"], version) > 0 and (fixed is None or cmp(ev["fixed"], fixed) < 0):
                    fixed = ev["fixed"]
        return True, fixed
    for r in ranges:
        rc = cmp if r.get("type") == "ECOSYSTEM" else cmp_generic
        events = []
        for ev in r.get("events") or []:
            for k in ("introduced", "fixed", "last_affected", "limit"):
                if k in ev:
                    events.append((k, str(ev[k])))
        # walk the events in version order ("0" is before everything)
        import functools

        def order(a, b):
            if a[1] == "0" and b[1] != "0":
                return -1
            if b[1] == "0" and a[1] != "0":
                return 1
            c = rc(a[1], b[1])
            if c:
                return c
            # at the same version an introduction comes before the fix
            rank = {"introduced": 0, "last_affected": 1, "fixed": 2, "limit": 3}
            return rank[a[0]] - rank[b[0]]
        events.sort(key=functools.cmp_to_key(order))
        affected = False
        fixed_at = None
        for kind, ev in events:
            c = 1 if ev == "0" else rc(version, ev)
            if kind == "introduced":
                if c >= 0:
                    affected = True
                    fixed_at = None
                else:
                    break
            elif kind == "fixed":
                if c >= 0:
                    affected = False
                else:
                    fixed_at = ev
                    break
            elif kind == "last_affected":
                if c > 0:
                    affected = False
                else:
                    break
            elif kind == "limit":
                if c >= 0:
                    affected = False
                break
        if affected:
            return True, fixed_at
    return False, None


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


def _cpe_affected(version: str, cv: str, upd: str, vsi, vse, vei, vee) -> tuple[bool, str, str | None]:
    """Whether ``version`` matches one NVD CPE criterion; how; and the fix it implies (versionEndExcluding)."""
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


def subjects_from_components(components: Iterable) -> tuple[list[Subject], dict[str, str | None]]:
    """Subjects from firmbom components (model objects or scan.json dicts), and the image's distribution."""
    subs = []
    os_id = os_ver = None
    for c in components:
        get = c.get if isinstance(c, dict) else (lambda k, _c=c: getattr(_c, k, None))
        props = get("properties") or {}
        if get("type") == "operating-system" and props.get("firmbom:os_id") and os_id is None:
            os_id, os_ver = props.get("firmbom:os_id"), get("version")
        if get("type") == "cryptographic-asset":
            continue
        subs.append(Subject(ref=get("bom_ref"), name=get("name"), version=get("version"), purl=get("purl"),
                            cpe=get("cpe"), source_package=props.get("firmbom:source_package"),
                            upstream_version=props.get("firmbom:upstream_version"),
                            changelog_cves=frozenset((props.get("firmbom:changelog_cves") or "").split())))
    return subs, {"os_id": os_id, "os_version": os_ver}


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
              vex: list[dict] | None = None) -> dict[str, Any]:
    from .vex import apply_vex, suppressed

    m = Matcher(con)
    if not os_id:
        os_id, os_version = _purl_distro(subjects)
    eco = m.distro_ecosystem(os_id, os_version)
    findings: list[Finding] = []
    stats = {"components": 0, "matched_osv": 0, "matched_nvd": 0, "unversioned": 0, "not_covered": 0}
    groups: dict[tuple, list[Subject]] = {}
    alpine_gap: dict[tuple, dict[str, tuple[str, str]]] = {}  # nvd key -> {subject ref: (ecosystem, package)}
    for s in subjects:
        stats["components"] += 1
        how, key = m.plan(s, eco)
        if how == "osv":
            stats["matched_osv"] += 1
        elif how == "nvd":
            stats["matched_nvd"] += 1
        elif how == "unversioned":
            stats["unversioned"] += 1
        else:
            stats["not_covered"] += 1
        if key is not None and key[0] == "osv" and str(key[1]).startswith("Alpine:"):
            # Alpine's secdb lists only the CVEs it has fixed: what it does not mention (unfixed, never tracked)
            # is looked up in the NVD at the upstream version, minus every CVE the tracker states for the package
            nk = m.nvd_key(s)
            if nk is not None:
                groups.setdefault(nk, []).append(s)
                alpine_gap.setdefault(nk, {})[s.ref] = (key[1], key[2])
        if key is not None:
            groups.setdefault(key, []).append(s)
            if key[0] == "nvd":
                for v, p in _also_cpes(s.name):
                    if (v, p) != (key[1], key[2]):
                        groups.setdefault(("nvd", v, p, key[3]), []).append(s)
    for key, subs in groups.items():
        # reported on the component named like the matched project (the kernel, not kmod-nf-nat; the source
        # package's own binary when the image has it), then the shortest name
        target = key[2].lower()
        subs = sorted(subs, key=lambda s: (s.name.lower() != target, not target.startswith(s.name.lower()),
                                           len(s.name), s.name, s.ref))
        gap = alpine_gap.get(key) if key[0] == "nvd" else None
        known: set[str] = set()
        if gap and all(s.ref in gap for s in subs):  # only Alpine packages reach this lookup
            for eco_, pkg_ in {gap[s.ref] for s in subs}:
                known |= m.tracker_ids(eco_, pkg_)
        for f in m.lookup(key, subs[0]):
            if gap and all(s.ref in gap for s in subs):
                if f.id in known:
                    continue  # the tracker decides CVEs it states
                f.basis = f"{f.basis}; not stated by the Alpine security database"
            f.affects = [s.ref for s in subs]
            f.project = key[2]
            findings.append(f)
    findings.sort(key=lambda f: (-(f.score or 0), f.id, f.component))
    stats["kernel_configs"] = len(kernel_configs or [])
    shipped = {_module_stem(s.name) for s in subjects
               if s.name.lower().startswith(("kmod-", "kernel-module-")) or s.name.lower().endswith(".ko")}
    kernel_vex(con, findings, kernel_configs or [], shipped)
    stats["changelog_fixed"] = changelog_vex(findings, subjects)
    stats["triaged"] = apply_vex(findings, vex) if vex else 0  # the user's decisions override firmbom's
    stats["not_affected"] = sum(1 for f in findings if suppressed(f))
    affected = [f for f in findings if not suppressed(f)]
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
    return {"summary": stats, "findings": [f.to_dict() for f in findings], "remediation": remediation(affected)}


def remediation(findings: list[Finding]) -> list[dict[str, Any]]:
    """Per component: its open vulnerabilities and the lowest version that fixes all of them that have a fix
    (the highest of their fixed-in versions), worst first. A fix on another release branch (a kernel CVE fixed
    only in mainline) makes that the upgrade target: staying on the branch does not fix it."""
    from functools import cmp_to_key

    from .versions import comparator

    rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    by: dict[str, list[Finding]] = {}
    for f in findings:
        by.setdefault(f.component, []).append(f)
    out = []
    for ref, fs in by.items():
        ids = {f.id for f in fs}
        key = cmp_to_key(comparator(fs[0].source))
        fixes = sorted({f.fixed for f in fs if f.fixed}, key=key)
        unfixed = len(ids - {f.id for f in fs if f.fixed})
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
        row = {"component": ref, "name": fs[0].name, "label": label, "version": fs[0].version,
               "vulnerabilities": len(ids),
               **{k: v for k, v in sev.items() if v}, "known_exploited": len({f.id for f in fs if f.kev}),
               "upgrade_to": (branch or fixes or [None])[-1], "without_fix": unfixed}
        if branch:
            row["newer_branch_only"] = len({f.id for f in fs if f.fixed and not f.fixed.startswith(m.group(1) + ".")})
        out.append(row)
    out.sort(key=lambda r: (-r["known_exploited"], -max((rank[s] for s in rank if r.get(s)), default=0),
                            -r["vulnerabilities"], r["name"], r["component"]))
    return out


def _kver3(v: str | None) -> tuple[int, ...] | None:
    m = re.match(r"(\d+)\.(\d+)(?:\.(\d+))?", v or "")
    return tuple(int(x or 0) for x in m.groups()) if m else None


_KDIR_GENERIC = frozenset({"net", "drivers", "fs", "kernel", "arch", "sound", "crypto", "lib", "block", "mm",
                           "security", "include", "common", "core", "wireless", "net", "usb", "misc"})


def _module_stem(name: str) -> str:
    n = name.lower()
    n = re.sub(r"\.ko(?:\.[a-z0-9]+)?$", "", n)
    n = re.sub(r"^(?:kmod-|kernel-module-)", "", n)
    return n.replace("-", "_")


def _ships_module(files: list[str], modules: set[str]) -> bool:
    """A source file of the CVE belongs to a module the image ships: a directory of its path or the file's own
    name is the module's name (net/mac80211/rx.c, mac80211.ko)."""
    for p in files:
        parts = [x.replace("-", "_").lower() for x in p.split("/")]
        parts[-1] = re.sub(r"\.[a-z]+$", "", parts[-1])
        if any(x in modules for x in parts if x not in _KDIR_GENERIC):
            return True
    return False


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


def kernel_vex(con: sqlite3.Connection, findings: list[Finding], configs: list[dict],
               modules: set[str] | None = None) -> int:
    """Mark kernel CVEs whose code the image's kernel configuration does not build as not affected
    (CycloneDX analysis state not_affected, justification code_not_present). Returns how many were marked.

    The Linux kernel CNA names the source files each fix touches; the kernel's Makefiles say which options
    build them (firmbom.vulns.kbuild). A finding is marked only when every configuration that could belong to
    its kernel leaves every named source file out."""
    if not configs or not findings:
        return 0
    if not con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='kfile'").fetchone():
        return 0
    from .kbuild import KernelConfig, cve_not_built

    cfgs = [KernelConfig.from_dict(c) for c in configs]
    n = 0
    cache: dict[tuple[str, str], str | None] = {}
    for f in findings:
        if not f.id.startswith("CVE-"):
            continue
        files = [r[0] for r in con.execute("SELECT path FROM kfile WHERE cve=?", (f.id,))]
        if not files:
            continue
        # only a configuration of this very kernel counts: the same major.minor.patch, compared as numbers
        # (6.1.5 is not 6.1.55), never "whatever configuration the image has"
        want = _kver3(f.version)
        mine = [c for c in cfgs if want and _kver3(c.version) == want]
        if not mine:
            continue
        # an out-of-tree build of in-tree code (OpenWrt builds mac80211 from backports with the option off in
        # the kernel's own configuration) ships as a module: shipping the module is shipping the code
        if modules and _ships_module(files, modules):
            continue
        key = (f.id, ",".join(c.location for c in mine))
        if key not in cache:
            reasons = [cve_not_built(files, c) for c in mine]
            cache[key] = reasons[0] if all(reasons) else None
        if cache[key]:
            f.analysis = {"state": "not_affected", "justification": "code_not_present", "detail": cache[key]}
            n += 1
    return n