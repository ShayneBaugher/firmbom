"""Corpus F (first part): vulnerability truth for the Debian and Ubuntu items of corpus A.

Build: ``python -m bench build F`` (after corpus A is built).

Truth never comes from NVD or firmbom. Per item it records, per source package and installed source version,
the CVEs the distribution's own tracker says affect that version:

- Debian: https://security-tracker.debian.org/tracker/data/json. Release status ``open`` affects; ``resolved``
  with a fixed_version greater than the installed version affects; ``not-affected``, ``undetermined`` and
  ``end-of-life`` do not. Entries with urgency ``unimportant`` are kept in a separate set.
- Ubuntu: https://osv-vulnerabilities.storage.googleapis.com/Ubuntu/all.zip, ranges for the item's release
  ecosystem (``Ubuntu:22.04:LTS`` / ``Ubuntu:24.04:LTS``), compared with dpkg ordering.

Alpine, Fedora, openSUSE and Arch are out of scope for this part.

Outputs: ``corpora/F/items/<A item>/vulns-truth.json``, the downloads under ``corpora/F/downloads/`` (hashed in
the manifest with their source URL) and the split for F's items.
"""

from __future__ import annotations

import json
import time
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

from debian import debian_support

from bench import common

CORPUS = "F"
A_CORPUS = "A"

SOURCES = {
    "debian-tracker.json": "https://security-tracker.debian.org/tracker/data/json",
    "com.ubuntu.jammy.cve.oval.xml.bz2": "https://security-metadata.canonical.com/oval/com.ubuntu.jammy.cve.oval.xml.bz2",
    "com.ubuntu.noble.cve.oval.xml.bz2": "https://security-metadata.canonical.com/oval/com.ubuntu.noble.cve.oval.xml.bz2",
    "vex-all.tar.xz": "https://security-metadata.canonical.com/vex/vex-all.tar.xz",
}
# Ubuntu's OSV archive: used for Ubuntu truth (partial: see the rule written into each Ubuntu item).
UBUNTU_OSV_ZIP = "ubuntu-all.zip"
UBUNTU_OSV_URL = "https://osv-vulnerabilities.storage.googleapis.com/Ubuntu/all.zip"

DEBIAN_RELEASE = {"debian12": "bookworm", "debian13": "trixie"}
UBUNTU_ECOSYSTEM = {"ubuntu2204": "Ubuntu:22.04:LTS", "ubuntu2404": "Ubuntu:24.04:LTS"}
UBUNTU_RELEASE = {"ubuntu2204": "jammy", "ubuntu2404": "noble"}


def downloads_dir() -> Path:
    p = common.corpus_dir(CORPUS) / "downloads"
    p.mkdir(parents=True, exist_ok=True)
    return p


def ensure_downloads() -> dict[str, str]:
    """Download the tracker files if missing; returns name -> sha256. A file whose size matches the digest the
    manifest already records is not hashed again (the OSV archive is ~1 GB)."""
    out = {}
    recorded = (common.load_manifest(CORPUS).get("sources") or {})
    for name, url in SOURCES.items():
        p = downloads_dir() / name
        prior = recorded.get(name) or {}
        if p.exists() and prior.get("sha256") and prior.get("size") == p.stat().st_size:
            out[name] = prior["sha256"]
            continue
        if not p.exists():
            print(f"[F] downloading {url}", flush=True)
            tmp = p.with_suffix(p.suffix + ".part")
            with urllib.request.urlopen(url, timeout=600) as r, open(tmp, "wb") as w:
                while True:
                    b = r.read(1 << 20)
                    if not b:
                        break
                    w.write(b)
            tmp.replace(p)
        out[name] = common.sha256_file(p)
    return out


# ---- Debian -----------------------------------------------------------------------------------------------

def debian_source_cves(tracker: dict[str, Any], src: str, version: str, release: str) -> dict[str, list[str]]:
    """CVE sets for one Debian source package at one installed source version."""
    affected: list[str] = []
    unimportant: list[str] = []
    undetermined: list[str] = []
    inst = debian_support.Version(version)
    for cve, entry in (tracker.get(src) or {}).items():
        rv = (entry.get("releases") or {}).get(release)
        if not rv:
            continue
        status = rv.get("status")
        urgency = rv.get("urgency")
        hit = False
        if status == "open":
            hit = True
        elif status == "resolved":
            fixed = rv.get("fixed_version") or ""
            hit = bool(fixed) and inst < debian_support.Version(fixed)
        elif status == "undetermined":
            undetermined.append(cve)
            continue
        if not hit:
            continue
        (unimportant if urgency == "unimportant" else affected).append(cve)
    return {"affected": sorted(affected), "unimportant": sorted(unimportant),
            "undetermined": sorted(undetermined)}


# ---- Ubuntu OSV -------------------------------------------------------------------------------------------

def _cve_of(adv: dict[str, Any]) -> str | None:
    """The CVE an Ubuntu OSV record is about. Ubuntu's records are named ``UBUNTU-CVE-<year>-<n>`` (the CVE id with
    the prefix) and carry no aliases; the earlier builder kept only ``CVE-`` ids or aliases, so every Ubuntu record
    was dropped and the Ubuntu truth came out empty. ``LSN-`` (notices) and other ids are not CVEs."""
    rid = str(adv.get("id", ""))
    if rid.startswith("CVE-"):
        return rid
    if rid.startswith("UBUNTU-CVE-"):
        return rid[len("UBUNTU-"):]
    for a in adv.get("aliases", []) or []:
        if str(a).startswith("CVE-"):
            return a
    return None


def _in_ranges(ver: debian_support.Version, ranges: list[dict[str, Any]]) -> bool:
    """True when the version falls in one of the ECOSYSTEM ranges (introduced / fixed / last_affected)."""
    for rng in ranges:
        if rng.get("type") != "ECOSYSTEM":
            continue
        active = False
        for ev in rng.get("events", []):
            if "introduced" in ev:
                active = ev["introduced"] == "0" or ver >= debian_support.Version(ev["introduced"])
            elif "fixed" in ev and active:
                if ver < debian_support.Version(ev["fixed"]):
                    return True
                active = False
            elif "last_affected" in ev and active:
                if ver <= debian_support.Version(ev["last_affected"]):
                    return True
                active = False
        if active:
            # introduced with no fixed event: affected (unfixed in this release)
            return True
    return False


def ubuntu_index(zip_path: Path, ecosystems: set[str]) -> tuple[dict[str, list[dict[str, Any]]], dict[str, str]]:
    """Per ecosystem and source package, the ranges that apply; and CVE -> published date."""
    ranges: dict[str, list[dict[str, Any]]] = {}
    published: dict[str, str] = {}
    with zipfile.ZipFile(zip_path) as z:
        for name in z.namelist():
            if not name.endswith(".json"):
                continue
            adv = json.loads(z.read(name))
            cve = _cve_of(adv)
            if cve is None:
                continue
            pub = adv.get("published")
            if pub and (cve not in published or pub > published[cve]):
                published[cve] = pub
            for aff in adv.get("affected", []) or []:
                pkg = aff.get("package") or {}
                eco = pkg.get("ecosystem")
                if eco not in ecosystems:
                    continue
                key = f"{eco}|{pkg.get('name')}"
                entry = {"cve": cve, "ranges": aff.get("ranges") or [], "versions": aff.get("versions") or []}
                ranges.setdefault(key, []).append(entry)
    return ranges, published


def ubuntu_source_cves(index: dict[str, list[dict[str, Any]]], eco: str, src: str, version: str) -> list[str]:
    """Rule: when an OSV entry enumerates ``versions`` those exact source versions are the affected ones (its
    ranges are then only a catch-all ``introduced: 0``); otherwise the ranges decide."""
    inst = debian_support.Version(version)
    hits: set[str] = set()
    for entry in index.get(f"{eco}|{src}", []):
        if entry["versions"]:
            if version in entry["versions"]:
                hits.add(entry["cve"])
        elif entry["ranges"] and _in_ranges(inst, entry["ranges"]):
            hits.add(entry["cve"])
    return sorted(hits)


# ---- items ----------------------------------------------------------------------------------------------

# ---- Ubuntu per-release CVE OVAL (Canonical's security metadata) --------------------------------------------------
# One definition per CVE. Its criteria carry one comment per source package and release:
#   "<src> source package in <release>, is affected and has been fixed (note: '<V>')."   -> released, fixed in V
#   "<src> source package in <release>, might be affected and may need fixing."          -> open (see below)
# Statuses not affecting the release (not-affected, DNE) have no criterion. The OVAL does not separate the open
# statuses: needs-triage, needed, pending, deferred and ignored all read "might be affected". Rule:
#   affected:     fixed in V and installed source version < V (dpkg ordering); unimportant instead when the CVE's
#                 priority is negligible.
#   undetermined: any open status (the OVAL cannot tell needs-triage from needed/pending/deferred/ignored).
#   excluded:     fixed with installed >= V, and every CVE without a criterion for the package and release.
UBUNTU_OVAL_URLS = {
    "jammy": ("com.ubuntu.jammy.cve.oval.xml.bz2",
              "https://security-metadata.canonical.com/oval/com.ubuntu.jammy.cve.oval.xml.bz2"),
    "noble": ("com.ubuntu.noble.cve.oval.xml.bz2",
              "https://security-metadata.canonical.com/oval/com.ubuntu.noble.cve.oval.xml.bz2"),
}
_OVAL_NS = "{http://oval.mitre.org/XMLSchema/oval-definitions-5}"


def ubuntu_oval_index(bz2_path: Path, release: str, packages: set[str]) -> dict[str, list[dict[str, Any]]]:
    """Per source package of ``packages``: its OVAL entries for ``release`` (cve, kind, fixed version, priority,
    published date)."""
    import bz2
    import re
    import xml.etree.ElementTree as ET
    out: dict[str, list[dict[str, Any]]] = {}
    pat = re.compile(rf"^(\S+) source package in {re.escape(release)}, (.*)$")
    with bz2.open(bz2_path, "rb") as f:
        for _ev, el in ET.iterparse(f, events=("end",)):
            if el.tag != _OVAL_NS + "definition" or el.get("class") != "vulnerability":
                continue
            cve = None
            for ref in el.iter(_OVAL_NS + "reference"):
                if ref.get("source") == "CVE" and cve is None:
                    cve = ref.get("ref_id")
            priority = None
            for cv in el.iter(_OVAL_NS + "cve"):
                priority = cv.get("priority") or priority
            published = None
            for pd in el.iter(_OVAL_NS + "public_date"):
                published = (pd.text or "").strip() or published
            for crit in el.iter(_OVAL_NS + "criterion"):
                m = pat.match(crit.get("comment") or "")
                if not m or m.group(1) not in packages or not cve:
                    continue
                text = m.group(2)
                if text.startswith("is affected and has been fixed"):
                    mv = re.search(r"note: '([^']*)'", text)
                    entry = {"cve": cve, "kind": "fixed", "version": mv.group(1) if mv else None}
                elif text.startswith("might be affected"):
                    entry = {"cve": cve, "kind": "open", "version": None}
                else:
                    continue
                entry.update(priority=priority, published=published)
                out.setdefault(m.group(1), []).append(entry)
            el.clear()
    return out


def ubuntu_oval_source_cves(entries: list[dict[str, Any]], version: str) -> dict[str, Any]:
    """CVE sets for one Ubuntu source package at one installed source version (the rule above)."""
    inst = debian_support.Version(version)
    affected: set[str] = set()
    unimportant: set[str] = set()
    undetermined: set[str] = set()
    published: dict[str, str] = {}
    for e in entries:
        if e.get("published"):
            published.setdefault(e["cve"], e["published"])
        if e["kind"] == "open":
            undetermined.add(e["cve"])
        elif e["kind"] == "fixed" and e.get("version"):
            try:
                hit = inst < debian_support.Version(e["version"])
            except Exception:
                undetermined.add(e["cve"])
                continue
            if hit:
                (unimportant if e.get("priority") == "negligible" else affected).add(e["cve"])
    undetermined -= affected | unimportant
    return {"affected": sorted(affected), "unimportant": sorted(unimportant),
            "undetermined": sorted(undetermined), "published": published}


def _sources_of(truth: dict[str, Any]) -> dict[str, str]:
    """Source package -> source version, from the A truth of one item."""
    out: dict[str, str] = {}
    for p in truth["packages"]:
        if p.get("source_version"):
            out.setdefault(p["source"], p["source_version"])
    return out


def _previous_published(item: str, cves: set[str]) -> dict[str, Any]:
    """Debian items keep the publication dates their file already has (they came from the OSV feed, which this
    build no longer reads); a CVE without a recorded date gets None."""
    p = common.corpus_dir(CORPUS) / "items" / item / "vulns-truth.json"
    prev = json.loads(p.read_text(encoding="utf-8")).get("published", {}) if p.exists() else {}
    return {c: prev.get(c) for c in sorted(cves)}


def build(limit: int | None = None, only: list[str] | None = None) -> None:
    hashes = ensure_downloads()
    a_manifest = common.load_manifest(A_CORPUS)["items"]
    targets = []
    for item in sorted(a_manifest):
        fam = a_manifest[item]["family"]
        if fam in DEBIAN_RELEASE or fam in UBUNTU_ECOSYSTEM:
            if only and item not in only:
                continue
            targets.append((item, fam))
    if limit is not None:
        targets = targets[:limit]
    # the Debian tracker (~100 MB JSON) is loaded only when a Debian item is built
    tracker = (json.loads((downloads_dir() / "debian-tracker.json").read_text(encoding="utf-8"))
               if any(fam in DEBIAN_RELEASE for _, fam in targets) else {})

    manifest = common.load_manifest(CORPUS)
    prior_sources = manifest.get("sources") or {}
    manifest["sources"] = {name: {"url": SOURCES[name], "sha256": hashes[name],
                                  "size": (downloads_dir() / name).stat().st_size} for name in SOURCES}
    if UBUNTU_OSV_ZIP in prior_sources:  # read, not re-downloaded or re-hashed here (~1 GB)
        manifest["sources"][UBUNTU_OSV_ZIP] = prior_sources[UBUNTU_OSV_ZIP]
    done = []
    # Ubuntu: per release, the OVAL entries of every source package the tuning items need
    oval: dict[str, dict[str, list[dict[str, Any]]]] = {}
    for rel in sorted({UBUNTU_RELEASE[fam] for _, fam in targets if fam in UBUNTU_RELEASE}):
        pkgs: set[str] = set()
        for item, fam in targets:
            if UBUNTU_RELEASE.get(fam) == rel:
                pkgs |= set(_sources_of(json.loads(
                    (common.corpus_dir(A_CORPUS) / "items" / item / "truth.json").read_text(encoding="utf-8"))))
        oval[rel] = ubuntu_oval_index(downloads_dir() / UBUNTU_OVAL_URLS[rel][0], rel, pkgs)
    for item, fam in targets:
        a_root = common.corpus_dir(A_CORPUS) / "items" / item
        truth = json.loads((a_root / "truth.json").read_text(encoding="utf-8"))
        src_versions = _sources_of(truth)
        per_source: dict[str, Any] = {}
        pub: dict[str, str] = {}
        for src, ver in sorted(src_versions.items()):
            if fam in DEBIAN_RELEASE:
                cves = debian_source_cves(tracker, src, ver, DEBIAN_RELEASE[fam])
                per_source[src] = {"version": ver, **cves}
            else:
                res = ubuntu_oval_source_cves(oval[UBUNTU_RELEASE[fam]].get(src, []), ver)
                pub.update(res.pop("published"))
                per_source[src] = {"version": ver, **res}
        all_cves = {c for s in per_source.values() for c in s["affected"] + s["unimportant"]}
        doc = {
            "item": item, "family": fam, "a_item": item,
            "tracker": "debian-security-tracker" if fam in DEBIAN_RELEASE else "ubuntu-cve-oval",
            "release": DEBIAN_RELEASE.get(fam) or UBUNTU_RELEASE[fam],
            "rule": ("open, or resolved with fixed_version > installed source version; "
                     "not-affected/undetermined excluded; urgency unimportant kept separately"
                     if fam in DEBIAN_RELEASE else
                     "Canonical per-release CVE OVAL: a 'fixed in V' criterion affects when the installed source "
                     "version < V (dpkg), unimportant when the CVE priority is negligible; a 'might be affected' "
                     "criterion (every open status: needs-triage, needed, pending, deferred, ignored) is "
                     "undetermined; a CVE without a criterion for the release is excluded"),
            "source_packages": per_source,
            "published": {c: pub.get(c) for c in sorted(all_cves)} if fam in UBUNTU_RELEASE
            else _previous_published(item, all_cves),
        }
        out_dir = common.corpus_dir(CORPUS) / "items" / item
        out_dir.mkdir(parents=True, exist_ok=True)
        p = out_dir / "vulns-truth.json"
        p.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        manifest["items"][item] = {"family": fam, "a_item": item,
                                   "files": {f"items/{item}/vulns-truth.json": common.sha256_file(p)},
                                   "affected_cves": sum(len(s["affected"]) for s in per_source.values()),
                                   "unimportant_cves": sum(len(s["unimportant"]) for s in per_source.values())}
        done.append(item)
        common.save_manifest(CORPUS, manifest)
    if done:
        common.assign(CORPUS, done)


def items() -> list[tuple[str, Path, Path]]:
    """F items as (A item id, A rootfs tar, F vulns-truth.json)."""
    root = common.corpus_dir(CORPUS)
    a_root = common.corpus_dir(A_CORPUS)
    out = []
    for item in sorted(common.load_manifest(CORPUS)["items"]):
        out.append((item, a_root / "items" / item / "rootfs-nodb.tar", root / "items" / item / "vulns-truth.json"))
    return out
