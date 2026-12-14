"""OpenWrt distribution file lists: the package that installs a file, for images that say which OpenWrt they are.

Many OpenWrt binaries state no version of their own. ubus, uci, procd, netifd and odhcpd carry git snapshot
versions ("2022-02-21-b32a0e17-1") that the binary never prints, and an image whose package database was removed
has nothing else to say which one it is. The release an image states (``/etc/openwrt_release``: DISTRIB_RELEASE,
DISTRIB_ARCH, DISTRIB_TARGET) is enough: the official package feeds of that release list the install path of
every ELF file they ship. ``data/openwrt_index.json.xz`` (built by ``tools/build_openwrt_index.py``) holds those
lists, per release and architecture (feed packages) and per release and target (kernel modules and target
packages).

Rules:
  * Only when the image states an OpenWrt release that the pack has, for its architecture or, when the pack lacks
    that architecture, for another of the same CPU family and byte order (arm_cortex-a7 for arm_cortex-a15:
    one source tree builds a release's feeds for all of them; the basis names the list used and the evidence
    confidence is lower). Nothing else fires.
  * A file at a listed path is assigned to the listed package at its listed version. The basis is
    "distribution file list for OpenWrt <release> <arch>", with evidence confidence below a package database.
  * Packs of format 2 give each listed file's content digest. A release directory's feeds keep being rebuilt
    after the release (LuCI, the packages feed), and variants install the same path (odhcpd, odhcpd-ipv6only):
    the version is assigned only to a file whose content is a listed build's, and of several packages listing a
    path, the one whose content the file has. A file at a path one package lists whose content no listed build has
    is that package, version unknown (``firmbom:openwrt_index_versions`` records the listed version), unless the
    image's own sightings name the package's project (they say more).
  * luci-base whose build is not a listed one takes the LuCI revision its own version file states (version.uc,
    version.lua: the package's version is that revision), when the file writes it as the feed writes the version.
  * An image whose LuCI version file states another revision than the feed's luci-base is an older build of the
    LuCI feed: a LuCI package's file unchanged between the builds matches the listed digest, so a listed version dated
    after the image's LuCI revision is not taken (the package is named, version unknown; luci-base takes the stated revision as above). A name without a
    build has the same evidence confidence as a versioned listing: only its version is unknown.
  * A file a package database or known-file hash already owns is left alone.
  * A version a binary or another detector states is never replaced: a different listed version is recorded
    as a conflict (evidence and a property on the stated sighting) and the file is not assigned.
  * Paths absent from the pack are left alone.
  * A kernel module built from the kernel tree (kmod-* whose version's upstream part is the kernel version of
    its /lib/modules/<kver>/ directory) that a sighting claims is left to the kernel identification: it is the
    kernel's module. One nothing claims (its modinfo says it is out of tree) takes its package.

Packs: the bundled data file (a small default) plus any packs named by ``FIRMBOM_OPENWRT_INDEX`` (os.pathsep
separated; an empty value disables the bundled default) and by ``scan --openwrt-index FILE``. Later packs win a
key they share. Each assignment records the hash of the pack it came from (``firmbom:openwrt_index_pack``).
"""

from __future__ import annotations

import itertools
import logging
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

from ..model import ORIGIN_OSS, Candidate, Evidence
from .detectors._util import detection_roots, guess_type, parse_kv, read_text

log = logging.getLogger("firmbom.openwrt_index")

FORMAT = "firmbom-openwrt-index/2"
FORMATS = ("firmbom-openwrt-index/1", FORMAT)  # 1: no file digests
PACK_ENV = "FIRMBOM_OPENWRT_INDEX"
BUNDLED = Path(__file__).resolve().parents[1] / "data" / "openwrt_index.json.xz"
RELEASE_FILE = "/etc/openwrt_release"
CONFIDENCE = 0.8


def _pack_paths(extra: Iterable[Path] = ()) -> list[Path]:
    """The packs in load order, later ones winning a key they share: the bundled default (unless
    ``FIRMBOM_OPENWRT_INDEX`` is set empty, which disables it), then the packs ``FIRMBOM_OPENWRT_INDEX`` names
    (os.pathsep-separated), then the ``extra`` packs a scan was given (``--openwrt-index``)."""
    env = os.environ.get(PACK_ENV)
    out: list[Path] = []
    if env is None or env.strip():  # an empty value disables the bundled default
        if BUNDLED.is_file():
            out.append(BUNDLED)
        if env is not None:
            out.extend(Path(p) for p in env.split(os.pathsep) if p.strip())
    out.extend(Path(p) for p in extra)
    return out


@lru_cache(maxsize=8)
def _load(path_str: str) -> dict[str, Any] | None:
    import json
    import lzma

    try:
        with lzma.open(path_str, "rt", encoding="utf-8") as f:
            doc = json.load(f)
    except (OSError, ValueError, lzma.LZMAError) as exc:
        log.warning("OpenWrt index %s unreadable: %s", path_str, exc)
        return None
    if not isinstance(doc, dict) or doc.get("format") not in FORMATS or not isinstance(doc.get("packs"), dict):
        log.warning("OpenWrt index %s has an unknown format", path_str)
        return None
    return doc


def load(path: Path | None = None, extra: Iterable[Path] = ()) -> dict[str, Any] | None:
    """The pack document, or None when there is no pack (then nothing fires).

    With ``path``: that one pack only. Otherwise the configured packs (see ``_pack_paths``) merged: a key that two
    packs give is taken from the later one, and ``sources`` names, per key, the pack hash it came from."""
    paths = [Path(path)] if path is not None else _pack_paths(extra)
    docs = [(p, d) for p, d in ((p, _load(str(p))) for p in paths) if d is not None]
    if not docs:
        return None
    if len(docs) == 1 and path is not None:
        return docs[0][1]
    packs: dict[str, Any] = {}
    sources: dict[str, str] = {}
    hashes: list[str] = []
    for _, doc in docs:
        sha = str(doc.get("pack_sha256") or "")
        hashes.append(sha)
        for key, entry in doc["packs"].items():
            packs[key] = entry
            sources[key] = sha
    return {"format": FORMAT, "packs": packs, "sources": sources, "pack_sha256s": hashes}


def source_hash(pack: dict[str, Any], key: str) -> str:
    """The hash of the pack that supplied ``key`` (recorded on every assignment the pack makes)."""
    return str(pack.get("sources", {}).get(key) or pack.get("pack_sha256") or "")


def release_facts(root) -> dict[str, str] | None:
    """{release, arch, target} the root's /etc/openwrt_release states, or None when it states no OpenWrt release."""
    text = read_text(root, RELEASE_FILE, 8192)
    if not text:
        return None
    kv = parse_kv(text)
    rel, arch = kv.get("DISTRIB_RELEASE", "").strip(), kv.get("DISTRIB_ARCH", "").strip()
    if not rel or not arch:
        return None
    return {"release": rel, "arch": arch, "target": kv.get("DISTRIB_TARGET", "").strip()}


_KERNEL_DIR = re.compile(r"^/lib/modules/([^/]+)/")
_UPSTREAM = re.compile(r"^(\d+\.\d+\.\d+)")


def _in_tree_kmod(path: str, name: str, version: str) -> bool:
    """A kmod built from the kernel tree: its version's upstream part is the kernel version its directory
    (/lib/modules/<kver>/) names. The kernel identifies those (every kernel module of the image is its
    kernel's), so the package name is not given to them. Out-of-tree kmods keep their own package."""
    if not name.startswith("kmod-"):
        return False
    d, u = _KERNEL_DIR.match(path), _UPSTREAM.match(version or "")
    return bool(d and u and d.group(1) == u.group(1))


def _lookup(pack: dict[str, Any], facts: dict[str, str]) -> list[tuple[str, dict[str, Any]]]:
    """The pack entries that apply to an image: its target's kernel modules and target packages first, then its
    architecture's feed packages. Each entry is (key, entry)."""
    out: list[tuple[str, dict[str, Any]]] = []
    rel = facts["release"]
    for key in (f"{rel}|{facts['target']}" if facts["target"] else "", f"{rel}|{facts['arch']}"):
        entry = pack["packs"].get(key) if key else None
        if isinstance(entry, dict) and isinstance(entry.get("files"), dict):
            out.append((key, entry))
    if not any(k == f"{rel}|{facts['arch']}" for k, _ in out):
        sib = _sibling_arch(pack, rel, facts["arch"])
        if sib:
            out.append(sib)
    return out


def _arch_family(arch: str) -> str:
    """The CPU family and byte order of an OpenWrt package architecture: arm_cortex-a15_neon-vfpv4 -> arm,
    mipsel_24kc -> mipsel (mips_24kc is big-endian: another family)."""
    return arch.split("_", 1)[0]


def _sibling_arch(pack: dict[str, Any], rel: str, arch: str) -> tuple[str, dict[str, Any]] | None:
    """The feed file list of another architecture of the same family in the same release, for an architecture
    the pack lacks. A release's feed packages are built from one source tree for every architecture: on OpenWrt
    24.10.8 armsr/armv7 (arm_cortex-a15_neon-vfpv4) the arm_cortex-a7_neon-vfpv4 list names the same package and
    upstream release for every file it lists, differing only in build revisions (-r1/-r2), as much as an image's
    own architecture list does."""
    fam = _arch_family(arch)
    for key in sorted(pack["packs"]):
        r, _, other = key.partition("|")
        entry = pack["packs"][key]
        if r == rel and "/" not in other and other != arch and _arch_family(other) == fam \
                and isinstance(entry, dict) and isinstance(entry.get("files"), dict):
            return key, entry
    return None


def _has_digests(entry: dict[str, Any]) -> bool:
    return any(isinstance(v, list) for v in itertools.islice(entry["files"].values(), 1))


def _pick(listed: Any, entry: dict[str, Any], node) -> tuple[Any, bool] | None:
    """What a listed path says about the image's file: (package index, True) for the listed build it is (format 1:
    the one package listing it), (package name, False) when the one package listing the path is not that build,
    None when it cannot say (several packages list the path and none has the file's content)."""
    if isinstance(listed, int):
        return listed, True
    digest = (getattr(node, "sha256", None) or "")[:len(listed[0][1])] if node is not None and listed else ""
    exact = sorted({i for i, d in listed if d == digest})
    if len({tuple(entry["packages"][i][:2]) for i in exact}) == 1:
        return exact[0], True
    names = {entry["packages"][i][0] for i, _ in listed}
    if not exact and len(names) == 1:
        return next(iter(names)), False
    return None


_LUCI_VERSION_FILES = ("/usr/share/ucode/luci/version.uc", "/usr/lib/lua/luci/version.lua")
_LUCI_REVISION = re.compile(r"""(?:\brevision|\bluciversion)\s*=\s*['"]([^'"\s]{4,64})['"]""")


def _luci_revision(root, listed_versions: list[str]) -> tuple[str, str] | None:
    """The LuCI revision luci-base states in its own version file (luci-base installs it, and its package version
    is that revision), when the file's revision is written as the feed writes the package's versions: OpenWrt 19.07
    appends a package release ("-1") the file does not carry, so there the file does not give the version."""
    for path in _LUCI_VERSION_FILES:
        text = read_text(root, path, 65536)
        if not text:
            continue
        m = _LUCI_REVISION.search(text)
        if not m:
            return None
        rev = m.group(1)
        if any(v.count("-") == rev.count("-") for v in listed_versions):
            return rev, path
        return None
    return None


_LUCI_DAY = re.compile(r"^(?:git-)?(\d{2})\.(\d{3})\.\d+")  # LuCI's git-24.264.56413-c7a3562 / 26.205.85413~cac97ed
_ISO_DAY = re.compile(r"^(\d{4})[-.](\d{2})[-.](\d{2})")    # a snapshot date: 2023-03-15-9b5b683f-1, 2023.03.15~...


def _version_day(v: str) -> tuple[int, int] | None:
    """(year, day of year) a LuCI-feed version is dated by, None when it carries no date."""
    import datetime
    m = _LUCI_DAY.match(v)
    if m:
        return 2000 + int(m.group(1)), int(m.group(2))
    m = _ISO_DAY.match(v)
    if m:
        try:
            d = datetime.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        except ValueError:
            return None
        return d.year, d.timetuple().tm_yday
    return None


STAMP_MIN_DATED = 5       # dated listed builds the image must hold before its file times can date it
STAMP_AGREE = 0.8         # the share of them dated on or before the files' times


_MAX_DATED_TIME = 32503680000  # 3000-01-01Z: Windows cannot convert times past 3001, and no build is dated later


def _stamp(root, rel_paths: Iterable[str]) -> int | None:
    """The newest modification time of the image's files at ``rel_paths`` (OpenWrt stamps every file of an image
    with its build's SOURCE_DATE_EPOCH), None when the extraction kept none."""
    times = [m for p in rel_paths for n in [root.lget(p)] if n is not None
             for m in [(getattr(n, "meta", None) or {}).get("mtime")]
             if isinstance(m, int) and 0 < m <= _MAX_DATED_TIME]  # a crafted far-future time cannot be dated
    return max(times) if times else None


def _day(ts: int) -> tuple[int, int]:
    import datetime
    d = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).date()
    return d.year, d.timetuple().tm_yday


def _after(day: tuple[int, int], ts: int) -> bool:
    """``day`` is later than the day after the time ``ts`` (a day of slack for time zones)."""
    import datetime
    return datetime.date(day[0], 1, 1) + datetime.timedelta(days=day[1] - 1) > \
        datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).date() + datetime.timedelta(days=1)


def _times_date_builds(root, hits) -> bool:
    """True when the image's file times date the listed builds it holds: most of its digest-matched builds whose
    versions carry a date are dated on or before their files' times. A fixed constant older than the packages
    (Yocto's 2018 default) or times a copy reset fail it."""
    dated = agree = 0
    for (_key, ref, exact), (entry, rel_paths) in hits.items():
        if not exact:
            continue
        day, ts = _version_day(entry["packages"][ref][1] or ""), _stamp(root, rel_paths)
        if day is None or ts is None:
            continue
        dated += 1
        agree += not _after(day, ts)
    return dated >= STAMP_MIN_DATED and agree >= STAMP_AGREE * dated


def _luci_stated(root) -> tuple[str, str] | None:
    """(revision, file) the image's LuCI version file states, in whatever form."""
    for path in _LUCI_VERSION_FILES:
        text = read_text(root, path, 65536)
        if text:
            m = _LUCI_REVISION.search(text)
            return (m.group(1), path) if m else None
    return None


def _index_candidate(pack: dict, key: str, entry: dict[str, Any], facts: dict[str, Any], where: str, name: str,
                     version: str | None, source: Any, feed: Any, stated: Any, rebuilt: Any,
                     files: list[str]) -> Candidate:
    """The package sighting for one hit of the index: its identity basis, properties and evidence."""
    listed = key.partition("|")[2]
    sibling = "/" not in listed and listed != facts["arch"]
    basis = f"distribution file list for OpenWrt {facts['release']} {facts['arch']}"
    if sibling:
        basis = (f"distribution file list for OpenWrt {facts['release']} {listed} (same family as the "
                 f"image's {facts['arch']}, which the index lacks)")
    props = {"firmbom:identity_basis": basis, "firmbom:arch": facts["arch"], "firmbom:openwrt_feed": feed,
             "firmbom:openwrt_list": key, "firmbom:openwrt_index_pack": source_hash(pack, key)}
    if stated:
        props["firmbom:version_basis"] = f"LuCI revision stated in {stated[1]}"
        props["firmbom:openwrt_index_versions"] = " ".join(sorted({r[1] for r in entry["packages"]
                                                                  if r[0] == name}))
    elif version is not None:
        props["firmbom:version_basis"] = basis + (" (file content matches the listed build)"
                                                  if _has_digests(entry) else "")
    else:
        props["firmbom:openwrt_index_versions"] = " ".join(sorted({r[1] for r in entry["packages"]
                                                                  if r[0] == name}))
    if source:
        props["firmbom:source_package"] = source
    conf = CONFIDENCE - 0.1 if sibling else CONFIDENCE
    detail = (f"{name} {version} installs these ELF files in OpenWrt {facts['release']} {facts['arch']} "
              f"({feed} feed); the image states that release" if version is not None else
              f"{name} installs these paths in OpenWrt {facts['release']} {facts['arch']} ({feed} feed); "
              f"the image's build of them is not the listed one, so its version is unknown")
    if stated:
        detail = (f"{name} installs these paths in OpenWrt {facts['release']} {facts['arch']} ({feed} feed); "
                  f"the image's build is not the listed one, and {stated[1]} states revision {version}")
    elif rebuilt:
        detail = (f"{name} installs these paths in OpenWrt {facts['release']} {facts['arch']} ({feed} feed); "
                  f"the listed build {rebuilt} has the same content but is dated after the image's files, "
                  f"so the image holds an earlier build whose version the list does not give")
    return Candidate(
        name=name, version=version, type=guess_type(files), origin=ORIGIN_OSS,
        purl_type="opkg", namespace="openwrt", files=sorted(files), owns_files=True, properties=props,
        evidence=[Evidence(
            method="openwrt-index", detail=detail, location=where,
            quote=f"DISTRIB_RELEASE={facts['release']}\nDISTRIB_ARCH={facts['arch']}",
            # (a name without a build rests on the same listing as a versioned one: the version is left
            # out, not the identity in doubt)
            confidence=conf)])


def candidates(view, cands: list[Candidate], pack: dict[str, Any] | None = None) -> list[Candidate]:
    """Package sightings for the files of OpenWrt images that state a release the pack covers.

    ``cands``: the sightings already made. They are read for ownership and stated versions, and a conflicting
    stated version gets evidence and a property; they are not otherwise changed.
    """
    from ..core.versions import versions_agree
    from .distro_versions import related

    pack = pack if pack is not None else load()
    if not pack:
        return []
    claims: dict[str, list[Candidate]] = {}
    for c in cands:
        for f in c.files:
            claims.setdefault(f, []).append(c)
    out: list[Candidate] = []
    for root in detection_roots(view):
        facts = release_facts(root)
        if facts is None:
            continue
        entries = _lookup(pack, facts)
        if not entries:
            continue
        release_node = root.lget(RELEASE_FILE)
        where = release_node.path if release_node is not None else RELEASE_FILE
        # (entry key, package index or name, exact build) -> root-relative paths the image has
        hits: dict[tuple[str, Any, bool], tuple[dict[str, Any], list[str]]] = {}
        for rel_path in root.paths():
            for key, entry in entries:
                listed = entry["files"].get(rel_path)
                if listed is None:
                    continue
                pick = _pick(listed, entry, root.lget(rel_path))
                if pick is not None:
                    hits.setdefault((key, pick[0], pick[1]), (entry, []))[1].append(rel_path)
                break
        sighted = {c.name for c in cands if c.name}
        dates_builds = _times_date_builds(root, hits)
        kernel_files: list[tuple[str, str, str]] = []  # (image path, kernel release, kmod package)
        for (key, ref, exact), (entry, rel_paths) in sorted(hits.items(), key=lambda kv: (kv[0][0], str(kv[0][1]),
                                                                                         kv[0][2])):
            stated = None  # (version, file): the version the package's own file states
            rebuilt = None  # the listed version of a build matching the file but dated after the image's build
            if exact:
                name, version, source, feed = entry["packages"][ref]
                luci = _luci_stated(root) if feed == "luci" else None
                base = [r[1] for r in entry["packages"] if r[0] == "luci-base"]
                built, listed_day = (_version_day(luci[0]) if luci else None), _version_day(version or "")
                if luci and base and not any(v == luci[0] or v.startswith(luci[0] + "-") for v in base) and not (
                        built and listed_day and listed_day <= built):
                    # the image's LuCI is an older build of the feed than the listed one (its version file states
                    # another revision): a LuCI package's file unchanged between the two builds matches the listed
                    # build's digest, but its version is the older build's, which the list does not give
                    stated = _luci_revision(root, base) if name == "luci-base" else None
                    version = stated[0] if stated else None
                ts = _stamp(root, rel_paths) if dates_builds and not stated else None
                if ts is not None and listed_day is not None and _after(listed_day, ts):
                    # the listed build is dated after the image was built: the release's feed was rebuilt later with
                    # a version whose file did not change (OpenWrt 23.05.5's jsonfilter 2025-04-18 is byte-identical
                    # to the image's 2024-01-23), so the digest matches but the version is an older build's
                    version, rebuilt = None, entry["packages"][ref][1]
            else:
                name = ref
                recs = [r for r in entry["packages"] if r[0] == name]
                version, source, feed = None, recs[0][2], recs[0][3]
                if any(related(x, name, source) or related(name, x) for x in sighted):
                    continue  # the image's own sightings of the project say more than a name without a build
                stated = _luci_revision(root, [r[1] for r in recs]) if name == "luci-base" else None
                if stated:
                    version = stated[0]
            files: list[str] = []
            for rel_path in sorted(rel_paths):
                node = root.lget(rel_path)
                if node is None or node.kind != "file":
                    continue
                vpath = node.path  # the image's path, with its container: "image.tar/usr/bin/x"
                claimed = claims.get(vpath, [])
                if _in_tree_kmod(rel_path, name, version or ""):
                    # the kernel's module (OpenWrt versions it with the kernel): identified through the kernel, not
                    # its package. One the kernel identification left out (button-hotplug: OpenWrt's own module,
                    # not flagged in-tree) is reported as a sighting of that kernel
                    # (a sighting by the file's name alone, unversioned and owning nothing, is no identification)
                    if not any(c.version or c.owns_files for c in claimed):
                        kernel_files.append((vpath, _KERNEL_DIR.match(rel_path).group(1), name))
                    continue
                if any(c.owns_files for c in claimed):
                    continue  # a package database or known-file hash owns it: left alone
                if version is None:
                    if any(c.version for c in claimed):
                        continue  # a stated version stays with its sighting
                    files.append(vpath)
                    continue
                conflict = [c for c in claimed if c.version and not versions_agree(c.version, version)
                            and (related(c.name, name, source) or related(name, c.name))]
                if conflict:
                    for c in conflict:
                        c.evidence.append(Evidence(
                            method="openwrt-index",
                            detail=(f"OpenWrt {facts['release']} {facts['arch']} lists this file in {name} "
                                    f"{version}; the stated version is kept"),
                            location=vpath, quote=f"Package: {name}\nVersion: {version}", confidence=0.3))
                        c.properties.setdefault("firmbom:openwrt_index_version", version)
                    continue
                files.append(vpath)
            if not files:
                continue
            out.append(_index_candidate(pack, key, entry, facts, where, name, version, source, feed, stated,
                                        rebuilt, files))
        by_release: dict[str, list[tuple[str, str]]] = {}
        for vpath, kver, pkg in kernel_files:
            by_release.setdefault(kver, []).append((vpath, pkg))
        for kver, rows in sorted(by_release.items()):
            out.append(Candidate(
                name="linux_kernel", version=kver, type="operating-system", supplier="kernel.org", origin=ORIGIN_OSS,
                licenses=["GPL-2.0-only"], purl_type="generic", cpe="linux:linux_kernel",
                files=sorted(v for v, _ in rows), group_key="sig:linux_kernel", owns_files=False,
                properties={"firmbom:kernel_module": " ".join(sorted({p for _, p in rows}))},
                evidence=[Evidence(
                    method="openwrt-index",
                    detail=(f"OpenWrt {facts['release']} builds these modules with kernel {kver} and versions them "
                            f"with it ({', '.join(sorted({p for _, p in rows}))[:200]})"),
                    location=where, quote=f"DISTRIB_RELEASE={facts['release']}", confidence=CONFIDENCE)]))
    return out
