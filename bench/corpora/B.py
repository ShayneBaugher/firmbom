"""Corpus B: embedded Linux builds with build-system truth.

Part 1 (OpenWrt): generic rootfs tarballs of five releases and their targets; truth from the image's own opkg
database and the release feed index (see ``_b_openwrt.py``).
Part 2 (Buildroot): QEMU defconfigs built with a package fragment; truth from ``make legal-info`` and
``output/build/packages-file-list.txt`` (see ``_b_buildroot.py``; the builds run in the Docker builder under
``bench/docker/B``, driven by ``bench/docker/B/run_buildroot.ps1``).

Layout under ``<data root>/corpora/B``:
  src/<release>/<target>/        downloaded OpenWrt tarballs, sha256sums, manifests, feed indexes (kept, not items)
  br/                            Buildroot download cache, ccache, per-config outputs and logs
  items/<id>/rootfs-nodb.tar     OpenWrt item image (no /usr/lib/opkg)  -- or rootfs.tar for Buildroot
  items/<id>/truth.json          package truth
  items/<id>/openwrt.manifest    release manifest (OpenWrt only, when published)
"""

from __future__ import annotations

import json
import re
import shutil
from collections import Counter
from pathlib import Path
from typing import Any

from .. import common
from . import _b_buildroot, _b_openwrt as ow, _b_srcmap as _srcmap


def _lookup_source(smap: dict[str, Any], name: str) -> tuple[dict[str, Any] | None, bool]:
    """Makefile record for a binary package. A library package named with its soname (libubox20240329,
    libmbedtls21) is looked up without the trailing digits when the exact name is not defined (libubox,
    libmbedtls); the second value says so."""
    if name in smap:
        return smap[name], False
    if name.startswith("lib"):
        base = re.sub(r"[\d.]+$", "", name)
        if base != name and len(base) > 3 and base in smap:
            return smap[base], True
    return None, False


def _b_match_version(v: str | None) -> str:
    """Upstream part of a kmod version ('6.6.144-r1' -> '6.6.144'); the item's kernel version is the most common."""
    return re.sub(r"-r?\d+$", "", (v or "").strip())

CORPUS = "B"
TRUTH_RULE_OPENWRT = ("packages = usr/lib/opkg/status entries; files = usr/lib/opkg/info/<pkg>.list; "
                      "elf_files = the regular files that the listed paths stand for (symlinks inside the archive "
                      "followed) and that start with the ELF magic; source identity from the OpenWrt Makefile map of "
                      "the release (_b_srcmap.py: define Package/NAME and KernelPackage/NAME in the core and feed trees "
                      "at the tag and pinned commits; source_path, source_basename, src_pkg_name), with the ipk control "
                      "Source as fallback and cross-check; in_tree_kernel for kmod-* under package/kernel/linux; "
                      "source_local when the package Makefile downloads nothing (no PKG_SOURCE*, only build-system "
                      "includes; _b_srcmap.makefile_source_is_local); "
                      "kernel_version from the kmods; licence and cpe_product from the feed index")


def _root() -> Path:
    return common.corpus_dir(CORPUS)


def _write_truth(item: str, doc: dict[str, Any]) -> Path:
    p = _root() / "items" / item / "truth.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return p


def _record(m: dict[str, Any], item: str, paths: list[Path], source: dict[str, Any]) -> None:
    files = {}
    for p in paths:
        rel = p.relative_to(_root()).as_posix()
        files[rel] = common.sha256_file(p)
    m["items"][item] = {"files": files, "source": source}


def _build_openwrt_one(m: dict[str, Any], rel: str, target: str, src_root: Path, scratch: Path) -> str | None:
    got = ow.fetch_release_target(rel, target, src_root)
    if got is None:
        print(f"skip {rel} {target}: no rootfs tarball published")
        return None
    item = ow.item_id(rel, target)
    out = _root() / "items" / item
    doc = ow.build_item(got["rootfs_path"], rel, target, out, scratch / item)
    feed, feed_src = ow.feed_indexes(rel, doc["arch"], got["dir"])
    ctl = ow.fetch_controls(rel, doc["arch"], doc["packages"], feed, got["dir"])
    smap = _srcmap.build_release(rel, _root()).get("packages", {})
    local_dirs = _srcmap.local_source_dirs(rel, _root())
    methods: dict[str, int] = {}
    disagreements = []
    for p in doc["packages"]:
        f = feed.get(p["name"], {})
        c = ctl.get(p["name"], {})
        ipk_src = c.get("source", "")
        ipk_base = ipk_src.rsplit("/", 1)[-1] if ipk_src else ""
        mp, via_soname = _lookup_source(smap, p["name"])
        tc = got.get("toolchain") or {}
        # The C library and the compiler runtime are defined in package/libs/toolchain, a container directory;
        # their upstream is the toolchain of the target (the C library and GCC named by its SDK file)
        from_sdk = False
        if mp and mp["dir"] == "package/libs/toolchain":
            if p["name"] == "libc" and tc.get("libc"):
                mp = {"dir": f"toolchain/{tc['libc']}", "repo": "core", "pkg_name": tc["libc"]}
                via_soname, from_sdk = False, True
            elif p["name"].startswith("libgcc") and tc.get("gcc"):
                mp = {"dir": "toolchain/gcc", "repo": "core", "pkg_name": "gcc"}
                via_soname, from_sdk = False, True
        # Source identity: the Makefile map (exact release tree) first; the ipk control Source as fallback
        if mp:
            method, src_dir = ("toolchain-sdk" if from_sdk else "makefile-soname" if via_soname else "makefile"), mp["dir"]
            base, pkg_name, repo = src_dir.rsplit("/", 1)[-1], mp.get("pkg_name", ""), mp["repo"]
            if ipk_base and ipk_base != base:
                disagreements.append({"name": p["name"], "makefile": base, "ipk": ipk_base})
        elif ipk_base:
            method, src_dir, base, pkg_name, repo = "ipk", ipk_src, ipk_base, "", ""
        else:
            method, src_dir, base, pkg_name, repo = "none", "", "", "", ""
        methods[method] = methods.get(method, 0) + 1
        p["source_method"] = method
        p["source_path"] = src_dir
        p["source_basename"] = base
        p["src_pkg_name"] = pkg_name
        p["src_repo"] = repo
        p["ipk_source"] = ipk_src
        p["in_tree_kernel"] = bool(p["name"].startswith("kmod-") and src_dir.startswith("package/kernel/linux"))
        # Makefile with no download (source kept in the tree): the version is OpenWrt's own (see
        # _b_srcmap.makefile_source_is_local); None when the Makefile is not in the release trees
        p["source_local"] = local_dirs.get(f"{repo}:{src_dir}") if repo else None
        p["source_name"] = c.get("source_name", "")
        p["ipk"] = {k: c[k] for k in ("ipk_url", "ipk_sha256", "control_version", "error") if k in c}
        # ``cpe_product`` (from ``CPE-ID``, where the feed gives one) is kept for the detail only
        p["cpe_product"] = ow.cpe_product(f.get("CPE-ID", ""))
        p["licence"] = f.get("License", "")
        p["feed_version"] = f.get("Version", "")
    kvers = Counter(_b_match_version(p["version"]) for p in doc["packages"] if p["in_tree_kernel"])
    doc["kernel_version"] = kvers.most_common(1)[0][0] if kvers else ""
    doc["source_method_counts"] = methods
    doc["source_disagreements"] = disagreements
    doc["source_map"] = {"file": f"srcs/{rel}/source-map.json"}
    doc.update({
        "corpus": CORPUS, "item": item, "kind": "openwrt-rootfs", "release": rel, "target": target,
        "source": {"rootfs_url": got["rootfs_url"], "rootfs_sha256": got["sha256"],
                   "rootfs_name": got["rootfs_name"], "sums_url": got["sums_url"],
                   "manifest_url": got["manifest_url"], "feed_indexes": feed_src},
        "truth_rule": TRUTH_RULE_OPENWRT,
    })
    tpath = _write_truth(item, doc)
    paths = [out / "rootfs-nodb.tar", tpath]
    if got["manifest_path"]:
        dst = out / "openwrt.manifest"
        shutil.copyfile(got["manifest_path"], dst)
        paths.append(dst)
    _record(m, item, paths, doc["source"])
    print(f"{item}: {doc['status_packages']} packages, {sum(1 for p in doc['packages'] if p['elf_files'])} with ELF")
    return item


def build_openwrt(m: dict[str, Any]) -> list[str]:
    """Download, verify and index every published OpenWrt (release, target); returns the item ids built.

    A (release, target) that fails on the servers is reported and skipped; rerunning the build picks it up.
    """
    ids: list[str] = []
    src_root = _root() / "src"
    scratch = common.data_root() / "tmp" / "B-openwrt"
    for rel in ow.RELEASES:
        for target in ow.TARGETS:
            try:
                item = _build_openwrt_one(m, rel, target, src_root, scratch)
            except Exception as e:  # report and continue; a rerun picks the item up
                print(f"FAILED {rel} {target}: {type(e).__name__}: {e}")
                continue
            if item:
                ids.append(item)
    return ids


def build(limit: int | None = None) -> None:
    """Build or refresh every B item. ``limit`` is accepted for the CLI and ignored (corpus B is small)."""
    m = common.load_manifest(CORPUS)
    build_openwrt(m)
    _b_buildroot.build_all(m, _root() / "items", common.data_root() / "tmp" / "B-buildroot")
    m["items"] = dict(sorted(m["items"].items()))
    common.save_manifest(CORPUS, m)
    common.assign(CORPUS, list(m["items"]))
    print(f"B: {len(m['items'])} items in manifest")


def items() -> list[tuple[str, Path, Path]]:
    m = common.load_manifest(CORPUS)
    out = []
    for item in sorted(m["items"]):
        d = _root() / "items" / item
        img = next((p for p in (d / "rootfs-nodb.tar", d / "rootfs.tar") if p.exists()), None)
        truth = d / "truth.json"
        if img is not None and truth.exists():
            out.append((item, img, truth))
    return out
