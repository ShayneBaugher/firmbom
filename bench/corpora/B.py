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
import shutil
from pathlib import Path
from typing import Any

from .. import common
from . import _b_buildroot, _b_openwrt as ow

CORPUS = "B"
TRUTH_RULE_OPENWRT = ("packages = usr/lib/opkg/status entries; files = usr/lib/opkg/info/<pkg>.list; "
                      "elf_files = the regular files that the listed paths stand for (symlinks inside the archive "
                      "followed) and that start with the ELF magic; source_path and source_name from the Source and "
                      "SourceName fields of each package's .ipk control file (release feed, same architecture); "
                      "licence and cpe_product from the feed index")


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
    for p in doc["packages"]:
        f = feed.get(p["name"], {})
        c = ctl.get(p["name"], {})
        # Source path from the package's own .ipk control file (the feed index no longer carries it).
        src = c.get("source", "")
        p["source_path"] = src
        p["source_basename"] = src.rsplit("/", 1)[-1] if src else ""
        p["source_name"] = c.get("source_name", "")
        p["ipk"] = {k: c[k] for k in ("ipk_url", "ipk_sha256", "control_version", "error") if k in c}
        # ``cpe_product`` (from ``CPE-ID``, where the feed gives one) is kept for the detail only
        p["cpe_product"] = ow.cpe_product(f.get("CPE-ID", ""))
        p["licence"] = f.get("License", "")
        p["feed_version"] = f.get("Version", "")
    doc["source_path_count"] = sum(1 for p in doc["packages"] if p["source_path"])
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
