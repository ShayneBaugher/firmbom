"""Corpus B, part 2: Buildroot QEMU builds with build-system truth (ingest only; the builds run in Docker).

The Docker builder (``bench/docker/B``) writes, per defconfig, into ``<corpus root>/br/out/<defconfig>/``:
  rootfs.tar                    output/images/rootfs.tar, the item image
  manifest.csv                  legal-info/manifest.csv (PACKAGE, VERSION, LICENSE, ...)
  packages-file-list.txt        output/build/packages-file-list.txt (which package installed which target file)
  config, BUILDROOT_VERSION     the resulting .config and the Buildroot release

Truth: the packages are the manifest's target packages; a package's files are the target paths that
packages-file-list.txt assigns to it; its ELF files are the regular ELF files those paths stand for
(symlinks inside the archive followed). Buildroot images carry no package database, so nothing here reads one.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import shutil
import tarfile
from pathlib import Path
from typing import Any

from .. import common
from ._b_openwrt import _is_elf, _norm, _resolve

OUT_DIR_NAME = "out"


def out_root() -> Path:
    return common.corpus_dir("B") / "br" / OUT_DIR_NAME


def _rel_target_path(raw: str) -> str | None:
    """Normalise a target path from packages-file-list.txt to '/bin/busybox' form, None for non-paths."""
    p = raw.strip().strip('"')
    if not p or p.endswith("/"):
        return None
    if p.startswith("./"):
        p = p[1:]
    if not p.startswith("/"):
        p = "/" + p
    return p


def parse_file_list(text: str, package_names: set[str]) -> dict[str, list[str]]:
    """package name -> target paths, from packages-file-list.txt.

    Each line names a package and one file it installed. The package is the first field when it is a known
    package name, otherwise the last field is; the other field is the path. Tab or space separated.
    """
    out: dict[str, list[str]] = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        fields = line.split("\t") if "\t" in line else line.split()
        fields = [f.strip() for f in fields if f.strip()]
        if len(fields) < 2:
            continue
        if fields[0] in package_names:
            pkg, raw = fields[0], fields[-1]
        elif fields[-1] in package_names:
            pkg, raw = fields[-1], fields[0]
        else:
            continue
        path = _rel_target_path(raw)
        if path is None:
            continue
        out.setdefault(pkg, []).append(path)
    return out


def read_manifest(csv_path: Path) -> list[dict[str, str]]:
    text = csv_path.read_text(encoding="utf-8", errors="replace")
    rows = list(csv.DictReader(io.StringIO(text)))
    out = []
    for r in rows:
        name = (r.get("PACKAGE") or "").strip()
        if name:
            out.append({"name": name, "version": (r.get("VERSION") or "").strip(),
                        "licence": (r.get("LICENSE") or "").strip()})
    return out


def build_item(cfg: str, src: Path, items_dir: Path, scratch: Path) -> dict[str, Any]:
    """Copy rootfs.tar into items/br-<cfg>/ and write its truth.json. Returns the truth document."""
    item = f"br-{cfg}"
    out = items_dir / item
    out.mkdir(parents=True, exist_ok=True)
    manifest = read_manifest(src / "manifest.csv")
    names = {p["name"] for p in manifest}
    file_map = parse_file_list((src / "packages-file-list.txt").read_text(encoding="utf-8", errors="replace"), names)

    scratch.mkdir(parents=True, exist_ok=True)
    members: dict[str, tarfile.TarInfo] = {}
    with tarfile.open(src / "rootfs.tar", "r:") as t:
        for m in t.getmembers():
            members[_norm(m.name)] = m
        cache: dict[str, str | None] = {}

        def elf_target(path: str) -> str | None:
            rel_name = path.lstrip("/")
            if rel_name not in cache:
                final = _resolve(members, rel_name)
                hit = None
                if final is not None:
                    fm = members[final]
                    head = t.extractfile(fm).read(4) if fm.size >= 4 else b""
                    if _is_elf(head):
                        hit = "/" + final
                cache[rel_name] = hit
            return cache[rel_name]

        packages = []
        for p in manifest:
            files = sorted(set(file_map.get(p["name"], [])))
            elf_files = sorted({e for e in (elf_target(f) for f in files) if e})
            packages.append({"name": p["name"], "version": p["version"], "licence": p["licence"],
                            "source_basename": "", "source_path": "", "files": files, "elf_files": elf_files})
    shutil.copyfile(src / "rootfs.tar", out / "rootfs.tar")
    cfg_text = (src / "BUILDROOT_VERSION").read_text(encoding="utf-8", errors="replace").strip() \
        if (src / "BUILDROOT_VERSION").exists() else ""
    doc = {
        "corpus": "B", "item": item, "kind": "buildroot-rootfs", "defconfig": cfg, "buildroot": cfg_text,
        "packages": packages,
        "source": {"manifest_sha256": common.sha256_file(src / "manifest.csv"),
                   "file_list_sha256": common.sha256_file(src / "packages-file-list.txt"),
                   "rootfs_sha256": common.sha256_file(src / "rootfs.tar")},
        "truth_rule": ("packages = legal-info/manifest.csv target packages; files = output/build/"
                       "packages-file-list.txt entries of the package; elf_files = regular ELF files those paths "
                       "stand for (symlinks inside the archive followed). No package database on the target."),
    }
    (out / "truth.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return doc


def completed_configs() -> list[str]:
    root = out_root()
    if not root.exists():
        return []
    return sorted(p.name for p in root.iterdir()
                  if (p / "rootfs.tar").exists() and (p / "manifest.csv").exists()
                  and (p / "packages-file-list.txt").exists())


def build_all(m: dict[str, Any], items_dir: Path, scratch: Path) -> list[str]:
    ids = []
    for cfg in completed_configs():
        doc = build_item(cfg, out_root() / cfg, items_dir, scratch / cfg)
        item = doc["item"]
        d = items_dir / item
        files = {}
        for p in (d / "rootfs.tar", d / "truth.json"):
            files[p.relative_to(common.corpus_dir("B")).as_posix()] = common.sha256_file(p)
        m["items"][item] = {"files": files, "source": doc["source"]}
        ids.append(item)
        print(f"{item}: {len(doc['packages'])} packages, "
              f"{sum(1 for p in doc['packages'] if p['elf_files'])} with ELF")
    return ids

