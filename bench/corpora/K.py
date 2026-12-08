"""Corpus K: licence detection.

Two item kinds, each a root filesystem tar in the OpenWrt/opkg layout with one package ``acme-<item id>``
(no licence declared in the package database), one small ELF owned by it, and the licence material:

* ``spdx-NNNN``: the licence text of one non-deprecated SPDX licence from the SPDX license-list-data release
  (``text/<id>.txt``) at ``/usr/share/licenses/acme-<id>/LICENSE``. Truth: that SPDX id.
  ``spdxfmt-NNNN`` (about 100 of them, chosen by SHA-256 of the licence id): the same text reformatted the way
  projects ship it (rewrapped, placeholders filled, comment markers). Same truth.
* ``deb-NNNN``: a DEP-5 ``copyright`` file of a Debian bookworm source package at
  ``/usr/share/doc/acme-<id>/copyright``. Truth: the ``License:`` of the ``Files: *`` paragraph mapped to SPDX
  (``_k_debian.DEBIAN_TO_SPDX``).

Layout: ``<data root>/corpora/K/items/<id>/rootfs.tar`` and ``truth.json``; manifest at ``bench/manifests/K.json``.
Build: ``python -m bench build K`` (network needed on first build; the downloads are cached under ``downloads/``).
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import shutil
import tarfile
import textwrap
import zipfile
from pathlib import Path
from typing import Any

from ..common import assign, corpus_dir, load_manifest, save_manifest, sha256_file
from ._k_debian import fetch, load_index

CORPUS = "K"
SPDX_TAG = "v3.29.0"
SPDX_URL = f"https://github.com/spdx/license-list-data/archive/refs/tags/{SPDX_TAG}.zip"
SPDX_ZIP_SHA256 = "416093E450125FCD2CDA83404D5D24ECF0E01AD839F4907009E1BDAB8FACEB60"
SOURCES_XZ_URL = "https://deb.debian.org/debian/dists/bookworm/main/source/Sources.xz"
ELF_SOURCE = "Debian bookworm /bin/true from the image lab/debian:bookworm-slim (docker cp)"
VARIANTS = 100
DEBIAN_TARGET = 2000


def _downloads(root: Path) -> Path:
    d = root / "downloads"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _ensure_spdx(dl: Path) -> Path:
    """Download and extract the SPDX license-list-data tag; returns the extracted root."""
    zpath = dl / f"spdx-license-list-data-{SPDX_TAG}.zip"
    if not zpath.exists():
        zpath.write_bytes(fetch(SPDX_URL, timeout=600))
    got = sha256_file(zpath).upper()
    if got != SPDX_ZIP_SHA256:
        raise RuntimeError(f"SPDX archive digest {got} differs from the recorded {SPDX_ZIP_SHA256}")
    out = dl / "spdx"
    if not out.exists():
        with zipfile.ZipFile(zpath) as z:
            z.extractall(out)
    roots = [p for p in out.iterdir() if (p / "json" / "licenses.json").exists()]
    if len(roots) != 1:
        raise RuntimeError("unexpected SPDX archive layout")
    return roots[0]


def _ensure_sources(dl: Path) -> Path:
    p = dl / "Sources-bookworm-main.xz"
    if not p.exists():
        p.write_bytes(fetch(SOURCES_XZ_URL, timeout=600))
    return p


def _elf(dl: Path) -> bytes:
    p = dl / "true-bookworm.elf"
    if not p.exists():
        raise RuntimeError(f"missing {p}: copy /bin/true from lab/debian:bookworm-slim (see ELF_SOURCE)")
    return p.read_bytes()


def _h(s: str) -> int:
    return int(hashlib.sha256(s.encode()).hexdigest()[:8], 16)


_PLACEHOLDER = re.compile(r"<(year|copyright holders?|owner|name of author|name)>", re.IGNORECASE)


def reformat(text: str, key: str) -> str:
    """A licence text as a project would ship it: placeholders filled, rewrapped to 72 columns, a comment marker
    on each line (the marker depends on the key)."""
    filled = _PLACEHOLDER.sub(lambda m: {"year": "2024", "name": "Example Project",
                                          "name of author": "Example Project Authors"}.get(
        m.group(1).lower(), "The Example Project Authors"), text)
    marker = ["# ", " * ", "// ", ""][_h(key) % 4]
    paras = [p for p in re.split(r"\n\s*\n", filled.strip())]
    lines: list[str] = ["Copyright (c) 2024 The Example Project Authors", ""]
    for p in paras:
        body = " ".join(p.split())
        lines.extend(textwrap.wrap(body, width=72, break_long_words=False, break_on_hyphens=False) or [""])
        lines.append("")
    return "\n".join((marker + ln).rstrip() for ln in lines).rstrip() + "\n"


def _rootfs(path: Path, component: str, lic_path: str, lic_bytes: bytes, elf: bytes) -> None:
    status = (f"Package: {component}\nVersion: 1.0-1\nArchitecture: all\nStatus: install ok installed\n"
              f"Description: licence detection test package\n\n").encode()
    listing = f"/usr/bin/{component}\n/{lic_path}\n".encode()
    files = [
        ("usr/lib/opkg/status", status, 0o644),
        (f"usr/lib/opkg/info/{component}.list", listing, 0o644),
        (f"usr/bin/{component}", elf, 0o755),
        (lic_path, lic_bytes, 0o644),
    ]
    with tarfile.open(path, "w", format=tarfile.GNU_FORMAT) as t:
        for name, data, mode in files:
            ti = tarfile.TarInfo(name)
            ti.size, ti.mode, ti.mtime = len(data), mode, 0
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = "root"
            t.addfile(ti, io.BytesIO(data))


def _spdx_records(spdx_root: Path) -> list[dict[str, Any]]:
    data = json.loads((spdx_root / "json" / "licenses.json").read_text(encoding="utf-8"))
    recs = []
    for lic in sorted(data["licenses"], key=lambda x: x["licenseId"]):
        if lic.get("isDeprecatedLicenseId"):
            continue
        lid = lic["licenseId"]
        txt = spdx_root / "text" / f"{lid}.txt"
        if not txt.exists():
            raise RuntimeError(f"no text for {lid}")
        recs.append({"licence": lid, "text": txt})
    return recs


def _write_item(item_id: str, component: str, lic_bytes: bytes, lic_rel: str, truth: dict[str, Any],
                elf: bytes, rootfs_dir: Path) -> dict[str, str]:
    d = rootfs_dir / item_id
    d.mkdir(parents=True, exist_ok=True)
    _rootfs(d / "rootfs.tar", component, lic_rel, lic_bytes, elf)
    (d / "truth.json").write_text(json.dumps(truth, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    base = f"items/{item_id}"
    return {f"{base}/rootfs.tar": sha256_file(d / "rootfs.tar"), f"{base}/truth.json": sha256_file(d / "truth.json")}


def build(limit: int | None = None) -> None:
    root = corpus_dir(CORPUS)
    dl = _downloads(root)
    spdx_root = _ensure_spdx(dl)
    sources = _ensure_sources(dl)
    elf = _elf(dl)
    deb = load_index(sources, dl / "debian")
    items_root = root / "items"
    items_root.mkdir(parents=True, exist_ok=True)
    m = load_manifest(CORPUS)
    m["sources"] = {
        "spdx": {"url": SPDX_URL, "tag": SPDX_TAG, "sha256": SPDX_ZIP_SHA256},
        "debian_sources": {"url": SOURCES_XZ_URL, "sha256": sha256_file(sources)},
        "debian_copyright_url": "https://metadata.ftp-master.debian.org/changelogs/main/<prefix>/<pkg>/<pkg>_<version>_copyright",
        "elf": {"what": ELF_SOURCE, "sha256": hashlib.sha256(elf).hexdigest(), "bytes": len(elf)},
        "debian_rejections": deb["rejections"], "debian_scanned": deb["scanned"],
    }
    m.setdefault("items", {})

    recs = _spdx_records(spdx_root)
    ranked = sorted(recs, key=lambda r: _h("variant:" + r["licence"]))
    variant_ids = {r["licence"] for r in ranked[:VARIANTS]}
    if limit:
        recs = recs[:limit]
    built: list[str] = []
    for n, r in enumerate(recs, 1):
        lid = r["licence"]
        raw = r["text"].read_bytes()
        item = f"spdx-{n:04d}"
        comp = f"acme-{item}"
        truth = {"kind": "spdx_text", "component": comp, "licence_expression": lid, "ids": [lid],
                 "variant": "plain", "source": {"spdx_licence": lid, "tag": SPDX_TAG}}
        m["items"][item] = {"kind": "spdx_text", "files": _write_item(item, comp, raw,
                            f"usr/share/licenses/{comp}/LICENSE", truth, elf, items_root)}
        built.append(item)
        if lid in variant_ids:
            vitem = f"spdxfmt-{n:04d}"
            vcomp = f"acme-{vitem}"
            text = reformat(raw.decode("utf-8", errors="replace"), lid).encode("utf-8")
            vtruth = {"kind": "spdx_text", "component": vcomp, "licence_expression": lid, "ids": [lid],
                      "variant": "reformatted", "source": {"spdx_licence": lid, "tag": SPDX_TAG}}
            m["items"][vitem] = {"kind": "spdx_text", "files": _write_item(vitem, vcomp, text,
                                 f"usr/share/licenses/{vcomp}/LICENSE", vtruth, elf, items_root)}
            built.append(vitem)

    deb_accepted = deb["accepted"][:limit] if limit else deb["accepted"]
    for n, rec in enumerate(deb_accepted, 1):
        item = f"deb-{n:04d}"
        comp = f"acme-{item}"
        body = (dl / "debian" / rec["text_file"]).read_bytes()
        truth = {"kind": "debian_copyright", "component": comp, "licence_expression": rec["expression"],
                 "ids": rec["ids"], "debian_license": rec["debian_license"],
                 "source": {"package": rec["pkg"], "version": rec["ver"], "url": rec["url"],
                            "sha256": rec["sha256"]}}
        m["items"][item] = {"kind": "debian_copyright", "files": _write_item(
            item, comp, body, f"usr/share/doc/{comp}/copyright", truth, elf, items_root)}
        built.append(item)

    save_manifest(CORPUS, m)
    assign(CORPUS, built)


def items() -> list[tuple[str, Path, Path]]:
    """(item id, rootfs tar, truth.json) for every stored item, sorted by id."""
    root = corpus_dir(CORPUS) / "items"
    out = []
    for d in sorted(p for p in root.iterdir() if p.is_dir()) if root.exists() else []:
        if (d / "rootfs.tar").exists() and (d / "truth.json").exists():
            out.append((d.name, d / "rootfs.tar", d / "truth.json"))
    return out
