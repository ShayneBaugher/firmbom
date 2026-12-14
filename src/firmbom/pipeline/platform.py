"""The image as a whole: its root component, platform summary and raw (non-file-system) images."""

from __future__ import annotations

import hashlib
import logging
import os
import re
from collections import Counter
from pathlib import Path
from typing import Any

from ..analyze.facts import FactCache
from ..analyze.raw_arch import identify_raw, msp430_vectors
from ..extract.engine import Tree
from ..model import ORIGIN_PROPRIETARY, Component, Evidence


log = logging.getLogger("firmbom")


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


_VER_IN_NAME = re.compile(r"(?i)(?:^|[-_.])v?(\d+(?:\.\d+){1,3}(?:[-_.]?(?:rc|beta|alpha|b|r)\d+)?)(?=$|[-_.])")


def _newest_mtime(root: Path, cap: int = 500_000, exclude: tuple[Path, ...] = ()) -> int | None:
    """The newest modification time of the files under a directory input (bounded walk, links not followed):
    the document's timestamp for a directory, like a file input's own modification time. Excluded
    directories (the scan's own output folder inside the input) are not part of the input."""
    skip = {os.path.normcase(os.path.abspath(e)) for e in exclude}
    newest, seen = 0, 0
    for dirpath, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if os.path.normcase(os.path.abspath(os.path.join(dirpath, d))) not in skip)
        for f in sorted(files):  # sorted: which files the cap leaves out does not depend on directory order
            seen += 1
            if seen > cap:
                return newest or None
            try:
                st = os.lstat(os.path.join(dirpath, f))
            except OSError:
                continue
            newest = max(newest, int(st.st_mtime))
    return newest or None


def _root_component(input_path: Path, tree: Tree, components: list[Component],
                    exclude: tuple[Path, ...] = ()) -> Component:
    name = input_path.name
    for ext in (".gz", ".xz", ".bz2", ".zst", ".zip", ".img", ".bin", ".wic", ".tar", ".ifs", ".hex", ".srec", ".s19",
                ".fw", ".trx", ".chk", ".ota", ".raw"):
        if name.lower().endswith(ext):
            name = name[: -len(ext)]
    m = None
    for m in _VER_IN_NAME.finditer(name):
        pass
    version = m.group(1) if m else None
    sha = tree.nodes[0].sha256 if tree.nodes and tree.nodes[0].sha256 else (_sha256(input_path) if input_path.is_file() else None)
    os_comps = [c for c in components if c.type == "operating-system"]
    supplier = next((c.supplier for c in components if c.type == "device" and c.supplier), None)
    props = {"firmbom:input_file": input_path.name}
    try:
        if input_path.is_file():
            props["firmbom:input_mtime"] = str(int(input_path.stat().st_mtime))
        elif input_path.is_dir():
            newest = _newest_mtime(input_path, exclude=exclude)
            if newest:
                props["firmbom:input_mtime"] = str(newest)
    except OSError:
        pass
    if os_comps:
        props["firmbom:operating_systems"] = ", ".join(sorted({f"{c.name} {c.version or ''}".strip() for c in os_comps}))
    # a package descriptor whose listed files are in the image with the hashes it states names the package the
    # image is: its product, release, part number and supplier
    descs = [c for c in components if any(e.method == "update:descriptor" for e in c.evidence)
             and c.properties.get("firmbom:listed_files_confirmed")]
    if descs:
        d = max(descs, key=lambda c: (len(c.properties["firmbom:listed_files_confirmed"].split(", ")),
                                      -min(f.count("/") for f in c.files)))
        name, version, supplier = d.name, d.version, d.supplier or supplier
        props["firmbom:identity_basis"] = "package descriptor " + min(d.files, key=lambda f: f.count("/"))
        for k in ("firmbom:part_number", "firmbom:release_label", "firmbom:package_type"):
            if d.properties.get(k):
                props[k] = d.properties[k]
    return Component(bom_ref="firmware-image", name=name or input_path.name, version=version, type="firmware",
                     origin=ORIGIN_PROPRIETARY, supplier=supplier, hashes={"SHA-256": sha} if sha else {},
                     properties=props, confidence=1.0,
                     evidence=[Evidence("input", "the scanned image", input_path.name, confidence=1.0)])


def platform_summary(tree: Tree, facts: FactCache, components: list[Component]) -> dict[str, Any]:
    arch = Counter()
    for n in tree.nodes:
        if n.kind == "file" and n.fmt == "elf" and not n.extracted:
            ef = facts.elf(n) or {}
            if ef.get("arch"):
                arch[ef["arch"]] += 1
    kinds = []
    names = {c.name.lower() for c in components}
    for c in components:
        if c.cpe:
            parts = c.cpe.split(":")
            if len(parts) > 4:
                names.add(parts[4])
        for alt in c.properties.get("firmbom:also_seen_as", "").split(", "):
            if alt:
                names.add(alt.lower())
    cats = {c.properties.get("firmbom:category", "") for c in components}
    if any(c.type == "operating-system" and "android" in c.name.lower() for c in components):
        kinds.append("android")
    if "linux_kernel" in names or any("linux" in c.name.lower() and c.type == "operating-system" for c in components):
        kinds.append("linux")
    if any("qnx" in n for n in names):
        kinds.append("qnx")
    if "windows-embedded-compact" in names or "windows_ce" in names:
        kinds.append("windows-ce")
    if "rtos" in cats or any(x in names for x in ("freertos", "zephyr", "threadx", "vxworks", "nuttx", "rt-thread", "ucos-ii", "ucos-iii", "embos")):
        kinds.append("rtos")
    if "autosar" in cats or any("autosar" in n or "microsar" in n for n in names):
        kinds.append("autosar")
    has_fs = bool([n for n in tree.nodes if n.meta.get("is_root")])
    if not has_fs and not kinds:
        kinds.append("bare-metal")
    return {"platforms": kinds or ["unknown"], "elf_architectures": dict(arch.most_common(8)),
            "raw_images": raw_images(tree, facts)}


_SEGMENT_ADDR = re.compile(r"(?:^|/)seg_([0-9a-fA-F]{8})\.bin$")


MAX_RAW_CHECKS = 256


def raw_images(tree: Tree, facts: FactCache) -> list[tuple[str, dict[str, str]]]:
    """(path, architecture facts) of loose headerless images whose reset structure identifies the CPU."""
    out = []
    checked = 0
    for n in tree.nodes:
        if n.kind != "file" or n.extracted or n.rel is not None or n.fmt not in (None, "data") or n.size < 64:
            continue
        checked += 1
        if checked > MAX_RAW_CHECKS:
            break
        try:
            info = identify_raw(facts.view.read(n, 2048))
        except Exception:  # noqa: BLE001 - an analysis fact must never stop the scan
            log.exception("raw architecture check failed for %s", n.path)
            continue
        m = _SEGMENT_ADDR.search(n.path)
        if not info and m and n.size <= 0x10000:
            try:
                info = msp430_vectors(facts.view.read(n, 0x10000), int(m.group(1), 16))
            except Exception:  # noqa: BLE001
                info = None
        if not info:
            continue
        # the container that emitted the image knows where it loads: Intel HEX / S-record segments are named
        # by their address, VBF blocks and ODX-F binary flash data carry it
        if "load_address" not in info and "entry_point" not in info:
            try:
                addr = int(str(n.meta["load_address"]), 16) if n.meta.get("load_address") else None
            except ValueError:
                addr = None
            if addr is not None:
                info["load_address"] = f"0x{addr:08x}"
            elif m:
                info["load_address"] = f"0x{int(m.group(1), 16):08x}"
        out.append((n.path, info))
    return out
