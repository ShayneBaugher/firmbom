"""CVE fixes a build tree carries as patches: OpenWrt feeds, Buildroot packages, Yocto layers.

Distribution trackers know their backports; embedded build systems patch an upstream release in place and keep the
version number, so an upstream version range reports every CVE the patch already closed. The patch files say which:
they are named (or headed) with the CVE id. ``firmbom vex-patches TREE -o patched.json`` turns them into a document
``--vex`` accepts (the same ``package/issue`` shape as a Yocto cve-check summary), one recipe per package directory.

A patch counts when a CVE id is in its file name or in its first lines (a Subject or description), the package is
the directory that holds the ``patches`` folder (OpenWrt ``package/libs/zlib/patches``, Buildroot
``package/zlib/0001-CVE-....patch``) or, for a patch beside its recipe, the directory itself."""

from __future__ import annotations

import json
import re
from pathlib import Path

_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
_PATCH_EXT = (".patch", ".diff")
MAX_HEAD = 4096


def _package_dir(path: Path) -> str:
    parent = path.parent
    while parent.name in ("patches", "files") or re.fullmatch(r"patches-[\w.]+", parent.name):
        parent = parent.parent
    return parent.name


def scan_patches(tree: Path) -> dict[str, dict[str, str]]:
    """{package: {CVE id: patch file}} for every patch under ``tree`` that names a CVE."""
    out: dict[str, dict[str, str]] = {}
    for p in sorted(Path(tree).rglob("*")):
        if not p.is_file() or not p.name.lower().endswith(_PATCH_EXT):
            continue
        try:
            with open(p, "rb") as f:
                head = f.read(MAX_HEAD).decode("utf-8", "replace")
        except OSError:
            continue
        ids = {m.group(0).upper() for m in _CVE.finditer(p.name)} or {m.group(0).upper() for m in _CVE.finditer(head)}
        if not ids:
            continue
        pkg = _package_dir(p)
        for cid in ids:
            out.setdefault(pkg.lower(), {}).setdefault(cid, str(p.relative_to(tree)).replace("\\", "/"))
    return out


def to_cve_check(found: dict[str, dict[str, str]]) -> dict:
    """The patch inventory as a cve-check style document (loadable by ``--vex``)."""
    return {"version": "1", "package": [
        {"name": pkg, "issue": [{"id": cid, "status": "Patched", "detail": f"patch {f}"}
                                for cid, f in sorted(ids.items())]}
        for pkg, ids in sorted(found.items())]}


def write(tree: Path, out: Path) -> int:
    found = scan_patches(tree)
    Path(out).write_text(json.dumps(to_cve_check(found), indent=1), encoding="utf-8")
    return sum(len(v) for v in found.values())
