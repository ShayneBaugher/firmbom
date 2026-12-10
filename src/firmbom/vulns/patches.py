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


_IGNORE = re.compile(r"^\s*([A-Z0-9_]+?)_IGNORE_CVES\s*[+:]?=\s*(.*)$", re.M)


def scan_ignored(tree: Path) -> dict[str, dict[str, str]]:
    """{package: {CVE id: file}} from Buildroot's ``<PKG>_IGNORE_CVES += CVE-...`` lines in package ``.mk`` files:
    the maintainers' statement that the CVE is fixed (by a patch they carry) or does not apply to the package."""
    out: dict[str, dict[str, str]] = {}
    for p in sorted(Path(tree).rglob("*.mk")):
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for m in _IGNORE.finditer(text):
            ids = {x.upper() for x in _CVE.findall(m.group(2))}
            pkg = m.group(1).lower().replace("_", "-")
            for cid in ids:
                out.setdefault(pkg, {}).setdefault(cid, str(p.relative_to(tree)).replace("\\", "/"))
    return out


def to_cve_check(found: dict[str, dict[str, str]], ignored: dict[str, dict[str, str]] | None = None) -> dict:
    """The inventory as a cve-check style document (loadable by ``--vex``)."""
    pkgs: dict[str, list[dict]] = {}
    for pkg, ids in sorted(found.items()):
        pkgs.setdefault(pkg, []).extend({"id": cid, "status": "Patched", "detail": f"patch {f}"}
                                        for cid, f in sorted(ids.items()))
    for pkg, ids in sorted((ignored or {}).items()):
        pkgs.setdefault(pkg, []).extend({"id": cid, "status": "Ignored", "detail": f"IGNORE_CVES in {f}"}
                                        for cid, f in sorted(ids.items()))
    return {"version": "1", "package": [{"name": k, "issue": v} for k, v in sorted(pkgs.items())]}


def write(tree: Path, out: Path) -> int:
    found, ignored = scan_patches(tree), scan_ignored(tree)
    Path(out).write_text(json.dumps(to_cve_check(found, ignored), indent=1), encoding="utf-8")
    return sum(len(v) for v in found.values()) + sum(len(v) for v in ignored.values())
