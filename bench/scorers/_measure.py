"""Shared measurement helpers: the miss taxonomy (M2), phantom components (M3) and labelled components (M4).

Pure functions over firmbom run outputs (scan.json, tree.jsonl) and truth. No firmbom import.

Miss causes
  Every miss a scorer counts (a truth package or CVE, or a truth module or library that firmbom does not report
  correctly) gets exactly one cause from ``CAUSES``. ``package_cause`` decides it from the owners of the truth
  package's files and the owners' names and versions. ``undetermined`` is used whenever the run outputs cannot
  decide the cause; its share is always reported.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

CAUSES: dict[str, str] = {
    "truth_only": "the truth entry itself is uncertain: no source identity to match against",
    "file_not_attributed": "a component with the project's name exists in the scan but owns none of its files",
    "wrong_owner": "the project's files are owned by components of other names",
    "found_no_version": "matched by name and files, but the reported component carries no version",
    "version_borrowed": "matched by name, version differs, and the component says it is embedded in another "
                        "project (firmbom:embedded_in), so its version may come from that project",
    "version_wrong": "matched by name and files, version differs, with no borrowing evidence",
    "not_mapped_to_vuln_source": "F: a finding names the CVE, but its component maps to no counted package",
    "undetermined": "the run outputs do not decide the cause (for example the name and version are right and the "
                    "vulnerability or identity data is the only candidate)",
}


@dataclass(frozen=True)
class Owner:
    """One component that owns at least one file of a truth package."""
    name: str | None
    version: str | None
    borrowed: bool
    name_ok: bool
    version_ok: bool


def package_cause(identity_known: bool, owners: Iterable[Owner], named_exist: bool) -> str:
    """The single cause of a miss on one truth package (or one identity), from its owners.

    identity_known: the truth entry has a source identity to match against (False: ``truth_only``).
    owners:         components owning at least one of the package's files.
    named_exist:   the scan has some component with the package's name, owning files or not.
    """
    if not identity_known:
        return "truth_only"
    owners = list(owners)
    if not owners:
        return "file_not_attributed" if named_exist else "undetermined"
    named = [o for o in owners if o.name_ok]
    if not named:
        return "wrong_owner"
    if any(o.version_ok for o in named):
        return "undetermined"  # a right name and right version exist: the miss is not an identity miss
    if any(not o.version for o in named):
        return "found_no_version"
    wrong = [o for o in named if o.version]
    return "version_borrowed" if all(o.borrowed for o in wrong) else "version_wrong"


def check_causes(counts: dict[str, int]) -> None:
    unknown = set(counts) - set(CAUSES)
    if unknown:
        raise ValueError(f"unknown miss causes: {sorted(unknown)}")


def cause_table(causes: Iterable[str]) -> dict[str, Any]:
    """Counts and shares per cause, ranked, with every cause of CAUSES listed (zero counts included)."""
    counts: dict[str, int] = {c: 0 for c in CAUSES}
    for c in causes:
        if c not in CAUSES:
            raise ValueError(f"unknown miss cause {c!r}")
        counts[c] += 1
    total = sum(counts.values())
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    return {"misses": total,
            "counts": {k: v for k, v in ranked},
            "shares": {k: (round(v / total, 4) if total else 0.0) for k, v in ranked}}


# ---- truth repair for usr-merged images (M5) ------------------------------------------------------------------

USR_MERGE_DIRS = (("/bin/", "/usr/bin/"), ("/sbin/", "/usr/sbin/"), ("/lib/", "/usr/lib/"),
                  ("/lib64/", "/usr/lib64/"))


def usr_merge(path: str, dirs: Iterable[tuple[str, str]] = USR_MERGE_DIRS) -> str:
    """The real path of a dpkg-listed path on a usr-merged image: /bin/x is /usr/bin/x (dpkg lists the former).
    ``dirs``: the (listed, real) directory pairs that are merged in the image at hand (all of them by default)."""
    for src, dst in dirs:
        if path.startswith(src):
            return dst + path[len(src):]
    return path


def _tar_elf_scan(rootfs_tar: Path, probe: set[str]) -> tuple[set[str], set[str]]:
    """(the paths of ``probe`` that are regular files with the ELF magic in the rootfs tar, the legacy directories
    of ``USR_MERGE_DIRS`` the tar stores members under). Without the tar: two empty sets."""
    import re
    import tarfile

    elf: set[str] = set()
    real_dirs: set[str] = set()  # legacy directories the image stores members under: not merged
    if rootfs_tar.exists():
        with tarfile.open(rootfs_tar, "r:") as tf:
            for m in tf:
                name = "/" + re.sub(r"^(\./|/)+", "", m.name)
                for src, _ in USR_MERGE_DIRS:
                    if name.startswith(src):
                        real_dirs.add(src)
                if m.isreg() and name in probe:
                    f = tf.extractfile(m)
                    if f is not None and f.read(4) == b"\x7fELF":
                        elf.add(name)
    return elf, real_dirs


def repair_truth(truth: dict[str, Any], rootfs_tar: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Corrects the truth's ELF classification where the builder missed it.

    The builder lists the package manager's paths and tests them for the ELF magic under the path as listed. On a
    usr-merged image a package listed under /bin or /sbin (busybox, dash) is stored under /usr/bin, so no ELF file
    matched: the package was left out of the counted set (busybox, dash), or counted with only its files listed under
    /usr (util-linux, coreutils, bash without /bin/bash). Here every path is first mapped to its real path, then
    every package gets all the regular files of its own that carry the ELF magic in the rootfs tar, added to the ELF
    files the builder found. Only the image's bytes are read (not firmbom's output). Returns (a repaired copy, the
    packages that changed, with ``newly_counted`` for the ones that had no ELF file before).

    A directory is merged only where the image stores nothing under it: an image that keeps real files under /bin
    (Alpine) keeps its paths as listed. Without the rootfs tar every legacy directory counts as merged.
    """
    import copy

    out = copy.deepcopy(truth)
    probe = {g for p in out["packages"] for f in p.get("files") or [] for g in (f, usr_merge(f))}
    elf, real_dirs = _tar_elf_scan(rootfs_tar, probe)
    merged = [(src, dst) for src, dst in USR_MERGE_DIRS if src not in real_dirs]
    changed = []
    for p in out["packages"]:
        p["files"] = sorted({usr_merge(f, merged) for f in p.get("files") or []})
        before = {usr_merge(f, merged) for f in p.get("elf_files") or []}
        got = before | {f for f in p["files"] if f in elf}
        p["elf_files"] = sorted(got)
        if got - before:
            added = sorted(got - before)
            changed.append({"name": p["name"], "source": p.get("source"), "elf_files": added[:5],
                            "elf_count": len(got), "added": len(added), "newly_counted": not before})
    return out, changed


# ---- scan outputs ----------------------------------------------------------------------------------------

def load_scan(run: Path) -> dict[str, Any]:
    return json.loads((run / "scan.json").read_text(encoding="utf-8"))


def component_index(scan: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """bom_ref -> name, version, type, borrowed flag, the purls/names it contains, and the file list it reports
    in scan.json (``files``, archive-prefixed; see ``scan_files``)."""
    out: dict[str, dict[str, Any]] = {}
    for c in scan.get("components") or []:
        ref = c.get("bom_ref") or c.get("purl")
        if not ref:
            continue
        props = c.get("properties") or {}
        out[ref] = {"name": c.get("name"), "version": c.get("version"), "type": c.get("type") or "",
                    "purl": c.get("purl"), "cpe": c.get("cpe"), "confidence": c.get("confidence"),
                    "borrowed": "firmbom:embedded_in" in props, "contains": list(c.get("contains") or []),
                    "licenses": [x for x in (c.get("licenses") or []) if x],
                    "files": list(c.get("files") or [])}
    return out


def scan_files(paths: Iterable[str]) -> list[str]:
    """The rootfs-absolute paths of scan.json's ``files`` entries (``rootfs-nodb.tar/usr/bin/x`` -> ``/usr/bin/x``)."""
    import re
    out = []
    for p in paths:
        q = re.sub(r"^[^/]*\.tar/", "", str(p)).lstrip("/")
        out.append("/" + q)
    return out


def owner_paths(run: Path) -> dict[str, str]:
    """Rootfs-absolute file path -> owning component bom_ref (tree.jsonl, regular files only)."""
    owner: dict[str, str] = {}
    with open(run / "tree.jsonl", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            rec = json.loads(line)
            if rec.get("kind") != "file" or not rec.get("component") or rec.get("rel") is None:
                continue
            owner["/" + rec["rel"].lstrip("/")] = rec["component"]
    return owner


def contained_in_other(target_key: str, comps: dict[str, dict[str, Any]], key_of: Any) -> bool:
    """True when some other component lists (in its ``contains``) an entry whose key is ``target_key``."""
    for c in comps.values():
        for item in c.get("contains") or []:
            if key_of(item) == target_key:
                return True
    return False


# ---- phantom components (M3) -------------------------------------------------------------------------------

PHANTOM_TYPES = ("library", "application")


def phantom_verdict(comp_name: str | None, owned: list[str], file_pkgs: dict[str, set[str]],
                    pkg_name_match: Any) -> tuple[str, dict[str, Any]]:
    """Classify one component that owns the rootfs files ``owned``.

    file_pkgs:      rootfs path -> names of the truth packages that own it (installed packages).
    pkg_name_match: callable(pkg_name, comp_name) -> bool, the scorer's own name rule.

    Returns (verdict, detail) with verdict in: ``no_files`` (no owned file: cannot be judged), ``unexplained``
    (some owned file is owned by no installed package: not a phantom by this rule), ``project`` (an installed
    package of the component's own name owns one of its files), ``phantom`` (every file is explained by installed
    packages, none of them the component's project).
    """
    if not owned:
        return "no_files", {}
    owning: set[str] = set()
    for p in owned:
        pk = file_pkgs.get(p)
        if not pk:
            return "unexplained", {"file": p}
        owning |= pk
    if any(pkg_name_match(pn, comp_name) for pn in owning):
        return "project", {"packages": sorted(owning)}
    return "phantom", {"packages": sorted(owning)}


def majority_foreign(comp_name: str | None, owned: list[str], file_pkgs: dict[str, set[str]],
                     pkg_name_match: Any) -> bool:
    """Diagnostic variant: most of the component's owned files belong to installed packages whose name does not
    match the component (every file must still be owned by an installed package)."""
    if not owned or any(p not in file_pkgs for p in owned):
        return False
    foreign = 0
    for p in owned:
        if not any(pkg_name_match(pn, comp_name) for pn in file_pkgs[p]):
            foreign += 1
    return foreign * 2 > len(owned)


def phantom_metric(phantoms: int, binaries: int) -> float | None:
    return round(100.0 * phantoms / binaries, 4) if binaries else None


# ---- labelled components (M4) -------------------------------------------------------------------------------

def band_of(conf: float) -> int:
    """10-point band index 0..9 (1.0 falls into the top band)."""
    return min(9, max(0, int(conf * 10 + 1e-9)))


def label_record(item: str, name: str | None, version: str | None, conf: float | None, label: str) -> dict[str, Any]:
    if label not in ("right", "wrong"):
        raise ValueError(label)
    return {"item": item, "name": name, "version": version, "confidence": conf, "label": label}
