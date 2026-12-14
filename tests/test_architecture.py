"""Module boundaries (docs/ARCHITECTURE.md, rules A1-A3 of docs/RULES.md).

Every source file belongs to a *group*; groups sit in layers. A file may import from its own group or from a
group in a lower layer, never upward and never sideways (two groups in one layer), except where ``ALLOWED``
says so. Imports of another group's private names (``_name``) are refused too.

Violations that exist today are listed in ``architecture_allowlist.json``. The test fails on a violation that is
not listed, and on a listed one that no longer exists, so the list only ever shrinks. Remove the entry in the
same commit that fixes it.

Regenerate the list (only when deliberately accepting the current state): ``python tests/test_architecture.py``.
"""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "firmbom"
ALLOWLIST = Path(__file__).with_name("architecture_allowlist.json")

# group -> layer. Lower layers never import higher ones.
LAYERS = {
    "core": 0,
    "extract": 1,
    "analyze": 2,
    "knowledge": 2,
    "compose": 3,
    "vulns": 4,
    "applic": 4,
    "audit": 4,
    "output": 5,
    "sbomtools": 6,
    "pipeline": 7,
    "cli": 8,
}

# top-level module or package of firmbom -> group (a package is named without its trailing slash)
GROUPS = {
    "core": "core", "model": "core", "tiers": "core", "package_identity": "core", "cpe_rewrites": "core",
    "esp_image": "core", "__init__": "core", "__version__": "core",
    "extract": "extract",
    "analyze": "analyze",
    "knowledge": "knowledge", "known_files": "knowledge", "kbpack": "knowledge", "kbdist": "knowledge",
    "packs": "knowledge", "distro_alpm": "knowledge", "distro_apk": "knowledge", "distro_history": "knowledge",
    "distro_pool": "knowledge", "distro_rpm": "knowledge", "debuginfod": "knowledge",
    "compose": "compose",
    "vulns": "vulns",
    "applic": "applic",
    "audit": "audit", "weakness": "audit", "credentials": "audit", "secrets": "audit", "config_audit": "audit",
    "compliance": "audit",
    "output": "output", "vex_io": "output",
    "sbomtools": "sbomtools", "sbom_ops": "sbomtools", "sbom_profiles": "sbomtools", "quality": "sbomtools",
    "compare": "sbomtools", "diff": "sbomtools", "supplier_check": "sbomtools",
    "bundle": "sbomtools", "sbomio": "sbomtools", "schemas": "sbomtools", "regulatory": "sbomtools",
    "identification": "sbomtools", "analyst": "sbomtools",
    "pipeline": "pipeline", "scan": "pipeline",
    "cli": "cli", "__main__": "cli",
}

# (from group, to group) pairs allowed although they break the layering
ALLOWED = {
    ("applic", "vulns"),  # applicability checks are the vulnerability engine's plug-in
}


def _group_of(top: str) -> str | None:
    return GROUPS.get(top)


def _top(parts: list[str]) -> str:
    return parts[0].removesuffix(".py") if parts else "__init__"


def _targets(node: ast.AST, pkg: list[str]) -> list[tuple[list[str], list[str]]]:
    """(module path under firmbom, names imported) for each firmbom import in ``node``."""
    out: list[tuple[list[str], list[str]]] = []
    if isinstance(node, ast.ImportFrom):
        if node.level:
            base = pkg[: len(pkg) - (node.level - 1)]
            mod = base + (node.module.split(".") if node.module else [])
        else:
            mod = (node.module or "").split(".")
        if mod[:1] != ["firmbom"]:
            return out
        names = [a.name for a in node.names]
        if len(mod) == 1:  # from firmbom import x: each name is a module or package
            for n in names:
                out.append(([n], []))
        else:
            out.append((mod[1:], names))
    elif isinstance(node, ast.Import):
        for a in node.names:
            m = a.name.split(".")
            if m[:1] == ["firmbom"] and len(m) > 1:
                out.append((m[1:], []))
    return out


def violations() -> tuple[set[str], list[str]]:
    found: set[str] = set()
    unknown: list[str] = []
    for f in sorted(SRC.rglob("*.py")):
        rel = f.relative_to(SRC).parts
        src_top = _top(list(rel)) if len(rel) == 1 else rel[0]
        src_group = _group_of(src_top)
        relpath = "/".join(rel)
        if src_group is None:
            unknown.append(relpath)
            continue
        tree = ast.parse(f.read_text(encoding="utf-8-sig"), filename=str(f))
        pkg = ["firmbom", *rel[:-1]]
        for node in ast.walk(tree):
            for mod, names in _targets(node, pkg):
                dst_top = mod[0]
                dst_group = _group_of(dst_top)
                dotted = ".".join(mod)
                if dst_group is None:
                    unknown.append(f"{relpath} -> {dotted}")
                    continue
                if dst_group == src_group:
                    continue
                if LAYERS[dst_group] >= LAYERS[src_group] and (src_group, dst_group) not in ALLOWED:
                    found.add(f"layer|{relpath}|{dotted}")
                for n in names:
                    if n.startswith("_") and not n.startswith("__"):
                        found.add(f"private|{relpath}|{dotted}.{n}")
    return found, unknown


def _load() -> set[str]:
    return set(json.loads(ALLOWLIST.read_text(encoding="utf-8"))["violations"])


def test_every_module_has_a_group():
    _, unknown = violations()
    assert not unknown, ("modules not assigned a group in tests/test_architecture.py GROUPS "
                         "(add the new module or package there):\n  " + "\n  ".join(unknown))


def test_no_new_boundary_violations():
    found, _ = violations()
    new = sorted(found - _load())
    assert not new, (
        "imports that break the module layering (docs/ARCHITECTURE.md). Import shared helpers from "
        "firmbom.core instead, or move the code down a layer:\n  " + "\n  ".join(new))


def test_allowlist_has_no_fixed_entries():
    found, _ = violations()
    stale = sorted(_load() - found)
    assert not stale, ("these allowlisted violations are fixed: delete them from "
                       "tests/architecture_allowlist.json:\n  " + "\n  ".join(stale))


if __name__ == "__main__":
    found, unknown = violations()
    if unknown:
        print("unknown:", *unknown, sep="\n  ")
        sys.exit(1)
    ALLOWLIST.write_text(json.dumps({
        "_doc": "Boundary violations accepted for now (tests/test_architecture.py). This list may only shrink.",
        "violations": sorted(found)}, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(len(found), "violations written")
