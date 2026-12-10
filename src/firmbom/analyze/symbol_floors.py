"""Release lower bounds from the symbols a shared library exports (data/symbol_floors.json).

The table (tools/build_symbol_floors.py) lists, per SONAME, symbols that every observed release up to A lacks and at
least two later ones export: a library exporting one is newer than A. It is a bound, never a version: it annotates
components that already exist (``firmbom:version_floor``), and a stated version below it is flagged, not changed.

Leave-one-distribution-out over Debian, Ubuntu, Alpine, Void and Arch: 12 bounds, none false. The two-release rule was
chosen after a one-release table made 1 false bound in 67, so that figure is optimistic."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from .detectors.symbol_versions import vkey

DATA = Path(__file__).resolve().parents[1] / "data" / "symbol_floors.json"


@lru_cache(maxsize=1)
def table() -> dict[str, dict[str, str]]:
    try:
        return json.loads(DATA.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def floor_of(soname: str, symbols) -> tuple[str, str] | None:
    """(release the library is newer than, the symbol that shows it)."""
    known = table().get(soname or "")
    if not known:
        return None
    hits = [(known[s], s) for s in symbols or () if s in known]
    return max(hits, key=lambda h: vkey(h[0])) if hits else None


def annotate(components, view, facts) -> int:
    """Set the floor on components whose own library files show one. Returns how many were annotated."""
    if not table():
        return 0
    nodes = {n.path: n for n in view.leaf_files() if n.fmt == "elf"}
    done = 0
    for c in components:
        if c.type == "cryptographic-asset" or c.properties.get("firmbom:version_floor"):
            continue
        found = []
        for path in c.files[:200]:
            n = nodes.get(path)
            if n is None or ".so" not in path.rsplit("/", 1)[-1]:
                continue
            ef = facts.elf(n) or {}
            hit = floor_of(ef.get("soname"), ef.get("defined_symbols"))
            if hit:
                found.append((hit[0], hit[1], ef.get("soname")))
        if not found:
            continue
        release, symbol, soname = max(found, key=lambda h: vkey(h[0]))
        c.properties["firmbom:version_floor"] = release
        c.properties["firmbom:version_floor_basis"] = f"{soname} exports {symbol}, absent up to {release}"
        stated = vkey(c.properties.get("firmbom:upstream_version") or c.version or "")
        if stated and stated <= vkey(release):
            c.properties["firmbom:version_conflict"] = (
                f"{c.version} is not newer than {release}, which its exported symbols require")
        done += 1
    return done
