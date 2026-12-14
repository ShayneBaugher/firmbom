"""Property keys that cross a unit boundary are declared in firmbom.core.properties (rule A4)."""

from __future__ import annotations

import ast
import re
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_architecture import _group_of  # noqa: E402

SRC = Path(__file__).resolve().parents[1] / "src" / "firmbom"
KEY = re.compile(r"^firmbom:[a-z0-9_]+$")


def _shared() -> dict[str, str]:
    """SHARED read from the source, so this check runs without installing firmbom (CI's checks job)."""
    tree = ast.parse((SRC / "core" / "properties.py").read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == "SHARED":
            return ast.literal_eval(node.value)
    raise AssertionError("SHARED not found in src/firmbom/core/properties.py")


SHARED = _shared()


def _groups_by_key() -> dict[str, set[str]]:
    out: dict[str, set[str]] = defaultdict(set)
    for p in SRC.rglob("*.py"):
        rel = p.relative_to(SRC).as_posix()
        if rel == "core/properties.py":
            continue
        top = rel.split("/")[0].removesuffix(".py")
        group = _group_of(top) or top
        for node in ast.walk(ast.parse(p.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and KEY.match(node.value):
                out[node.value].add(group)
    return out


def test_keys_used_by_more_than_one_group_are_declared():
    used = _groups_by_key()
    missing = sorted(f"{k} ({', '.join(sorted(g))})" for k, g in used.items() if len(g) > 1 and k not in SHARED)
    assert not missing, ("declare these in src/firmbom/core/properties.py with what they mean:\n  "
                         + "\n  ".join(missing))


def test_declared_keys_are_still_used():
    used = _groups_by_key()
    stale = sorted(k for k in SHARED if k not in used)
    assert not stale, "no longer used; remove from src/firmbom/core/properties.py:\n  " + "\n  ".join(stale)

def test_properties_page_is_current():
    sys.path.insert(0, str(SRC.parents[1] / "tools"))
    import gen_properties
    assert gen_properties.main(["--check"]) == 0, "run python tools/gen_properties.py"