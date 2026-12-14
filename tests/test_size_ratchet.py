"""Size limits (rule A8 of docs/RULES.md): no source file over 1,500 lines, no function over 150 lines.

Files and functions over the limit today are listed in ``size_allowlist.json``. A new offender fails the test; a
listed one that is now under the limit must be removed from the list (so the list only shrinks). Listed ones may
change size: the ratchet is on how many there are, not on every line a fix adds.

Regenerate (only when deliberately accepting the current state): ``python tests/test_size_ratchet.py``.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "firmbom"
ALLOWLIST = Path(__file__).with_name("size_allowlist.json")
MAX_FILE_LINES = 1500
MAX_FUNCTION_LINES = 150


def offenders() -> set[str]:
    out: set[str] = set()
    for f in sorted(SRC.rglob("*.py")):
        rel = "/".join(f.relative_to(SRC).parts)
        text = f.read_text(encoding="utf-8-sig")
        if text.count("\n") + 1 > MAX_FILE_LINES:
            out.add(f"file|{rel}")
        tree = ast.parse(text, filename=str(f))
        stack: list[tuple[ast.AST, str]] = [(tree, "")]
        while stack:
            node, prefix = stack.pop()
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    name = f"{prefix}{child.name}"
                    if not isinstance(child, ast.ClassDef) and \
                            child.end_lineno - child.lineno + 1 > MAX_FUNCTION_LINES:
                        out.add(f"function|{rel}:{name}")
                    stack.append((child, name + "."))
                else:
                    stack.append((child, prefix))
    return out


def _load() -> set[str]:
    return set(json.loads(ALLOWLIST.read_text(encoding="utf-8"))["offenders"])


def test_no_new_oversized_files_or_functions():
    new = sorted(offenders() - _load())
    assert not new, (f"over {MAX_FILE_LINES} lines per file or {MAX_FUNCTION_LINES} per function: split them "
                     "(extract helpers along the existing comment blocks):\n  " + "\n  ".join(new))


def test_size_allowlist_has_no_fixed_entries():
    stale = sorted(_load() - offenders())
    assert not stale, ("now within the limits: delete from tests/size_allowlist.json:\n  " + "\n  ".join(stale))


if __name__ == "__main__":
    found = offenders()
    ALLOWLIST.write_text(json.dumps({
        "_doc": "Files over 1,500 lines and functions over 150 accepted for now (tests/test_size_ratchet.py). "
                "This list may only shrink.",
        "offenders": sorted(found)}, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(len(found), "offenders written")
