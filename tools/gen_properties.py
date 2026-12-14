"""Write docs/PROPERTIES.md from the property registry (src/firmbom/core/properties.py).

    python tools/gen_properties.py           # rewrite the page
    python tools/gen_properties.py --check   # exit 1 when the page is out of date (tests/test_properties.py)
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = ROOT / "src" / "firmbom" / "core" / "properties.py"
PAGE = ROOT / "docs" / "PROPERTIES.md"


def shared() -> dict[str, str]:
    tree = ast.parse(REGISTRY.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == "SHARED":
            return ast.literal_eval(node.value)
    raise SystemExit("SHARED not found in src/firmbom/core/properties.py")


def render() -> str:
    lines = [
        "# Shared component properties",
        "",
        "The `firmbom:*` properties one part of firmbom writes and another reads: the contract between the detection",
        "engine, the labeler, the vulnerability engine and the writers (rule A4 of [RULES.md](RULES.md)). Keys used",
        "inside one part only are private to it and not listed.",
        "",
        "Generated from `src/firmbom/core/properties.py` by `python tools/gen_properties.py`; edit the registry, not",
        "this page. `tests/test_properties.py` fails when a key crosses a boundary undeclared, when a declared key is",
        "no longer used, or when this page is out of date.",
        "",
        "| Property | Meaning |",
        "|---|---|",
    ]
    for key, meaning in sorted(shared().items()):
        cell = meaning.replace("|", "\\|")
        lines.append(f"| `{key}` | {cell} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    text = render()
    if "--check" in argv:
        current = PAGE.read_text(encoding="utf-8") if PAGE.exists() else ""
        if current != text:
            print("docs/PROPERTIES.md is out of date: run python tools/gen_properties.py")
            return 1
        return 0
    PAGE.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {PAGE.relative_to(ROOT)} ({len(shared())} properties)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
