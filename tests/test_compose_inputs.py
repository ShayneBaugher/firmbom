"""The labeler reaches the detection engine through one file: compose/inputs.py (plan step 3.4).

Every other compose module imports what it needs from detection (the signature database, the licence and
changelog readers, the build-path and module constants) from ``compose.inputs``. A new need shows up there,
where it can be seen, instead of as one more import inside a pass.
"""

import ast
from pathlib import Path

COMPOSE = Path(__file__).resolve().parents[1] / "src" / "firmbom" / "compose"


def _analyze_imports(f: Path) -> list[str]:
    pkg = list(f.relative_to(COMPOSE.parent).parent.parts)  # ["compose"] or ["compose", "passes"]
    out = []
    for node in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
        if isinstance(node, ast.ImportFrom):
            if node.level:
                base = pkg[: len(pkg) - (node.level - 1)]
                full = ".".join(base + ([node.module] if node.module else []))
            else:
                full = (node.module or "").removeprefix("firmbom.")
            if full == "analyze" or full.startswith("analyze."):
                out.append(f"{f.relative_to(COMPOSE)}:{node.lineno} {full}")
        elif isinstance(node, ast.Import):
            out += [f"{f.relative_to(COMPOSE)}:{node.lineno} {a.name}" for a in node.names
                    if a.name.startswith("firmbom.analyze")]
    return out


def test_compose_reaches_analyze_only_through_inputs():
    found = [x for f in sorted(COMPOSE.rglob("*.py")) if f.name != "inputs.py" for x in _analyze_imports(f)]
    assert not found, "import these from compose/inputs.py instead:\n  " + "\n  ".join(found)


def test_inputs_exports_what_it_imports():
    from firmbom.compose import inputs

    assert all(hasattr(inputs, n) for n in inputs.__all__)
    assert _analyze_imports(COMPOSE / "inputs.py")  # the one place
