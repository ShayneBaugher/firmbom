"""The labeler, knowledge and audit see the image through core.view's protocols, and only through them."""

import ast
import inspect
from pathlib import Path

from firmbom.analyze.facts import FactCache
from firmbom.analyze.view import ScanView
from firmbom.core.view import FILE_FACTS_MEMBERS, TREE_VIEW_MEMBERS

SRC = Path(__file__).resolve().parents[1] / "src" / "firmbom"
UPPER = ("compose", "knowledge", "audit", "weakness")
VIEW_NAMES = {"view", "self.view"}
FACTS_NAMES = {"facts", "self.facts"}


def _upper_files():
    for pkg in UPPER:
        yield from sorted((SRC / pkg).rglob("*.py"))


def test_the_classes_satisfy_the_protocols():
    init = inspect.getsource(ScanView.__init__)
    for m in TREE_VIEW_MEMBERS:
        assert hasattr(ScanView, m) or f"self.{m} =" in init, m
    for m in FILE_FACTS_MEMBERS:
        assert callable(getattr(FactCache, m, None)), m


def test_upper_layers_do_not_import_the_classes():
    bad = []
    for p in _upper_files():
        for n in ast.walk(ast.parse(p.read_text(encoding="utf-8"))):
            if isinstance(n, ast.ImportFrom) and n.module and n.module.split(".")[-1] in ("view", "facts") \
                    and "analyze" in (n.module or ""):
                bad.append(f"{p.relative_to(SRC)}:{n.lineno}")
    assert not bad, "name core.view.TreeView / FileFacts instead of analyze.view / analyze.facts: " + ", ".join(bad)


def test_upper_layers_use_only_the_protocol_members():
    bad = []
    for p in _upper_files():
        for n in ast.walk(ast.parse(p.read_text(encoding="utf-8"))):
            if not isinstance(n, ast.Attribute):
                continue
            base = ast.unparse(n.value)
            allowed = TREE_VIEW_MEMBERS if base in VIEW_NAMES else FILE_FACTS_MEMBERS if base in FACTS_NAMES else None
            if allowed is not None and n.attr not in allowed:
                bad.append(f"{p.relative_to(SRC)}:{n.lineno} {base}.{n.attr}")
    assert not bad, ("not in core/view.py's protocols (add it there first): " + ", ".join(bad))
