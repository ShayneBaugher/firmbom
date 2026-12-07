"""Symbol-set lower bounds: annotate a component, flag a version below the bound, never set one."""

from __future__ import annotations

from types import SimpleNamespace

from firmbom.analyze import symbol_floors as sf


class _Facts:
    def __init__(self, soname, symbols):
        self.ef = {"soname": soname, "defined_symbols": symbols}

    def elf(self, _node):
        return self.ef


def _run(monkeypatch, version, symbols):
    monkeypatch.setattr(sf, "table", lambda: {"libacme.so.1": {"acme_new": "1.4", "acme_newer": "1.7"}})
    node = SimpleNamespace(path="img/usr/lib/libacme.so.1", fmt="elf")
    view = SimpleNamespace(leaf_files=lambda: [node])
    comp = SimpleNamespace(type="library", version=version, files=[node.path], properties={})
    sf.annotate([comp], view, _Facts("libacme.so.1", symbols))
    return comp


def test_highest_bound_is_recorded_and_no_version_invented(monkeypatch):
    c = _run(monkeypatch, None, ["acme_new", "acme_newer", "acme_old"])
    assert c.version is None and c.properties["firmbom:version_floor"] == "1.7"
    assert "firmbom:version_conflict" not in c.properties


def test_a_stated_version_at_or_below_the_bound_is_flagged(monkeypatch):
    c = _run(monkeypatch, "1.4", ["acme_new"])
    assert c.version == "1.4" and "exported symbols" in c.properties["firmbom:version_conflict"]
    assert "firmbom:version_conflict" not in _run(monkeypatch, "1.5", ["acme_new"]).properties


def test_unknown_symbols_say_nothing(monkeypatch):
    assert _run(monkeypatch, "1.0", ["acme_old"]).properties == {}


def test_shipped_table_loads():
    sf.table.cache_clear()
    assert len(sf.table()) > 10
