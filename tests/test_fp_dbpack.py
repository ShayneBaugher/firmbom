"""The fingerprint matcher gives the same answers from a ``firmbom-fp/2`` database pack as from the JSON pack.

Every test of test_fingerprints and test_tiers is run again with ``load_pack`` routed through ``write_db_pack`` and
``DbPack``: the pack each test builds is converted to the database form and matched from disk. Tests that inspect
the in-memory index itself (``pack.index``) have nothing to compare and are left out.
"""

from __future__ import annotations

import inspect
import json
import lzma
from pathlib import Path

import pytest

from firmbom.analyze.detectors import fingerprints as fp

import test_fingerprints
import test_tiers


def _through_db(real_load, root: Path):
    counter = iter(range(10_000))

    def load(path):
        doc = json.loads(lzma.decompress(Path(path).read_bytes()).decode("utf-8"))
        n = next(counter)
        out = root / f"p{n}.fp"
        fp.write_db_pack(doc, out)
        db = fp.DbPack(out, in_memory=bool(n % 2))  # both forms: read from disk, and copied into memory
        ref = real_load(path)
        # same projects and weights as the JSON form
        assert db.n == len(ref.projects)
        for i, p in enumerate(ref.projects):
            q = db.project(i)
            assert (q.name, q.core) == (p.name, p.core)
            assert q.max_weight == pytest.approx(p.max_weight) and q.core_weight == pytest.approx(p.core_weight)
        assert db.lookup(ref.index).keys() == ref.index.keys()
        return db

    return load


def _cases():
    out = []
    for mod in (test_fingerprints, test_tiers):
        for name, fn in inspect.getmembers(mod, inspect.isfunction):
            if name.startswith("test_") and fn.__module__ == mod.__name__ and ".index" not in inspect.getsource(fn):
                out.append((mod, name))
    return out


_CASES = _cases()


@pytest.mark.parametrize("mod,name", _CASES, ids=[f"{m.__name__}.{n}" for m, n in _CASES])
def test_fingerprint_tests_pass_through_a_db_pack(mod, name, tmp_path: Path, monkeypatch):
    (tmp_path / "db").mkdir()
    (tmp_path / "t").mkdir()
    real = fp.load_pack
    monkeypatch.setattr(fp, "load_pack", _through_db(real, tmp_path / "db"))
    fn = getattr(mod, name)
    args = {}
    for p in inspect.signature(fn).parameters:
        if p == "tmp_path":
            args[p] = tmp_path / "t"
        elif p == "monkeypatch":
            args[p] = monkeypatch
        elif p == "family_pack":
            args[p] = fp.load_pack(test_tiers._write_pack(tmp_path / "t", test_tiers.PROJECTS))
        else:
            pytest.skip(f"fixture {p}")
    fn(**args)


def test_lookup_matches_the_json_index(tmp_path: Path):
    path = test_tiers._write_pack(tmp_path, test_tiers.PROJECTS)
    ref = fp.load_pack(path)
    fp.write_db_pack(json.loads(lzma.decompress(path.read_bytes())), tmp_path / "p.fp")
    db = fp.DbPack(tmp_path / "p.fp")
    got = db.lookup(list(ref.index) + [1, 2, 3, (1 << 64) - 1])
    assert got.keys() == ref.index.keys()
    for k, (w, owners) in ref.index.items():
        assert got[k][1] == owners and got[k][0] == pytest.approx(w)


def test_use_pack_overrides_the_bundled_pack(tmp_path: Path):
    path = test_tiers._write_pack(tmp_path, test_tiers.PROJECTS)
    fp.write_db_pack(json.loads(lzma.decompress(path.read_bytes())), tmp_path / "p.fp")
    try:
        fp.use_pack(tmp_path / "p.fp")
        assert isinstance(fp._pack(), fp.DbPack)
        fp.use_pack(path)
        assert isinstance(fp._pack(), fp.Pack)
    finally:
        fp.use_pack(None)


def test_cli_converts_and_refuses_a_bad_pack(tmp_path: Path, monkeypatch, capsys):
    from firmbom.cli import main
    path = test_tiers._write_pack(tmp_path, test_tiers.PROJECTS)
    assert main(["kb", "fp-convert", str(path), "-o", str(tmp_path / "p.fp")]) == 0
    assert fp.DbPack(tmp_path / "p.fp").n == len(test_tiers.PROJECTS)
    assert main(["kb", "fp-convert", str(path), "-o", str(tmp_path / "p.fp")]) == 2  # written once
    (tmp_path / "junk.fp").write_bytes(b"not a pack")
    img = tmp_path / "img.bin"
    img.write_bytes(b"\0" * 64)
    monkeypatch.delenv("FIRMBOM_FP_PACK", raising=False)
    try:
        assert main(["scan", str(img), "-o", str(tmp_path / "out"), "--fingerprint-pack",
                     str(tmp_path / "junk.fp")]) == 2
    finally:
        fp.use_pack(None)
    assert "not a fingerprint pack" in capsys.readouterr().err


def test_not_a_fingerprint_pack_is_refused(tmp_path: Path):
    import sqlite3
    con = sqlite3.connect(tmp_path / "x.fp")
    con.execute("CREATE TABLE meta(key TEXT, value TEXT)")
    con.commit()
    con.close()
    with pytest.raises(ValueError):
        fp.DbPack(tmp_path / "x.fp")
