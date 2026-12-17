"""Quantum folders of a cabinet are extracted (the fixtures are libmspack's test cabinets)."""

from __future__ import annotations

import shutil
from pathlib import Path

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "cod6" / "quantum"


def _scan(tmp_path: Path, name: str):
    src = tmp_path / "pkg.cab"
    shutil.copyfile(FIX / name, src)
    tree = Extractor(tmp_path / "w").scan(src)
    return tree, {n.path.split("pkg.cab/", 1)[1]: tree.blob_path(n).read_bytes() for n in tree.nodes
                  if n.kind == "file" and "pkg.cab/" in n.path and n.sha256}


def test_three_folder_cabinet_opens_its_quantum_member(tmp_path: Path):
    _tree, got = _scan(tmp_path, "mszip_lzx_qtm.cab")
    assert got, "no member opened"
    assert b"If you can read this, the Quantum decompressor is working!\n" in got.values()


def test_quantum_cabinet_of_many_blocks(tmp_path: Path):
    tree, got = _scan(tmp_path, "text18.cab")
    assert got and all(len(v) > 1000 for v in got.values())
    assert not any(n.kind == "other" for n in tree.nodes if "pkg.cab/" in n.path)


def test_hostile_quantum_cabinets_never_raise(tmp_path: Path):
    for name in ("cve-2010-2801-qtm-flush.cab", "cve-2014-9556-qtm-infinite-loop.cab"):
        d = tmp_path / name
        d.mkdir()
        _scan(d, name)
