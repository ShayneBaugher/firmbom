"""arc_split, EWF and RAR read the later parts of a set from the engine's sibling list (``Handler.sibling_pattern``):
plain files beside the scanned input, never links, never another directory."""

from __future__ import annotations

import lzma
import os
import shutil
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import arc_split, disk_ewf
from firmbom.extract.handlers.rar import Rar

SPLIT = Path(__file__).parent / "fixtures" / "arc" / "split"
FS3 = Path(__file__).parent / "fixtures" / "fs3"
RAW_SHA = (FS3 / "ewf_set.raw.sha256").read_text().split()[0]
SMALL_BIN = "9e9d246c6f2055c51937a541459f32e97a3b9048b1c6794529e0b7865cf77fcf"


def _seg(ext: str) -> bytes:
    return lzma.decompress((FS3 / f"ewf_set.{ext}.xz").read_bytes())


def _names(tree) -> dict[str, str]:
    return {n.path.rsplit("/", 1)[-1]: n.sha256 for n in tree.nodes if n.kind == "file" and n.sha256}


def _symlink_or_skip(link: Path, target: Path) -> None:
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError):
        pytest.skip("cannot create symbolic links here")


def test_patterns_name_the_set_and_only_from_a_first_part():
    import re
    assert re.fullmatch(arc_split._sibling_pattern("a.7z.001"), "a.7z.002", re.I)
    assert not re.fullmatch(arc_split._sibling_pattern("a.7z.001"), "b.7z.002", re.I)
    assert re.fullmatch(arc_split._sibling_pattern("a.tar.part-aa"), "a.tar.part-ab", re.I)
    assert re.fullmatch(arc_split._sibling_pattern("c.z01"), "c.zip", re.I)
    assert arc_split._sibling_pattern("a.7z.002") is None and arc_split._sibling_pattern("a.txt") is None
    assert re.fullmatch(disk_ewf._sibling_pattern("d.E01"), "d.E02", re.I)
    assert re.fullmatch(disk_ewf._sibling_pattern("d.E01"), "d.EAA", re.I)
    assert not re.fullmatch(disk_ewf._sibling_pattern("d.E01"), "d.S02", re.I)
    assert disk_ewf._sibling_pattern("d.E02") is None and disk_ewf._sibling_pattern("d.img") is None
    assert Rar.sibling_pattern("x.part1.rar") and Rar.sibling_pattern("x.rar") and Rar.sibling_pattern("x.zip") is None


def test_split_set_on_disk_is_joined_from_the_sibling_list(tmp_path):
    d = tmp_path / "in"
    d.mkdir()
    for n in ("acme.7z.001", "acme.7z.002", "acme.7z.003"):
        shutil.copy(SPLIT / n, d / n)
    ex = Extractor(tmp_path / "w", isolate=False)
    tree = ex.scan(d / "acme.7z.001")
    assert _names(tree).get("acme.bin") == SMALL_BIN


def test_a_linked_part_is_not_followed(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    shutil.copy(SPLIT / "acme.7z.003", outside / "acme.7z.003")
    d = tmp_path / "in"
    d.mkdir()
    shutil.copy(SPLIT / "acme.7z.001", d / "acme.7z.001")
    shutil.copy(SPLIT / "acme.7z.002", d / "acme.7z.002")
    _symlink_or_skip(d / "acme.7z.003", outside / "acme.7z.003")
    tree = Extractor(tmp_path / "w", isolate=False).scan(d / "acme.7z.001")
    assert "acme.bin" not in _names(tree)  # the third part is a link: the set is incomplete and is not joined


def test_ewf_set_on_disk_uses_the_sibling_list(tmp_path):
    d = tmp_path / "in"
    d.mkdir()
    for ext in ("E01", "E02", "E03"):
        (d / f"disk.{ext}").write_bytes(_seg(ext))
    tree = Extractor(tmp_path / "w", isolate=False).scan(d / "disk.E01")
    raws = [n for n in tree.nodes if n.path.endswith("disk.E01/disk.raw")]
    assert len(raws) == 1 and raws[0].sha256 == RAW_SHA


def test_ewf_later_segment_that_is_a_link_is_not_followed(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "disk.E02").write_bytes(_seg("E02"))
    d = tmp_path / "in"
    d.mkdir()
    (d / "disk.E01").write_bytes(_seg("E01"))
    _symlink_or_skip(d / "disk.E02", outside / "disk.E02")
    (d / "disk.E03").write_bytes(_seg("E03"))
    tree = Extractor(tmp_path / "w", isolate=False).scan(d / "disk.E01")
    raws = [n for n in tree.nodes if n.path.endswith("disk.raw")]
    assert not raws or raws[0].sha256 != RAW_SHA
    assert any("other segments" in w for n in tree.nodes for w in n.meta.get("warnings", []))


def test_later_segments_without_a_list_still_read_the_disk(tmp_path):
    (tmp_path / "x.E01").write_bytes(b"")
    (tmp_path / "x.E02").write_bytes(b"")
    assert [Path(p).name for p in disk_ewf._later_segments(tmp_path / "x.E01")] == ["x.E02"]
    assert [Path(p).name for p in disk_ewf._later_segments(tmp_path / "x.E01", frozenset())] == []
    assert [Path(p).name for p in disk_ewf._later_segments(tmp_path / "x.E01", frozenset({"x.E02", "x.E03"}))] == ["x.E02", "x.E03"]
