"""Engine member hooks (``Engine._sibling_entries``): EWF segment sets that are members of a container."""

from __future__ import annotations

import lzma
import zipfile
from pathlib import Path

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "fs3"
RAW_SHA = (FIX / "ewf_set.raw.sha256").read_text().split()[0]


def _segment(seg: str) -> bytes:
    return lzma.decompress((FIX / f"ewf_set.{seg}.xz").read_bytes())


def test_ewf_segments_in_a_zip_are_joined_and_the_image_opened(tmp_path):
    zp = tmp_path / "case.zip"
    with zipfile.ZipFile(zp, "w", zipfile.ZIP_STORED) as z:
        for seg in ("E01", "E02", "E03"):
            z.writestr(f"evidence/disk1.{seg}", _segment(seg))
    tree = Extractor(tmp_path / "w", isolate=False).scan(zp)
    raw = [n for n in tree.nodes if n.path == "case.zip/evidence/disk1.raw"]
    assert len(raw) == 1 and raw[0].sha256 == RAW_SHA
    assert raw[0].meta["joined_from"] == [f"evidence/disk1.{s}" for s in ("E01", "E02", "E03")]


def test_ewf_segments_in_a_scanned_directory_are_joined(tmp_path):
    d = tmp_path / "case"
    d.mkdir()
    for seg in ("E01", "E02", "E03"):
        (d / f"disk1.{seg}").write_bytes(_segment(seg))
    tree = Extractor(tmp_path / "w", isolate=False).scan_dir(d)
    raw = [n for n in tree.nodes if n.path.endswith("/disk1.raw")]
    assert len(raw) == 1 and raw[0].sha256 == RAW_SHA


def test_a_broken_set_does_not_stop_the_scan(tmp_path):
    zp = tmp_path / "case.zip"
    with zipfile.ZipFile(zp, "w", zipfile.ZIP_STORED) as z:
        z.writestr("disk1.E01", _segment("E01"))
        z.writestr("disk1.E03", _segment("E03"))
        z.writestr("readme.txt", b"hello")
    tree = Extractor(tmp_path / "w", isolate=False).scan(zp)
    assert not [n for n in tree.nodes if n.path.endswith("disk1.raw")]
    assert any("EWF set not joined" in w for w in tree.nodes[0].meta.get("warnings", []))
    assert any(n.path.endswith("readme.txt") for n in tree.nodes)


def test_handler_declares_the_opt_in_attributes():
    from firmbom.extract.base import Handler
    assert (Handler.blind, Handler.zero_probe, Handler.appended, Handler.sibling_pattern) == (False, False, False, None)
    assert Handler.blind_size == (64, 256 << 20) and Handler.blind_entropy == 0.0 and Handler.blind_suffixes == ()
