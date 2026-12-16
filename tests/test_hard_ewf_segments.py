"""Multi-segment EWF sets joined from files beside the first segment (E01 + E02 + ...).

Fixture: a 2.5 MiB source cut into three segments by libewf's ewfacquire 20140814 (see
tests/fixtures/hard/README.md); the segments are committed xz-compressed."""

from __future__ import annotations

import lzma
import os
from pathlib import Path

from firmbom.extract.base import BlobStore, ExtractContext, Limits
from firmbom.extract.handlers import disk_ewf as E

FIX = Path(__file__).parent / "fixtures" / "hard"
SHA = (FIX / "ewf-set.raw.sha256").read_text().split()[0]


def _run(path: Path, tmp: Path):
    ctx = ExtractContext(BlobStore(tmp / "bs"), Limits(), tmp / "tmp", budget_bytes=256 << 20)
    with open(path, "rb") as f:
        m = E.Ewf().probe(f, 0, path.stat().st_size)
    assert m is not None
    E.Ewf().extract(path, 0, m.length, ctx, m)
    return ctx


def _write_set(d: Path, upto: int = 3, stem: str = "img"):
    d.mkdir(parents=True, exist_ok=True)
    for n in range(1, upto + 1):
        (d / f"{stem}.E0{n}").write_bytes(lzma.decompress((FIX / f"ewf-set.E0{n}.xz").read_bytes()))


def test_ewf_segments_beside_the_first_are_joined(tmp_path):
    _write_set(tmp_path / "set")
    ctx = _run(tmp_path / "set" / "img.E01", tmp_path)
    assert ctx.entries["disk.raw"].sha256 == SHA and not ctx.warnings, ctx.warnings
    info = ctx.meta["ewf"]
    assert info["complete"] and info["segments"] == ["img.E01", "img.E02", "img.E03"]
    assert info["md5_verified"] is True


def test_ewf_missing_last_segment_stays_incomplete(tmp_path):
    _write_set(tmp_path / "set", upto=2)
    ctx = _run(tmp_path / "set" / "img.E01", tmp_path)
    assert not ctx.meta["ewf"]["complete"] and ctx.entries["disk.raw"].sha256 != SHA
    assert any("other segments" in w for w in ctx.warnings)


def test_ewf_segment_gap_is_not_skipped(tmp_path):
    _write_set(tmp_path / "set")
    os.remove(tmp_path / "set" / "img.E02")
    ctx = _run(tmp_path / "set" / "img.E01", tmp_path)
    assert not ctx.meta["ewf"]["complete"]


def test_ewf_first_segment_alone_in_its_directory(tmp_path):
    _write_set(tmp_path / "set", upto=1)
    ctx = _run(tmp_path / "set" / "img.E01", tmp_path)
    assert not ctx.meta["ewf"]["complete"] and "segments" not in ctx.meta["ewf"]


def test_ewf_next_extensions():
    assert E._next_ext(".E01") == ".E02" and E._next_ext(".E99") == ".EAA"
    assert E._next_ext(".EAA") == ".EAB" and E._next_ext(".EAZ") == ".EBA" and E._next_ext(".EZZ") is None
    assert E._next_ext(".s09") == ".s10" and E._next_ext("bad") is None
