"""Round 10, u10/engine: a volume that covers the whole file beats the partition table that also matches it."""

from __future__ import annotations

import gzip
from pathlib import Path

from firmbom.extract.registry import handlers

FIX = Path(__file__).parent / "fixtures" / "real9"


def _identify(tmp_path: Path, data: bytes):
    p = tmp_path / "d.img"
    p.write_bytes(data)
    from firmbom.scan import scan
    r = scan(p, tmp_path / "w", isolate=False)
    return r.tree.nodes[0]


def _iso() -> bytes:
    return gzip.decompress((FIX / "hybrid.iso.gz").read_bytes())


def test_no_hybrid_handler_is_left():
    assert "iso9660-hybrid" not in {h.name for h in handlers()}


def test_covering_iso_beats_gpt_and_names_the_table(tmp_path: Path):
    root = _identify(tmp_path, _iso())
    assert root.fmt == "iso9660" and root.extracted
    assert root.meta["format_info"]["hybrid_table"] == "gpt"


def test_covering_iso_beats_an_mbr_only_table_too(tmp_path: Path):
    d = bytearray(_iso())
    d[512:520] = bytes(8)  # no GPT header: the protective MBR stays
    root = _identify(tmp_path, bytes(d))
    assert root.fmt == "iso9660"


def test_a_big_tail_keeps_the_partition_table(tmp_path: Path):
    root = _identify(tmp_path, _iso() + b"\xa5" * (2 << 20))
    assert root.fmt != "iso9660"
