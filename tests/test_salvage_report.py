"""The unknown-regions report (salvage item 6): every unexplained region says where, how big, what it looks like and
what was tried; nothing is left silent."""

from __future__ import annotations

import random
import struct
import zlib
from pathlib import Path

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "salvage"
SQ = (FIX / "squashfs_small.img").read_bytes()


def _scan(tmp_path: Path, data: bytes, name: str = "fw.bin"):
    img = tmp_path / name
    img.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(img)


def _regions(tree) -> list[dict]:
    return tree.nodes[0].meta.get("unknown_regions", [])


def test_random_blob_reports_entropy_and_that_nothing_was_found(tmp_path: Path):
    tree = _scan(tmp_path, random.Random(1).randbytes(200_000))
    (r,) = _regions(tree)
    assert (r["offset"], r["size"]) == (0, 200_000)
    assert r["entropy"] > 7.9 and r["looks_like"] == "compressed or encrypted"
    (g,) = r["guesses"]
    assert g["format"] is None and "no known magic" in g["failed"]


def test_truncated_uimage_says_it_is_truncated(tmp_path: Path):
    payload = random.Random(2).randbytes(4000)
    hdr = bytearray(b"\x27\x05\x19\x56" + bytes(4) + struct.pack(">IIII", 0, len(payload), 0x80008000, 0x80008000))
    hdr += struct.pack(">I", zlib.crc32(payload)) + bytes([5, 2, 2, 0]) + b"acme".ljust(32, b"\x00")
    hdr[4:8] = struct.pack(">I", zlib.crc32(bytes(hdr)))
    tree = _scan(tmp_path, (bytes(hdr) + payload)[:3000])
    (r,) = _regions(tree)
    g = r["guesses"][0]
    assert g["format"] == "uimage" and g["offset"] == 0
    assert "truncated" in g["failed"] and "4064" in g["failed"]


def test_gap_after_a_format_is_reported_with_its_offset(tmp_path: Path):
    noise = random.Random(3).randbytes(9000)
    tree = _scan(tmp_path, SQ + noise)
    regions = _regions(tree)
    assert regions and regions[-1]["offset"] >= len(SQ) - 4096 and regions[-1]["size"] >= 8000
    assert all(len(r["guesses"]) <= 3 and r["guesses"] for r in regions)


def test_report_is_deterministic(tmp_path: Path):
    data = random.Random(5).randbytes(120_000)
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    assert _regions(_scan(tmp_path / "a", data)) == _regions(_scan(tmp_path / "b", data)) != []


def test_a_cap_on_regions_is_recorded(tmp_path: Path):
    rng = random.Random(6)
    # sixty stretches of noise between zlib streams: more unexplained regions than the report lists
    chunks = [zlib.compress(b"acme " * 400) + rng.randbytes(600) for _ in range(60)]
    tree = _scan(tmp_path, b"".join(chunks))
    gaps = tree.nodes[0].meta.get("gaps", [])
    assert len(gaps) > 32 and len(_regions(tree)) == 32
    assert any("unknown-region report lists the first 32" in s for s in tree.stats.limits_hit)
