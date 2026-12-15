"""Header-less streams (salvage item 4): raw LZMA, raw deflate, zlib and gzip with the header gone or damaged."""

from __future__ import annotations

import gzip
import lzma
import random
import struct
import zlib
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.salvage import streams

FIX = Path(__file__).parent / "fixtures" / "salvage"
SQ_FILES = {
    "f6bfc387eb7b9e5733babc983500c0b57e9aca2c7bda77ce0a88e57f6e0080b5",
    "449e436143ea6b7bdc4520f8f185876f187a5c98463c9c2421e2739ecd6cc290",
}


def _img() -> bytes:
    return (FIX / "squashfs_small.img").read_bytes()


def _scan(tmp_path: Path, data: bytes):
    p = tmp_path / "fw.bin"
    p.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(p)


def _hashes(tree) -> set[str]:
    return {n.sha256 for n in tree.nodes if n.sha256}


def _raw5(data: bytes, dict_size: int = 1 << 20) -> bytes:
    flt = [{"id": lzma.FILTER_LZMA1, "dict_size": dict_size, "lc": 3, "lp": 0, "pb": 2}]
    comp = lzma.compress(data, format=lzma.FORMAT_RAW, filters=flt)
    return bytes([0x5D]) + struct.pack("<I", dict_size) + comp


def _words(n: int, seed: int = 1) -> bytes:
    rng = random.Random(seed)
    vocab = [b"acme", b"anvil", b"rocket", b"skates", b"canyon", b"gadget", b"widget", b"desert", b"coyote"]
    return b" ".join(rng.choice(vocab) + b"%d" % rng.randrange(1000) for _ in range(n)) + b"\n"


def _stream_meta(tree) -> dict:
    return next(n.meta["stream"] for n in tree.nodes if "stream" in n.meta)


def test_dictionary_size_rule():
    assert all(streams._dict_ok(d) for d in (4096, 1 << 20, 3 << 19, 1 << 26))
    assert not any(streams._dict_ok(d) for d in (0, 1000, 5 << 20, (1 << 20) + 1, 1 << 31))


@pytest.mark.parametrize("header", [0, 16, 64, 512])
def test_raw_lzma_with_a_five_byte_header(tmp_path: Path, header: int):
    blob = random.Random(header).randbytes(header) + _raw5(_img())
    tree = _scan(tmp_path, blob)
    assert SQ_FILES <= _hashes(tree)
    meta = _stream_meta(tree)
    assert meta["kind"] == "raw-lzma" and meta["offset"] == header and meta["confirmed_by"] == "end marker"


def test_raw_deflate_is_kept_for_the_format_inside(tmp_path: Path):
    co = zlib.compressobj(9, zlib.DEFLATED, -15)
    tree = _scan(tmp_path, co.compress(_img()) + co.flush())
    assert SQ_FILES <= _hashes(tree)
    assert _stream_meta(tree)["confirmed_by"] == "squashfs inside"


def test_zlib_with_a_damaged_header_is_kept_by_its_adler32(tmp_path: Path):
    text = _words(500)
    z = bytearray(zlib.compress(text, 9))
    z[0:2] = b"\x78\x00"
    tree = _scan(tmp_path, bytes(z))
    meta = _stream_meta(tree)
    assert meta["kind"] == "raw-deflate" and meta["offset"] == 2 and meta["confirmed_by"] == "adler32"
    assert any(n.size == len(text) for n in tree.nodes)


def test_gzip_without_its_header_is_kept_by_crc_and_length(tmp_path: Path):
    g = gzip.compress(_words(500, 2), 9, mtime=0)
    tree = _scan(tmp_path, g[10:])  # the 10-byte header is gone: deflate, CRC-32, length
    meta = _stream_meta(tree)
    assert meta["confirmed_by"] == "crc32+length"


def test_unconfirmed_decode_is_reported_not_emitted(tmp_path: Path):
    co = zlib.compressobj(9, zlib.DEFLATED, -15)
    text = _words(400, 3)
    tree = _scan(tmp_path, co.compress(text) + co.flush())
    assert len(tree.nodes) == 1
    attempts = tree.nodes[0].meta["stream_attempts"]
    assert attempts[0]["result"] == "decoded, unconfirmed" and attempts[0]["output_bytes"] == len(text)


def test_random_and_compressed_noise_finds_nothing(tmp_path: Path):
    rng = random.Random(31)
    for i in range(40):
        d = tmp_path / f"n{i}"
        d.mkdir()
        tree = _scan(d, rng.randbytes(rng.choice([300, 6000, 90_000])))
        assert len(tree.nodes) == 1 and "stream" not in tree.nodes[0].meta
        assert "stream_attempts" not in tree.nodes[0].meta


def test_lzma_candidate_test_is_specific():
    rng = random.Random(8)
    hits = sum(len(streams.lzma_candidates(rng.randbytes(70_000), 70_000)) for _ in range(40))
    assert hits == 0


def test_decode_attempt_cap_is_recorded(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(streams, "ATTEMPTS", 0)
    tree = _scan(tmp_path, _raw5(_img()))
    assert any("stream search stopped" in s for s in tree.stats.limits_hit)
    assert not SQ_FILES <= _hashes(tree)


def test_stream_supersedes_formats_carved_inside_it(tmp_path: Path):
    # stored deflate blocks hold the image verbatim: carving finds the squashfs at offset 5, but the stream is the file
    co = zlib.compressobj(0, zlib.DEFLATED, -15)
    tree = _scan(tmp_path, co.compress(_img()) + co.flush())
    assert SQ_FILES <= _hashes(tree)
    assert _stream_meta(tree)["kind"] == "raw-deflate"


def test_lzma_properties_liblzma_cannot_decode_are_not_candidates():
    # props 0xE0 = lc 8: refused by liblzma (lc + lp must be at most 4), so it is not even tried
    buf = bytes([0xE0]) + struct.pack("<I", 1 << 20) + b"\x00" + b"\xaa" * 100
    assert streams.lzma_candidates(buf, len(buf)) == []
    ok = bytes([0x5D]) + struct.pack("<I", 1 << 20) + b"\x00" + b"\xaa" * 100
    assert [o for o, _ in streams.lzma_candidates(ok, len(ok))] == [0]
