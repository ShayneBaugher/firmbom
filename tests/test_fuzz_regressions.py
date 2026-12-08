"""Regressions found by the fuzzing campaigns (bench/fuzz.py). Each input is built at run time, not stored."""

from __future__ import annotations

import struct
import time
from pathlib import Path

import pytest

from firmbom.extract import base
from firmbom.extract.handlers import fs_b
from firmbom.extract.registry import by_name


def _lzop_stream_with_block(ulen: int, clen: int = 16) -> bytes:
    """A minimal lzop v0x0940 header followed by one block declaring ``ulen`` uncompressed bytes."""
    head = b"\x89LZO\x00\r\n\x1a\n"
    head += struct.pack(">H", 0x0940)  # version (the decoder reads fields by version)
    head += struct.pack(">H", 0x2060) + struct.pack(">H", 0x0940)  # library version, version needed to extract
    head += bytes([1, 3])  # method, level
    head += struct.pack(">I", 0)  # flags: no checksums
    head += struct.pack(">I", 0o100644) + struct.pack(">I", 0) + struct.pack(">I", 0)  # mode, mtime, mtime high
    head += bytes([0])  # no file name
    head += struct.pack(">I", 0)  # header checksum (not verified here)
    return head + struct.pack(">I", ulen) + struct.pack(">I", clen) + bytes(clen)


def test_lzop_block_larger_than_the_format_is_refused_before_allocation(tmp_path):
    # the block declares 4 GiB from a 50-byte input: the decoder used to size its output from that field
    src = tmp_path / "hostile.lzo"
    src.write_bytes(_lzop_stream_with_block(0xF0000000))
    store = base.BlobStore(tmp_path / "store")
    ctx = base.ExtractContext(store, base.Limits(), tmp_path / "work")
    h = by_name("lzop")
    t = time.monotonic()
    with pytest.raises(ValueError, match="larger than the format"):
        h.extract(src, 0, src.stat().st_size, ctx, h.match(0, None))
    assert time.monotonic() - t < 5


def test_lzop_compressed_length_is_bounded_by_the_uncompressed_length(tmp_path):
    # declared 1 GiB of compressed bytes for a 1000-byte block: the read would commit 1 GiB before any decoding
    head = _lzop_stream_with_block(1000, clen=0)[:-8]  # the header only: ulen and clen are written below
    src = tmp_path / "clen.lzo"
    src.write_bytes(head + struct.pack(">II", 1000, 0x40000000) + bytes(64))
    store = base.BlobStore(tmp_path / "store")
    ctx = base.ExtractContext(store, base.Limits(), tmp_path / "work")
    h = by_name("lzop")
    with pytest.raises(ValueError, match="cannot hold"):
        h.extract(src, 0, src.stat().st_size, ctx, h.match(0, None))


def test_lzop_block_within_budget_still_reaches_the_budget_check(tmp_path):
    # a legal-size block that the container has no room for is stopped by the Budget, not by the decoder
    src = tmp_path / "big.lzo"
    src.write_bytes(_lzop_stream_with_block(32 << 20))
    store = base.BlobStore(tmp_path / "store")
    limits = base.Limits(max_container_bytes=1 << 20)
    ctx = base.ExtractContext(store, limits, tmp_path / "work", budget_bytes=1 << 20)
    h = by_name("lzop")
    with pytest.raises(base.LimitExceeded):
        h.extract(src, 0, src.stat().st_size, ctx, h.match(0, None))


def test_ubifs_seek_budget_stops_a_walk_that_never_ends(tmp_path):
    # ubireader's master-node walk seeks by node lengths; with malformed lengths it went on for minutes. The budget
    # is one seek per 256 bytes plus a floor; past it the image is not UBIFS.
    img = tmp_path / "small.bin"
    img.write_bytes(bytes(1024))
    f = fs_b._ubi_file(str(img), 4096, 0, None)
    budget = 1024 // 256 + fs_b.UBIFS_SEEK_FLOOR
    for _ in range(budget):
        f.seek(0)
    with pytest.raises(base.NotThisFormat, match="seek budget"):
        f.seek(0)


def test_ubifs_negative_read_is_no_read_not_the_rest_of_the_image(tmp_path):
    img = tmp_path / "small.bin"
    img.write_bytes(bytes(range(256)) * 64)
    f = fs_b._ubi_file(str(img), 4096, 0, None)
    f.seek(100)
    assert f.read(-4) == b""
    assert f.tell() == 100
