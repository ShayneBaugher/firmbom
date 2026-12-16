"""Hardening: codec handlers raise typed errors on damaged input and check what a format stores to check."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

import pytest

from firmbom.extract.base import BlobStore, ExtractContext, Limits
from firmbom.extract.registry import by_name

MAGIC = b"\x89LZO\x00\r\n\x1a\n"


def _header(flags: int = 0) -> bytes:
    return (MAGIC + struct.pack(">HHH", 0x1030, 0x2080, 0x0940) + bytes([1, 5]) + struct.pack(">I", flags)
            + struct.pack(">III", 0o644, 0, 0) + bytes([0]) + struct.pack(">I", 0))


def _lzop(blocks: list[bytes], flags: int = 0, compress: bool = True) -> bytes:
    from lzallright import LZOCompressor
    lzo = LZOCompressor()
    out = bytearray(_header(flags))
    for b in blocks:
        c = lzo.compress(b) if compress else b
        if len(c) >= len(b):
            c = b
        out += struct.pack(">II", len(b), len(c))
        if flags & 1:
            out += struct.pack(">I", zlib.adler32(b))
        if flags & 0x100:
            out += struct.pack(">I", zlib.crc32(b))
        if len(c) < len(b):
            if flags & 2:
                out += struct.pack(">I", zlib.adler32(c))
            if flags & 0x200:
                out += struct.pack(">I", zlib.crc32(c))
        out += c
    return bytes(out) + struct.pack(">I", 0)


def _run(tmp: Path, name: str, blob: bytes):
    p = tmp / "in.bin"
    p.write_bytes(blob)
    h = by_name(name)
    with open(p, "rb") as f:
        m = h.probe(f, 0, len(blob))
    ctx = ExtractContext(BlobStore(tmp / "bs"), Limits(), tmp)
    return h, m, ctx, p


def test_lzop_header_cut_anywhere_is_not_a_match_and_never_raises(tmp_path):
    blob = _lzop([b"Acme firmware text " * 400])
    for cut in range(0, 60):
        p = tmp_path / f"c{cut}.lzo"
        p.write_bytes(blob[:cut])
        h = by_name("lzop")
        with open(p, "rb") as f:
            assert h.probe(f, 0, cut) is None or cut >= 40
            h.measure(f, 0, cut)


@pytest.mark.parametrize("flags", [0x1, 0x100, 0x101])
def test_lzop_block_failing_its_checksum_is_an_error_not_output(tmp_path, flags):
    data = b"Acme firmware text, repeated for the compressor. " * 300
    blob = bytearray(_lzop([data], flags))
    h, m, ctx, p = _run(tmp_path, "lzop", bytes(blob))
    assert m is not None
    h.extract(p, 0, m.length, ctx, m)  # intact: stored
    assert any(e.kind == "file" and e.size == len(data) for e in ctx.entries.values())
    # damage the stored checksum of the uncompressed block (8 bytes after the block lengths)
    start = len(_header(flags)) + 8
    blob[start] ^= 0xFF
    h, m, ctx, p = _run(tmp_path, "lzop", bytes(blob))
    with pytest.raises(ValueError, match="checksum mismatch|fails its"):
        h.extract(p, 0, m.length, ctx, m)
    assert not any(e.kind == "file" for e in ctx.entries.values())


def test_lzop_block_cut_short_and_garbage_are_value_errors(tmp_path):
    blob = _lzop([b"Acme firmware text " * 400])
    for cut in (len(blob) - 30, len(blob) - 200):
        h, m, ctx, p = _run(tmp_path, "lzop", blob[:cut])
        if m is None:
            continue
        with pytest.raises(ValueError):
            h.extract(p, 0, m.length, ctx, m)
    bad = bytearray(blob)
    for i in range(len(_header()) + 12, len(bad) - 8, 7):
        bad[i] ^= 0x55
    h, m, ctx, p = _run(tmp_path, "lzop", bytes(bad))
    assert m is not None
    with pytest.raises(ValueError):
        h.extract(p, 0, m.length, ctx, m)


def test_lz4_frame_with_an_unknown_frame_type_is_a_value_error(tmp_path):
    pytest.importorskip("lz4.frame")
    blob = b"\x04\x22\x4d\x18" + b"\xff" * 16
    h, m, ctx, p = _run(tmp_path, "lz4", blob)
    if m is None:  # the frame descriptor is checked by the probe now: declined, never an untyped error
        return
    with pytest.raises((ValueError, EOFError)):
        h.extract(p, 0, m.length, ctx, m)
