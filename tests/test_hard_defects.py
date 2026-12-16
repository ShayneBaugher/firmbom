"""Hardening: round-1 defects fixed by the harden lane."""

from __future__ import annotations

import struct

from firmbom.extract.base import BlobStore, ExtractContext, Limits
from firmbom.extract.handlers import legacy_archives as la


def lh0(name: bytes, data: bytes, crc: int) -> bytes:
    body = (b"-lh0-" + struct.pack("<IIHHBB", len(data), len(data), 0, 0x2100, 0x20, 0) + bytes([len(name)]) + name
            + struct.pack("<H", crc))
    return bytes([len(body), sum(body) & 0xFF]) + body + data


def run(handler, path, size):
    ctx = ExtractContext(BlobStore(path.parent / "bs"), Limits(), path.parent / "tmp")
    with open(path, "rb") as f:
        m = handler.probe(f, 0, size)
    assert m is not None
    handler.extract(path, 0, m.length, ctx, m)
    return ctx


def test_lzh_member_failing_its_crc_is_not_emitted(tmp_path):
    good, bad = b"hello world", b"other bytes"
    blob = lh0(b"ok.txt", good, la.crc16(good)) + lh0(b"bad.txt", bad, la.crc16(bad) ^ 1) + b"\0"
    p = tmp_path / "x.lzh"
    p.write_bytes(blob)
    ctx = run(la.Lzh(), p, len(blob))
    assert ctx.entries["ok.txt"].kind == "file"
    assert ctx.entries["bad.txt"].kind == "other"
    assert any("CRC-16 mismatch" in w for w in ctx.warnings)


def _vrs(pad: int, iso_sectors: int = 0) -> bytes:
    vsd = b"".join(b"\x01CD001\x01" + bytes(2041) for _ in range(iso_sectors))
    vsd += b"\x00BEA01\x01" + bytes(2041) + b"\x00NSR02\x01" + bytes(2041) + b"\x00TEA01\x01" + bytes(2041)
    return bytes(pad) + bytes(0x8000) + vsd + bytes(4096)


def test_udf_unread_is_not_claimed_behind_a_header():
    from firmbom.extract.handlers.unread_fs import UdfUnread
    import io
    h = UdfUnread()
    plain = _vrs(0)
    padded = _vrs(4096)
    assert h.probe(io.BytesIO(plain), 0, len(plain)) is not None
    assert h.probe(io.BytesIO(padded), 0, len(padded)) is None      # offset 0 behind a 4096-byte header
    assert h.probe(io.BytesIO(padded), 4096, len(padded)) is not None
    bridge = _vrs(0, iso_sectors=2)
    assert h.probe(io.BytesIO(bridge), 0, len(bridge)) is not None