"""Zip methods Python's zipfile lacks (Deflate64, XZ) and 7z coders liblzma lacks (ARM64, Swap2/4, Deflate64): members
checked against the files the archives were made from."""

from __future__ import annotations

import pytest

from firmbom.extract.handlers import cod_inflate
from test_cod_support import FIX, payload, root_warnings, scan_bytes, sha, shas

WANT = {sha(payload(p)) for p in "tbc"}


def rd(name: str) -> bytes:
    return (FIX / name).read_bytes()


@pytest.mark.parametrize("name", ["t_arm64.7z", "t_swap4.7z", "t_swap2.7z", "t_deflate64.7z", "t_bcj.7z",
                                  "t_deflate64.zip", "t_xz.zip", "t_lzma.zip", "t_bzip2.zip"])
def test_members_match_what_the_reference_tool_archived(tmp_path, name):
    tree = scan_bytes(tmp_path, name, rd(name))
    assert WANT <= shas(tree), name


def test_deflate64_member_with_damaged_data_is_not_emitted(tmp_path):
    d = bytearray(rd("t_deflate64.zip"))
    d[60] ^= 0xFF
    d[200] ^= 0xFF
    tree = scan_bytes(tmp_path, "bad.zip", bytes(d))
    assert not WANT <= shas(tree)
    got = shas(tree) & WANT
    assert got != WANT
    assert root_warnings(tree)


def test_deflate64_7z_damaged(tmp_path):
    d = bytearray(rd("t_deflate64.7z"))
    d[100] ^= 0xFF
    tree = scan_bytes(tmp_path, "bad.7z", bytes(d))
    assert not WANT <= shas(tree)


def test_xz_member_truncated(tmp_path):
    d = rd("t_xz.zip")
    tree = scan_bytes(tmp_path, "cut.zip", d[: len(d) // 2])
    assert not WANT <= shas(tree)


def test_inflate_known_streams():
    import zlib

    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    raw = c.compress(payload()) + c.flush()
    out, end = cod_inflate.inflate(raw + b"tail")
    assert out == payload() and end == len(raw)
    c = zlib.compressobj(0, zlib.DEFLATED, -15)  # stored blocks
    raw = c.compress(b"x" * 70000) + c.flush()
    assert cod_inflate.inflate(raw)[0] == b"x" * 70000
    c = zlib.compressobj(9, zlib.DEFLATED, -15, 9, zlib.Z_FIXED)
    raw = c.compress(payload("t")) + c.flush()
    assert cod_inflate.inflate(raw)[0] == payload("t")


def test_inflate_refuses_damage_and_bombs():
    import zlib

    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    raw = c.compress(b"\x00" * 5_000_000) + c.flush()
    with pytest.raises(cod_inflate.InflateError):
        cod_inflate.inflate(raw, max_out=1 << 20)
    with pytest.raises(cod_inflate.InflateError):
        cod_inflate.inflate(b"\x07")  # reserved block type
    with pytest.raises(cod_inflate.InflateError):
        cod_inflate.inflate(raw[: len(raw) // 2], max_out=1 << 30)
