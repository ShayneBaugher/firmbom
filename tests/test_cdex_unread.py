"""A compact dex inside a vdex (or on its own) is reported as unread, not dropped silently."""

from __future__ import annotations

import struct
from pathlib import Path

from firmbom.extract.engine import Extractor


def _cdex(extra: bytes = b"x" * 200, version: bytes = b"001", endian: int = 0x12345678, header: int = 0x70) -> bytes:
    body = bytearray(0x88 - 8) + extra
    file_size = 8 + len(body)
    struct.pack_into("<III", body, 32 - 8, file_size, header, endian)
    return b"cdex" + version + b"\x00" + bytes(body)


def _unread(tree):
    return [n for n in tree.nodes if n.meta.get("format_hint") == "cdex-unread"]


def test_each_compact_dex_in_a_vdex_is_reported(tmp_path: Path):
    c1, c2 = _cdex(b"a" * 300), _cdex(b"b" * 500)
    img = tmp_path / "app.vdex"
    img.write_bytes(b"vdex027\x00" + bytes(44) + c1 + bytes(8) + c2)
    tree = Extractor(tmp_path / "w").scan(img)
    got = _unread(tree)
    assert [n.meta["format_info"]["cdex_unread"][0]["size"] for n in got] == [len(c1), len(c2)]
    assert all("not decoded" in n.meta["warnings"][0] for n in got)


def test_a_bad_endian_tag_or_short_header_is_not_claimed(tmp_path: Path):
    for blob in (_cdex(endian=0x78563412), _cdex(header=0x10), b"cdex001\x00" + bytes(40)):
        img = tmp_path / "x.vdex"
        img.write_bytes(b"vdex027\x00" + bytes(44) + blob)
        tree = Extractor(tmp_path / "w2").scan(img)
        assert not _unread(tree)
