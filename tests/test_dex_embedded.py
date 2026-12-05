"""dex files inside a vdex are carved out as files of their own."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

from firmbom.extract.engine import Extractor


def _dex(extra: bytes = b"x" * 200) -> bytes:
    body = bytearray(0x70 - 12) + extra
    file_size = 12 + len(body)
    struct.pack_into("<III", body, 32 - 12, file_size, 0x70, 0x12345678)
    head = b"dex\n035\x00"
    cs = zlib.adler32(bytes(body))
    return head + struct.pack("<I", cs) + bytes(body)


def test_vdex_contents_are_carved(tmp_path: Path):
    d1, d2 = _dex(b"a" * 300), _dex(b"b" * 500)
    vdex = b"vdex027\x00" + b"\x02\x00\x00\x00" + bytes(40) + d1 + bytes(12) + d2
    img = tmp_path / "app.vdex"
    img.write_bytes(vdex)
    tree = Extractor(tmp_path / "w").scan(img)
    got = [Path(tree.blob_path(n)).read_bytes() for n in tree.nodes if n.kind == "file" and n.parent == 0
           and n.meta.get("format_hint") == "dex"]
    assert got == [d1, d2], [(n.path, n.fmt, n.meta) for n in tree.nodes]


def test_a_corrupt_checksum_is_not_carved(tmp_path: Path):
    bad = bytearray(_dex())
    bad[8] ^= 0xFF
    img = tmp_path / "app.vdex"
    img.write_bytes(b"vdex027\x00" + bytes(44) + bytes(bad))
    tree = Extractor(tmp_path / "w").scan(img)
    assert not any(n.meta.get("format_hint") == "dex" for n in tree.nodes)
