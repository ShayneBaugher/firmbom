"""lzop streams: header validation, measured length, and a magic inside the stream does not cut it short."""

from __future__ import annotations

import io
import struct
from pathlib import Path

from firmbom.extract.engine import Extractor

MAGIC = b"\x89LZO\x00\r\n\x1a\n"


def _header(name: bytes = b"") -> bytes:
    return (MAGIC + struct.pack(">HHH", 0x1030, 0x2080, 0x0940) + bytes([1, 5]) + struct.pack(">I", 0)
            + struct.pack(">III", 0o644, 0, 0) + bytes([len(name)]) + name + struct.pack(">I", 0))


def _lzop(blocks: list[bytes], compress: bool = True) -> bytes:
    from lzallright import LZOCompressor
    lzo = LZOCompressor()
    out = bytearray(_header())
    for b in blocks:
        c = lzo.compress(b) if compress else b
        if len(c) >= len(b):
            c = b
        out += struct.pack(">II", len(b), len(c)) + c
    return bytes(out) + struct.pack(">I", 0)


def _blobs(tree):
    return [Path(tree.blob_path(n)).read_bytes() for n in tree.nodes if n.kind == "file" and n.sha256]


def test_roundtrip_at_offset_zero(tmp_path: Path):
    data = b"hello firmware, " * 5000
    img = tmp_path / "x.lzo"
    img.write_bytes(_lzop([data[:40000], data[40000:]]))
    tree = Extractor(tmp_path / "w").scan(img)
    assert data in _blobs(tree)


def test_nested_magic_inside_the_stream_does_not_cut_it(tmp_path: Path):
    inner = _lzop([b"inner payload " * 100])
    # a stored (incompressible-size) block that itself contains a complete lzop file, then more data
    block1 = inner + bytes(range(256)) * 300
    block2 = b"tail data " * 2000
    outer = _lzop([block1, block2], compress=False)
    img = tmp_path / "fw.bin"
    img.write_bytes(b"VENDOR!!" * 32 + outer + b"\xff" * 512)
    tree = Extractor(tmp_path / "w").scan(img)
    assert block1 + block2 in _blobs(tree), [(n.path, n.fmt, n.meta.get("false_carve")) for n in tree.nodes]


def test_magic_without_a_header_is_not_a_stream(tmp_path: Path):
    img = tmp_path / "fw.bin"
    img.write_bytes(b"x" * 4096 + MAGIC + b"strnlen\x00kobject_add_internal\x00" * 40 + b"y" * 4096)
    tree = Extractor(tmp_path / "w").scan(img)
    assert not any(n.fmt == "lzop" for n in tree.nodes)
    assert tree.stats.carve_failures == []
