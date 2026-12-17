"""Round 9, u9/real: ARM Linux zImage (``arm-zimage``)."""

from __future__ import annotations

import gzip
import hashlib
import lzma
import os
import struct
from pathlib import Path

from firmbom.scan import scan

KERNEL = b"Linux version 6.1.0-acme (build@host) " + bytes(range(256)) * 64 + b"\x00" * 5000


def _zimage(payload: bytes, stub_len: int = 0x400, tail: bytes = b"") -> bytes:
    head = bytearray(b"\x00\x00\xa0\xe1" * 8 + b"\x05\x00\x00\xea" + MAGIC4 + b"\x00" * 8)
    stub = bytes(head) + bytes((i * 7) & 0xFF for i in range(stub_len - len(head)))
    stub = bytearray(stub)
    # strip accidental stream magics from the pseudo code
    body = bytes(stub) + payload + tail
    return body


MAGIC4 = b"\x18\x28\x6f\x01"


def _with_end(data: bytes, appended: bytes = b"") -> bytes:
    d = bytearray(data)
    struct.pack_into("<II", d, 0x28, 0, len(data))
    return bytes(d) + appended


def _scan(tmp_path: Path, data: bytes, name: str = "zImage"):
    p = tmp_path / name
    p.write_bytes(data)
    r = scan(p, tmp_path / "w", isolate=False)
    return r, {n.path.split("/", 1)[1]: n for n in r.tree.nodes if "/" in n.path}, r.tree.nodes[0]


def test_gzip_payload_decodes_and_is_named(tmp_path: Path):
    gz = gzip.compress(KERNEL, mtime=0)
    r, nodes, root = _scan(tmp_path, _with_end(_zimage(gz, tail=b"\x00\x01\x02\x03")))
    assert root.fmt == "arm-zimage" and root.extracted
    assert nodes["Image"].sha256 == hashlib.sha256(KERNEL).hexdigest()
    assert nodes["decompressor-stub.bin"].size == 0x400 and nodes["tail.bin"].size == 4
    assert root.meta["format_info"]["compression"] == "gzip"
    assert not r.tree.stats.unextracted_containers


def test_xz_payload_decodes(tmp_path: Path):
    xz = lzma.compress(KERNEL, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32)
    _, nodes, root = _scan(tmp_path, _with_end(_zimage(xz)))
    assert root.meta["format_info"]["compression"] == "xz"
    assert nodes["Image"].sha256 == hashlib.sha256(KERNEL).hexdigest()


def test_appended_device_tree_is_outside_the_image(tmp_path: Path):
    gz = gzip.compress(KERNEL, mtime=0)
    _, nodes, root = _scan(tmp_path, _with_end(_zimage(gz), appended=b"\xd0\x0d\xfe\xed" + bytes(60)))
    assert root.fmt == "arm-zimage" and "Image" in nodes


def test_corrupt_stream_is_not_decoded(tmp_path: Path):
    gz = bytearray(gzip.compress(KERNEL, mtime=0))
    gz[len(gz) // 2] ^= 0xFF
    r, nodes, root = _scan(tmp_path, _with_end(_zimage(bytes(gz))))
    assert root.fmt == "arm-zimage" and "Image" not in nodes and "zimage-body.bin" in nodes
    assert root.meta["format_info"]["compression"] == "unknown"


def test_unknown_compression_keeps_the_body(tmp_path: Path):
    _, nodes, root = _scan(tmp_path, _with_end(_zimage(os.urandom(3000))))
    assert "zimage-body.bin" in nodes and "Image" not in nodes


def test_bad_table_is_not_a_zimage(tmp_path: Path):
    good = _with_end(_zimage(gzip.compress(KERNEL, mtime=0)))
    for start, end in ((0, 0), (0, 0xFFFFFFFF), (100, 50), (0, 0x20)):
        d = bytearray(good)
        struct.pack_into("<II", d, 0x28, start, end)
        _, _, root = _scan(tmp_path, bytes(d))
        assert root.fmt != "arm-zimage", (start, end)
    _, _, root = _scan(tmp_path, good[: len(good) - 100])
    assert root.fmt != "arm-zimage"


class _Over(Exception):
    pass


class _Budget:
    def file_room(self):
        return 1 << 20, "max_file_bytes", 1 << 20

    def overrun(self, *a):
        return _Over()


class _Ctx:
    budget = _Budget()

    def __init__(self, d: Path):
        self.d = d

    def check(self):
        pass

    def tempdir(self):
        return self.d


def test_decoded_size_is_bounded_by_the_file_room(tmp_path: Path):
    import pytest
    from firmbom.extract.handlers.real9r_zimage import _decode
    for comp in (gzip.compress(bytes(8 << 20), 9, mtime=0), lzma.compress(bytes(8 << 20), format=lzma.FORMAT_XZ)):
        p = tmp_path / "s.bin"
        p.write_bytes(comp)
        kind = "gzip" if comp[:2] == b"\x1f\x8b" else "xz"
        with open(p, "rb") as f, pytest.raises(_Over):
            _decode(f, 0, 0, len(comp), kind, _Ctx(tmp_path))
