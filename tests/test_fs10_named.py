"""GFS2, OCFS2, VxFS and HPFS recognised and named (handlers/fs10_named.py). Fixtures: fixtures/fs10/README.md."""

from __future__ import annotations

import lzma
import random
import struct
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "fs10"


def _head(name: str) -> bytes:
    return lzma.decompress((FIX / f"{name}_head.bin.xz").read_bytes())


def _scan(tmp_path: Path, data: bytes):
    p = tmp_path / "v.img"
    p.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(p)
    warns = " ".join(str(w) for n in tree.nodes for w in n.meta.get("warnings", []))
    return tree, warns


@pytest.mark.parametrize("name,fmt,key,val", [
    ("gfs2_a", "gfs2", "lockproto", "lock_nolock"), ("gfs2_b", "gfs2", "lockproto", "lock_nolock"),
    ("ocfs2_1024", "ocfs2", "block_size", 1024), ("ocfs2_4096", "ocfs2", "block_size", 4096)])
def test_real_volumes_are_named(tmp_path, name, fmt, key, val):
    data = _head(name)
    tree, warns = _scan(tmp_path, data)
    assert tree.nodes[0].fmt == fmt
    assert "not read" in warns
    info = tree.nodes[0].meta["format_info"][fmt]
    assert info[key] == val
    if name.startswith("gfs2"):
        assert info["block_size"] == struct.unpack_from(">I", data, 65536 + 36)[0]
    if name == "gfs2_a":
        assert info["locktable"] == "acme:vol1"
    if name.startswith("ocfs2"):
        assert info["label"] == "acmevol"


def _hpfs(sectors: int = 4096, root: int = 100) -> bytes:
    b = bytearray(0x2000 + 512)
    struct.pack_into("<IIBBHII", b, 0x2000, 0xF995E849, 0xFA53E9C5, 2, 2, 0, root, sectors)
    return bytes(b)


def _vxfs(order: str) -> bytes:
    b = bytearray(16384)
    off = 1024 if order == "<" else 8192
    struct.pack_into(order + "I", b, off, 0xA501FCF5)
    struct.pack_into(order + "I", b, off + 4, 5)
    struct.pack_into(order + "I", b, off + 32, 1024)
    struct.pack_into(order + "I", b, off + 36, 20000)
    struct.pack_into(order + "I", b, off + 40, 19000)
    return bytes(b)


@pytest.mark.parametrize("data,fmt", [(_hpfs(), "hpfs"), (_vxfs("<"), "vxfs"), (_vxfs(">"), "vxfs")])
def test_layouts_from_the_kernel_headers_are_named(tmp_path, data, fmt):
    tree, warns = _scan(tmp_path, data)
    assert tree.nodes[0].fmt == fmt and "not read" in warns


@pytest.mark.parametrize("mut", ["root", "zero", "version"])
def test_damaged_hpfs_super_block_is_not_claimed(tmp_path, mut):
    b = bytearray(_hpfs())
    if mut == "root":
        struct.pack_into("<I", b, 0x2000 + 12, 1 << 30)
    elif mut == "zero":
        struct.pack_into("<H", b, 0x2000 + 10, 7)
    else:
        b[0x2000 + 8] = 99
    tree, _ = _scan(tmp_path, bytes(b))
    assert all(n.fmt != "hpfs" for n in tree.nodes)


def test_random_data_matches_none(tmp_path):
    rnd = random.Random(5)
    data = bytearray(rnd.randrange(256) for _ in range(70000))
    data[65536:65540] = b"\x01\x16\x19\x70"   # a bare magic is not a GFS2 volume
    data[2048:2056] = b"OCFSV2\0\0"
    data[0x2000:0x2008] = struct.pack("<II", 0xF995E849, 0xFA53E9C5)
    tree, _ = _scan(tmp_path, bytes(data))
    assert all(n.fmt not in ("gfs2", "ocfs2", "hpfs", "vxfs") for n in tree.nodes)
