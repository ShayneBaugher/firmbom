"""Ambarella partition headers (GoPro, DJI, Xiaomi Yi ...), built in code."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

import pytest

from firmbom.extract.base import BlobStore, ExtractContext, Limits
from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.ambarella import AmbarellaPartition

from test_build_paths import _tar

MAGIC = 0xA324EB90


def _part(data: bytes, load: int = 0xC0100000, version: int = 0x10003, date: int = 0x07DF071E,
          crc: int | None = None, pad: bytes = b"") -> bytes:
    crc = zlib.crc32(data) & 0xFFFFFFFF if crc is None else crc
    h = struct.pack("<8I", crc, version, date, len(data), load, 0, MAGIC, 0)
    return h + pad.ljust(224, b"\0") + data


def _flash(parts: list[bytes], boot: bytes = b"\x28\xf0\x9f\xe5" * 2048) -> bytes:
    out = bytearray(boot.ljust(0x4000, b"\0"))
    for p in parts:
        out += p
        out += b"\0" * (-len(out) % 0x800)
    return bytes(out)


def _extract(tmp: Path, blob: bytes):
    p = tmp / "p.bin"
    p.write_bytes(blob)
    h = AmbarellaPartition()
    with open(p, "rb") as f:
        m = h.probe(f, 0, len(blob))
    return h, p, m


def test_flash_image_partitions_carved_and_rootfs_scanned(tmp_path: Path):
    inner = tmp_path / "rfs.tar"
    _tar(inner, {"/etc/os-release": b"ID=ambaos\nVERSION_ID=2\n"})
    img = _flash([_part(b"\x11" * 4000), _part(b"\x22" * 9000, load=0xC0200000), _part(inner.read_bytes(), load=0)])
    f = tmp_path / "flash.bin"
    f.write_bytes(img)
    tree = Extractor(tmp_path / "w").scan(f)
    paths = [n.path for n in tree.nodes if n.kind == "file"]
    assert sum(p.endswith("ambarella-partition") for p in paths) == 3, paths
    assert any(p.endswith("os-release") for p in paths)


def test_metadata_and_crc(tmp_path: Path):
    blob = _part(b"abc" * 100)
    h, p, m = _extract(tmp_path, blob)
    assert m is not None and m.length == len(blob)
    ctx = ExtractContext(BlobStore(tmp_path / "bs"), Limits(), tmp_path)
    h.extract(p, 0, m.length, ctx, m)
    assert ctx.meta["version"] == "1.3" and ctx.meta["build_date"] == "2015-07-30" and ctx.meta["data_crc_ok"]
    assert ctx.entries["data.bin"].size == 300 and not ctx.warnings
    bad = _part(b"abc" * 100, crc=1)
    h, p, m = _extract(tmp_path, bad)
    ctx = ExtractContext(BlobStore(tmp_path / "bs2"), Limits(), tmp_path)
    h.extract(p, 0, m.length, ctx, m)
    assert any("CRC" in w for w in ctx.warnings)


def test_dirty_padding_small_partition_accepted(tmp_path: Path):
    h, p, m = _extract(tmp_path, _part(b"x" * 100, pad=b"\x01\x02"))
    assert m is not None


@pytest.mark.parametrize("mut", ["length", "date", "short", "padding", "tiny"])
def test_hostile(tmp_path: Path, mut: str):
    b = bytearray(_part(b"x" * 100))
    if mut == "length":
        struct.pack_into("<I", b, 12, 0x7FFFFFF0)
    elif mut == "date":
        struct.pack_into("<I", b, 8, 0x0001FFFF)
    elif mut == "short":
        b = b[:200]
    elif mut == "padding":  # non-zero padding on a large partition
        b = bytearray(_part(b"x" * (2 << 20), pad=b"\x01"))
    elif mut == "tiny":
        struct.pack_into("<I", b, 12, 4)
    h, p, m = _extract(tmp_path, bytes(b))
    assert m is None
