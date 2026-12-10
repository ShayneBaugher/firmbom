"""Extraction behaviours found on the closed-source vendor corpus (bench/closed-source)."""

from __future__ import annotations

import gzip
import importlib.util
import io
import lzma
import os
import struct
import zipfile
from pathlib import Path

import pytest

from firmbom.analyze.detectors.firmware_meta import _softdevices
from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.fs_a import _register_lzma_compressor, _SquashLZO


def _squash_lzma():
    """The LZMA (compression 2) block reader firmbom registers with PySquashfsImage."""
    compressor = pytest.importorskip("PySquashfsImage.compressor")
    _register_lzma_compressor()
    return compressor.compressors[2]


def test_squashfs_lzma_blocks_with_and_without_the_size_field():
    _SquashLZMA = _squash_lzma()
    data = (b"squashfs block payload " * 200)[:4096]
    alone = lzma.compress(data, format=lzma.FORMAT_ALONE, filters=[
        {"id": lzma.FILTER_LZMA1, "dict_size": 1 << 16, "lc": 3, "lp": 0, "pb": 2}])
    assert _SquashLZMA().uncompress(alone, len(alone), len(data)) == data
    # sqlzma-style vendor kernels (Broadcom, Ralink SDKs) store the 5 property bytes and the data, no size
    vendor = alone[:5] + alone[13:]
    assert _SquashLZMA().uncompress(vendor, len(vendor), len(data)) == data
    with pytest.raises(ValueError):
        _SquashLZMA().uncompress(b"\xff" * 64, 64, 4096)


@pytest.mark.skipif(importlib.util.find_spec("lzallright") is None, reason="lzallright not installed")
def test_squashfs_lzo_blocks_through_lzallright():
    from lzallright import LZOCompressor
    data = (b"lzo payload " * 400)[:4096]
    packed = LZOCompressor().compress(data)
    assert _SquashLZO().uncompress(packed, len(packed), len(data)) == data


def _softdevice_image(variant: int, version: tuple[int, int, int], with_mbr: bool) -> bytes:
    start = 0x1000 if with_mbr else 0
    img = bytearray(start + 0x2000 + 0x100)
    if with_mbr:
        struct.pack_into("<II", img, 0, 0x20000400, 0x00000A81)  # initial SP in RAM, reset handler inside the MBR
    st = start + 0x2000
    img[st] = 0x18
    img[st + 4:st + 8] = b"\xdb\xe5\xb1\x51"
    major, minor, bugfix = version
    struct.pack_into("<IHxxII", img, st + 8, 0x26000, 0x0100, variant, major * 1000000 + minor * 1000 + bugfix)
    return bytes(img)


def test_softdevice_info_struct():
    [sd] = _softdevices(_softdevice_image(140, (7, 2, 0), with_mbr=True))
    assert (sd["variant"], sd["version"], sd["fwid"], sd["mbr"]) == ("S140", "7.2.0", 0x100, True)
    [bare] = _softdevices(_softdevice_image(132, (6, 1, 1), with_mbr=False))
    assert (bare["variant"], bare["version"], bare["mbr"]) == ("S132", "6.1.1", False)
    # the magic alone, without a plausible struct around it, is nothing
    assert _softdevices(bytes(0x3000) + b"\xdb\xe5\xb1\x51" + bytes(64)) == []


def test_what_follows_a_compressed_stream_is_carved(tmp_path: Path):
    """A vendor partition holding a gzip'd kernel and, after it, the root filesystem: both are extracted."""
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("etc/rootfs-marker.txt", "inside the tail")
    kernel = gzip.compress(os.urandom(6000), mtime=0)
    src = tmp_path / "kernel_rootfs.bin"
    src.write_bytes(kernel + bytes(8192) + z.getvalue() + bytes(1024))
    tree = Extractor(tmp_path / "w").scan(src)
    paths = [n.path for n in tree.nodes]
    assert any(p.endswith("etc/rootfs-marker.txt") for p in paths), paths
