"""Partclone images made by partclone 0.3.27 (partclone.extfs and partclone.fat32 from a 12 MiB ext4 made with
``mke2fs -d`` and a 16 MiB FAT32): the raw partition rebuilt from the image must be byte-identical to the source."""

from __future__ import annotations

import hashlib
import lzma
import random
import struct

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import disk_partclone as P
from test_fs_sparse import FIX, SparseImage, compare, direct, manifest


def image(name):
    raw = lzma.decompress((FIX / f"{name}.pcl.xz").read_bytes())
    img = SparseImage(len(raw))
    for i in range(0, len(raw), 1024):
        c = raw[i:i + 1024]
        if any(c):
            img.blocks[i // 1024] = bytearray(c.ljust(1024, b"\0"))
    return img, raw


def want_sha(name):
    return (FIX / f"{name}.raw.sha256").read_text().split()[0]


def run(tmp_path, monkeypatch, img):
    return direct(tmp_path, P.Partclone(), img, monkeypatch, P)


def test_partclone_ext_rebuilds_the_source_partition(tmp_path, monkeypatch):
    img, _raw = image("partclone-ext")
    ctx, got = run(tmp_path, monkeypatch, img)
    assert got["partition.raw"] == ("file", want_sha("partclone-ext")) and not ctx.warnings
    info = ctx.meta["partclone"]
    assert info["fs"] == "EXTFS" and info["block_size"] == 4096 and info["used_blocks"] == 772


def test_partclone_fat_rebuilds_the_source_partition(tmp_path, monkeypatch):
    img, _raw = image("partclone-fat")
    ctx, got = run(tmp_path, monkeypatch, img)
    assert got["partition.raw"] == ("file", want_sha("partclone-fat")) and not ctx.warnings
    assert ctx.meta["partclone"]["fs"] == "FAT32"


def test_partclone_through_the_engine_reaches_the_files(tmp_path):
    img, raw = image("partclone-ext")
    p = tmp_path / "sda1.pcl"
    p.write_bytes(raw)
    tree = Extractor(tmp_path / "w", isolate=False).scan(p)
    got = {}
    for n in tree.nodes:
        if n.kind == "file" and n.path.startswith("sda1.pcl/partition.raw/"):
            got[n.path[len("sda1.pcl/partition.raw/"):]] = ("file", hashlib.sha256(tree.blob_path(n).read_bytes()).hexdigest())
    want = {k: v for k, v in manifest("disk-tree").items() if v[0] == "file"}
    assert compare(got, want) == []


def test_partclone_corrupt_group_is_zeroed_and_reported(tmp_path, monkeypatch):
    img, raw = image("partclone-ext")
    hdr = P.header(raw[:P.HEADER])
    first = P.HEADER + (hdr["total_blocks"] + 7) // 8 + 4  # first data block
    img.patch(first + 100, b"\xAA")
    ctx, got = run(tmp_path, monkeypatch, img)
    assert any("CRC" in w for w in ctx.warnings)
    assert got["partition.raw"][1] != want_sha("partclone-ext")


def test_partclone_truncated_image_is_reported(tmp_path, monkeypatch):
    img, raw = image("partclone-ext")
    ctx, got = run(tmp_path, monkeypatch, img.copy(len(raw) // 2))
    assert any("cut off" in w for w in ctx.warnings) and "partition.raw" in got


def test_partclone_bad_header_and_random_data_are_not_partclone():
    img, raw = image("partclone-ext")
    img.patch(60, b"\x01")  # total blocks: header CRC no longer matches
    assert P.Partclone().probe(img, 0, img.size) is None
    rnd = random.Random(4)
    data = b"partclone-image\0" + bytes(rnd.getrandbits(8) for _ in range(4000))
    s = SparseImage(len(data))
    s.patch(0, data)
    assert P.Partclone().probe(s, 0, len(data)) is None


def test_partclone_other_bitmap_mode_is_named_not_read(tmp_path, monkeypatch):
    img, raw = image("partclone-fat")
    h = bytearray(raw[:P.HEADER])
    h[105] = 2  # bitmap mode
    struct.pack_into("<I", h, 106, ~__import__("zlib").crc32(bytes(h[:106])) & 0xFFFFFFFF)
    img.patch(0, bytes(h))
    ctx, got = run(tmp_path, monkeypatch, img)
    assert got == {"partclone-volume": ("other", "")} and any("bitmap mode" in w for w in ctx.warnings)
