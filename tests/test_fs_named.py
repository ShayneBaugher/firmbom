"""Volumes that are named but not opened: LUKS1/2, bcachefs, JFS, NILFS2 (first 64 KiB of images made by cryptsetup
2.7 / bcachefs-tools / jfsutils / nilfs-tools), ZFS (a real pool image from OpenZFS' own test data), AXFS
(synthetic: no tool is available, header from the AXFS patch set)."""

from __future__ import annotations

import bz2
import lzma
import random
import struct

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import fs_named as N
from test_fs_sparse import FIX, SparseImage, direct


def head(name):
    return lzma.decompress((FIX / f"{name}.head.xz").read_bytes())


def img_of(data, size=None):
    img = SparseImage(size or len(data))
    img.patch(0, data)
    return img


CASES = [
    ("luks1", N.Luks, {"version": 1, "cipher": "aes-xts-plain64", "hash": "sha256", "key_bits": 512,
                       "active_keyslots": 1}),
    ("luks2", N.Luks, {"version": 2, "cipher": "aes-xts-plain64", "label": "ACMEVOL", "keyslots": 1,
                       "kdf": ["pbkdf2"], "sector_size": 4096}),
    ("bcachefs", N.Bcachefs, {"version": "1.3", "devices": 1}),
    ("jfs", N.Jfs, {"version": 1, "block_size": 4096}),
    ("nilfs2", N.Nilfs2, {"revision": 2, "block_size": 4096, "label": "ACMEVOL"}),
]


@pytest.mark.parametrize("name,cls,expect", CASES)
def test_named_volume_is_reported_with_its_header_facts(name, cls, expect, tmp_path, monkeypatch):
    ctx, got = direct(tmp_path, cls(), img_of(head(name), 200 << 20), monkeypatch, N)
    assert list(got.values()) == [("other", "")] and list(got)[0].endswith("-volume")
    info = ctx.meta[cls.kind]
    assert all(info[k] == v for k, v in expect.items()), info
    assert ctx.warnings and cls.kind in ctx.warnings[0]


def test_named_volume_through_the_engine(tmp_path):
    p = tmp_path / "vol.bin"
    p.write_bytes(head("luks2"))
    tree = Extractor(tmp_path / "w").scan(p)
    kinds = {n.path: n.kind for n in tree.nodes}
    assert kinds.get("vol.bin/luks-volume") == "other"
    assert any("LUKS2" in w for n in tree.nodes for w in n.meta.get("warnings", []))
    root = next(n for n in tree.nodes if n.parent is None)
    assert root.fmt == "luks"


def test_luks_inside_a_larger_blob(tmp_path):
    p = tmp_path / "blob.bin"
    rnd = random.Random(2)
    p.write_bytes(bytes(rnd.getrandbits(8) for _ in range(4096)) + head("luks1"))
    tree = Extractor(tmp_path / "w").scan(p)
    assert any(n.path.endswith("luks-volume") for n in tree.nodes)


def test_zfs_real_pool_is_named(tmp_path, monkeypatch):
    raw = bz2.decompress((FIX / "zfs-unclean_export.dat.bz2").read_bytes())
    img = SparseImage(len(raw))
    for i in range(0, len(raw), 1024):
        if any(raw[i:i + 1024]):
            img.blocks[i // 1024] = bytearray(raw[i:i + 1024])
    ctx, got = direct(tmp_path, N.ZfsLabel(), img, monkeypatch, N)
    assert list(got) == ["zfs-volume"]
    info = ctx.meta["zfs"]
    assert info["pool"] == "unclean_export" and info["version"] == 5000 and info["ashift"] == 9
    assert info["byte_order"] == "little" and "ZFS" in ctx.warnings[0]


def test_axfs_synthetic_header(tmp_path, monkeypatch):
    data = b"\x48\xa0\xe4\xcd" + b"Advanced XIP FS\0" + bytes(100)
    ctx, got = direct(tmp_path, N.Axfs(), img_of(data), monkeypatch, N)
    assert list(got) == ["axfs-volume"]


@pytest.mark.parametrize("cls", [N.Luks, N.Bcachefs, N.Jfs, N.Nilfs2, N.Axfs, N.ZfsLabel])
def test_random_and_zero_data_are_not_named(cls):
    rnd = random.Random(8)
    for data in (bytes(rnd.getrandbits(8) for _ in range(300000)), bytes(300000)):
        assert cls().probe(img_of(data), 0, len(data)) is None


def test_bare_magics_without_valid_headers_are_not_named():
    luks = b"LUKS\xba\xbe" + struct.pack(">H", 1) + b"\xff" * 600  # cipher fields not text
    assert N.Luks().probe(img_of(luks + bytes(4096)), 0, 5000) is None
    luks2 = b"LUKS\xba\xbe" + struct.pack(">H", 2) + struct.pack(">Q", 12345) + bytes(600)  # header size not a power of 2
    assert N.Luks().probe(img_of(luks2 + bytes(4096)), 0, 5000) is None
    jfs = bytearray(bytes(0x8040))
    jfs[0x8000:0x8004] = b"JFS1"
    assert N.Jfs().probe(img_of(bytes(jfs)), 0, len(jfs)) is None
    nil = bytearray(bytes(2048))
    nil[1024:1032] = struct.pack("<IHH", 2, 0, 0x3434)  # right magic, no checksum
    assert N.Nilfs2().probe(img_of(bytes(nil)), 0, 2048) is None
    bch = bytearray(bytes(8192))
    bch[4096 + 24:4096 + 40] = N.BCACHEFS_MAGIC
    assert N.Bcachefs().probe(img_of(bytes(bch)), 0, 8192) is None


def test_nilfs2_bad_checksum_is_not_named():
    d = bytearray(head("nilfs2"))
    d[1024 + 168] ^= 0x55  # label byte changes the checksum
    assert N.Nilfs2().probe(img_of(bytes(d)), 0, len(d)) is None
