"""Btrfs handler: images built in Python (tests/btrfs_builder.py): inline and regular extents, holes, multi-level
trees, subvolumes, zlib / LZO / zstd extents, the multi-device and RAID reports, and hostile structures."""

from __future__ import annotations

import stat
import struct
import zlib
from pathlib import Path

import pytest

from btrfs_builder import IMG_SIZE, L0, NODESIZE, PHYS0, SB_OFF, BtrfsBuilder
from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import btrfs

BIG = bytes(range(256)) * 100  # 25600 bytes


def scan(tmp_path: Path, img: Path):
    tree = Extractor(tmp_path / "w").scan(img)
    prefix = img.name + "/"
    out = {}
    for n in tree.nodes:
        if n.parent is None or not n.path.startswith(prefix):
            continue
        rel = n.path[len(prefix):]
        if n.kind == "file":
            out[rel] = ("file", tree.blob_path(n).read_bytes())
        elif n.kind == "symlink":
            out[rel] = ("symlink", n.link_target)
        elif n.kind == "dir":
            out[rel] = ("dir", None)
        else:
            out[rel] = ("other", n.meta.get("type"))
    return tree, out


def warns(tree):
    return [w for n in tree.nodes for w in n.meta.get("warnings", [])]


def build(b: BtrfsBuilder, tmp_path: Path, name: str = "t.btrfs") -> Path:
    img = tmp_path / name
    img.write_bytes(b.finish())
    return img


def populate(b: BtrfsBuilder) -> None:
    etc = b.mkdir(5, 256, "etc")
    b.add_file(5, etc, "hostname", b"firmbom\n")
    b.add_file(5, 256, "big", BIG)
    b.add_symlink(5, 256, "link", "etc/hostname")
    b.add_file(5, 256, "empty", b"")


@pytest.mark.parametrize("leaf_max", [None, 3])
def test_btrfs_roundtrip(tmp_path, leaf_max):
    b = BtrfsBuilder()
    b.leaf_max = leaf_max
    populate(b)
    for i in range(12):
        b.add_file(5, 256, f"f{i:02d}", bytes([i]) * 7)
    tree, out = scan(tmp_path, build(b, tmp_path))
    assert out["etc"] == ("dir", None)
    assert out["etc/hostname"] == ("file", b"firmbom\n")
    assert out["big"] == ("file", BIG)
    assert out["link"] == ("symlink", "etc/hostname")
    assert out["empty"] == ("file", b"")
    assert out["f11"] == ("file", bytes([11]) * 7)
    root = next(n for n in tree.nodes if n.parent is None)
    assert root.fmt == "btrfs"
    info = root.meta["format_info"]
    assert info["label"] == "testvol" and info["node_size"] == NODESIZE and info["default_subvolume"] == 5
    assert not warns(tree)


def test_btrfs_holes_overlap_and_preallocated(tmp_path):
    b = BtrfsBuilder()
    ino = b.new_ino(5)
    b.add_inode(5, ino, stat.S_IFREG | 0o644, 20000)
    b.regular(5, ino, 0, b"A" * 4096)
    b.regular(5, ino, 8192, b"B" * 4096)  # a hole at 4096..8192
    b.regular(5, ino, 12288, b"C" * 4096, offset=1000, num=3000, ram=4096)  # reads bytes 1000..4000 of the extent
    b.regular(5, ino, 15288, b"", disk=0, disk_len=0, ram=4712, num=4712)  # explicit hole to the end
    b.link(5, 256, "sparse", ino)
    pre = b.new_ino(5)
    b.add_inode(5, pre, stat.S_IFREG | 0o644, 8192)
    b.regular(5, pre, 0, b"X" * 4096, typ=2)  # preallocated: zeros
    b.link(5, 256, "prealloc", pre)
    _t, out = scan(tmp_path, build(b, tmp_path))
    expect = b"A" * 4096 + bytes(4096) + b"B" * 4096 + b"C" * 3000 + bytes(20000 - 15288)
    assert out["sparse"] == ("file", expect)
    assert out["prealloc"] == ("file", bytes(8192))


def test_btrfs_dir_item_fallback_and_names(tmp_path):
    b = BtrfsBuilder()
    ino = b.new_ino(5)
    b.add_inode(5, ino, stat.S_IFREG | 0o644, 3)
    b.inline(5, ino, b"abc")
    b.link(5, 256, "only-dir-item", ino, index=False, item=True)
    _t, out = scan(tmp_path, build(b, tmp_path))
    assert out["only-dir-item"] == ("file", b"abc")


def test_btrfs_subvolumes(tmp_path):
    b = BtrfsBuilder()
    sub = b.new_subvol(5, 256, "home")
    b.add_file(sub, 256, "note.txt", b"in a subvolume")
    d = b.mkdir(sub, 256, "d")
    b.add_file(sub, d, "deep", BIG)
    b.add_file(5, 256, "top", b"top")
    tree, out = scan(tmp_path, build(b, tmp_path))
    assert out["top"] == ("file", b"top")
    assert out["home/note.txt"] == ("file", b"in a subvolume")
    assert out["home/d/deep"] == ("file", BIG)


def test_btrfs_zlib_extents(tmp_path):
    b = BtrfsBuilder()
    data = (b"compress me " * 400)[:4096]
    ino = b.new_ino(5)
    b.add_inode(5, ino, stat.S_IFREG | 0o644, 8192 + 6)
    b.regular(5, ino, 0, zlib.compress(data), comp=1, ram=4096)
    b.regular(5, ino, 4096, zlib.compress(data), comp=1, ram=4096, offset=0, num=4096)
    b.link(5, 256, "z", ino)
    inl = b.new_ino(5)
    b.add_inode(5, inl, stat.S_IFREG | 0o644, 600)
    b.inline(5, inl, zlib.compress(b"i" * 600), comp=1, ram=600)
    b.link(5, 256, "zi", inl)
    _t, out = scan(tmp_path, build(b, tmp_path))
    assert out["z"][1][:8192] == data + data
    assert out["zi"] == ("file", b"i" * 600)


def _lzo_extent(data: bytes, sector: int = 4096) -> bytes:
    from lzallright import LZOCompressor
    segs = []
    for i in range(0, len(data), sector):
        c = LZOCompressor().compress(data[i: i + sector])
        segs.append(struct.pack("<I", len(c)) + c)
    out = bytearray(4)
    for s in segs:
        room = sector - (len(out) % sector)
        if room < 4:
            out += bytes(room)
        out += s
    struct.pack_into("<I", out, 0, len(out))
    return bytes(out)


def test_btrfs_lzo_extent(tmp_path):
    pytest.importorskip("lzallright")
    b = BtrfsBuilder()
    data = bytes(range(251)) * 70  # 17570 bytes: five sectors
    ino = b.new_ino(5)
    b.add_inode(5, ino, stat.S_IFREG | 0o644, len(data))
    b.regular(5, ino, 0, _lzo_extent(data), comp=2, ram=len(data))
    b.link(5, 256, "l", ino)
    _t, out = scan(tmp_path, build(b, tmp_path))
    assert out["l"] == ("file", data)


def test_btrfs_zstd_extent(tmp_path):
    zstandard = pytest.importorskip("zstandard")
    b = BtrfsBuilder()
    data = (b"zstd data " * 700)[:6000]
    ino = b.new_ino(5)
    b.add_inode(5, ino, stat.S_IFREG | 0o644, len(data))
    b.regular(5, ino, 0, zstandard.ZstdCompressor().compress(data), comp=3, ram=len(data))
    b.link(5, 256, "zs", ino)
    _t, out = scan(tmp_path, build(b, tmp_path))
    assert out["zs"] == ("file", data)


def test_btrfs_zstd_without_the_module_is_reported(tmp_path, monkeypatch):
    zstandard = pytest.importorskip("zstandard")
    b = BtrfsBuilder()
    ino = b.new_ino(5)
    b.add_inode(5, ino, stat.S_IFREG | 0o644, 100)
    b.regular(5, ino, 0, zstandard.ZstdCompressor().compress(b"q" * 100), comp=3, ram=100)
    b.link(5, 256, "zs", ino)
    b.add_file(5, 256, "plain", BIG)
    img = build(b, tmp_path)
    monkeypatch.setattr(btrfs, "_zstd", None)
    import io
    from firmbom.extract.base import ExtractContext, BlobStore, Limits
    ctx = ExtractContext(BlobStore(tmp_path / "bs"), Limits(), tmp_path)
    m = btrfs.Btrfs()
    with open(img, "rb") as f:
        mt = m.probe(f, 0, IMG_SIZE)
    m.extract(img, 0, mt.length, ctx, mt)
    assert ctx.entries["zs"].kind == "other" and ctx.entries["zs"].meta["type"] == "unsupported-compression"
    assert ctx.entries["plain"].kind == "file"
    assert any("zstd" in w for w in ctx.warnings)


def test_btrfs_multi_device_is_reported(tmp_path):
    b = BtrfsBuilder(num_devices=2)
    populate(b)
    tree, out = scan(tmp_path, build(b, tmp_path))
    assert out == {"btrfs-volume": ("other", "btrfs-multi-device")}
    assert any("multi-device" in w for w in warns(tree))


def test_btrfs_raid0_chunk_with_one_stripe_is_read(tmp_path):
    # round 11: striped profiles are mapped (fs11_btrfsset); a one-stripe RAID0 chunk is a plain run of the device
    b = BtrfsBuilder(chunk_type=0x8 | 1)
    populate(b)
    tree, out = scan(tmp_path, build(b, tmp_path))
    assert any(v == ("file", b"firmbom\n") for v in out.values())


def test_btrfs_raid5_chunk_needs_its_devices(tmp_path):
    # a RAID5 chunk with a single stripe has no data column left (n - 1 parity): damaged, not guessed
    b = BtrfsBuilder(chunk_type=0x80 | 1)
    populate(b)
    tree, out = scan(tmp_path, build(b, tmp_path))
    assert not any(v == ("file", b"firmbom\n") for v in out.values())


def test_btrfs_after_a_prefix_is_carved(tmp_path):
    b = BtrfsBuilder()
    populate(b)
    img = tmp_path / "t.bin"
    img.write_bytes(b"\xAA" * 8192 + b.finish() + b"\x55" * 512)
    _t, out = scan(tmp_path, img)
    assert any(v == ("file", b"firmbom\n") for v in out.values())


# ------------------------------------------------------------------------------ hostile input

def test_btrfs_directory_cycle_terminates(tmp_path):
    b = BtrfsBuilder()
    d = b.mkdir(5, 256, "d")
    b.add_file(5, d, "f", b"x")
    b.link(5, d, "back", 256)  # d/back -> the root directory again
    tree, out = scan(tmp_path, build(b, tmp_path))
    assert out["d/f"] == ("file", b"x")
    assert any("loop" in w for w in warns(tree))


def test_btrfs_subvolume_cycle_terminates(tmp_path):
    b = BtrfsBuilder()
    sub = b.new_subvol(5, 256, "s")
    b.link(sub, 256, "again", sub, ltype=btrfs.ROOT_ITEM)
    b.link(sub, 256, "top", 5, ltype=btrfs.ROOT_ITEM)
    b.add_file(sub, 256, "f", b"x")
    tree, out = scan(tmp_path, build(b, tmp_path))
    assert out["s/f"] == ("file", b"x")
    assert any("reachable twice" in w for w in warns(tree))


def test_btrfs_extent_outside_the_image(tmp_path):
    b = BtrfsBuilder()
    b.add_file(5, 256, "ok", b"fine")
    ino = b.new_ino(5)
    b.add_inode(5, ino, stat.S_IFREG | 0o644, 8192)
    b.regular(5, ino, 0, b"", disk=L0 + (1 << 40), disk_len=4096, ram=4096, num=4096)
    b.link(5, 256, "bad", ino)
    tree, out = scan(tmp_path, build(b, tmp_path))
    assert out["ok"] == ("file", b"fine")
    assert out["bad"][0] == "file" and not any(out["bad"][1])
    assert any("bad" in w and "not mapped" in w for w in warns(tree))


def test_btrfs_huge_sizes(tmp_path):
    b = BtrfsBuilder()
    b.add_file(5, 256, "ok", b"fine")
    huge = b.new_ino(5)
    b.add_inode(5, huge, stat.S_IFREG | 0o644, 1 << 60)
    b.link(5, 256, "huge", huge)
    ino = b.new_ino(5)
    b.add_inode(5, ino, stat.S_IFREG | 0o644, 4096)
    b.regular(5, ino, 0, zlib.compress(b"z" * 100), comp=1, ram=1 << 40)  # ram_bytes far over btrfs's limit
    b.link(5, 256, "ram", ino)
    tree, out = scan(tmp_path, build(b, tmp_path))
    assert out["ok"] == ("file", b"fine")
    assert out["huge"] == ("other", "too-large")
    assert out["ram"][0] == "file"
    assert any("larger than btrfs allows" in w for w in warns(tree))


def test_btrfs_tree_block_with_a_wrong_address(tmp_path):
    b = BtrfsBuilder()
    populate(b)

    def smash(img):
        # corrupt the bytenr field of every tree block but the chunk tree's (that one must stay readable)
        chunk_root = struct.unpack_from("<Q", img, SB_OFF + 88)[0]
        for blk in range(L0, L0 + 0x40000, 4096):
            p = PHYS0 + (blk - L0)
            if struct.unpack_from("<Q", img, p + 48)[0] == blk and blk != chunk_root:
                struct.pack_into("<Q", img, p + 48, blk + 4096)

    b.mutate = smash
    tree, out = scan(tmp_path, build(b, tmp_path))
    assert "big" not in out  # nothing readable, nothing invented


def test_btrfs_node_pointing_at_itself(tmp_path):
    b = BtrfsBuilder()
    b.leaf_max = 3
    for i in range(10):
        b.add_file(5, 256, f"f{i}", b"x")

    def loop(img):
        # make every internal node's first pointer point back at itself
        for blk in range(L0, L0 + 0x40000, 4096):
            p = PHYS0 + (blk - L0)
            if struct.unpack_from("<Q", img, p + 48)[0] == blk and img[p + 100] > 0:
                struct.pack_into("<Q", img, p + 101 + 17, blk)

    b.mutate = loop
    tree, out = scan(tmp_path, build(b, tmp_path))  # terminates (the level check rejects the loop)
    assert "f9" not in out and warns(tree)


def test_btrfs_garbage_geometry_and_truncation(tmp_path):
    b = BtrfsBuilder()
    populate(b)
    raw = bytearray(b.finish())
    bad = bytearray(raw)
    struct.pack_into("<I", bad, SB_OFF + 148, 12345)  # node size not a power of two
    img = tmp_path / "bad.btrfs"
    img.write_bytes(bytes(bad))
    _t, out = scan(tmp_path / "a", img)
    assert "big" not in out
    cut = tmp_path / "cut.btrfs"
    cut.write_bytes(bytes(raw[: PHYS0 + 0x9000]))
    scan(tmp_path / "b", cut)  # must not raise


def test_btrfs_probe_rejects_non_btrfs(tmp_path):
    img = tmp_path / "x.bin"
    img.write_bytes(bytes(70000))
    with open(img, "rb") as f:
        assert btrfs.Btrfs().probe(f, 0, 70000) is None
