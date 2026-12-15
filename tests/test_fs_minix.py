"""Minix v1 / v2 / v3: images made by mkfs.minix (util-linux 2.39) and populated by the Linux 6.8 minix driver (a tar
extracted in a QEMU guest, see tests/fixtures/fs2/README.md); every entry is compared with a manifest of the source
tree. Plus hostile variants."""

from __future__ import annotations

import random
import struct

from firmbom.extract.handlers import fs_minix
from test_fs_sparse import SparseImage, compare, direct, load_xz, manifest

NAMES = ("v1-n14", "v2-n30", "v3-n60")


def run(tmp_path, monkeypatch, img):
    return direct(tmp_path, fs_minix.Minix(), img, monkeypatch, fs_minix)


def test_minix_images_match_the_source_tree(tmp_path, monkeypatch):
    want = manifest("minix")
    assert len(want) > 100
    for name in NAMES:
        ctx, got = run(tmp_path / name, monkeypatch, load_xz(f"minix-{name}"))
        assert compare(got, want) == [], name
        assert ctx.meta["minix_version"] == int(name[1]) and not ctx.warnings, name


def test_minix_truncated_image_is_reported(tmp_path, monkeypatch):
    img = load_xz("minix-v2-n30")
    ctx, got = run(tmp_path, monkeypatch, img.copy(300 << 10))
    assert any("shorter" in w for w in ctx.warnings) and "README.txt" in got


def test_minix_random_data_is_not_minix():
    rnd = random.Random(3)
    data = bytes(rnd.getrandbits(8) for _ in range(40000))
    img = SparseImage(len(data))
    img.patch(0, data)
    assert fs_minix.Minix().probe(img, 0, len(data)) is None
    img = SparseImage(8192)
    img.patch(1024 + 16, struct.pack("<H", 0x137F))  # bare magic, nothing else valid
    assert fs_minix.Minix().probe(img, 0, 8192) is None


def test_minix_big_endian_is_named_not_read(tmp_path, monkeypatch):
    img = load_xz("minix-v1-n14")
    img.seek(1024)
    sb = bytearray(img.read(32))
    swapped = bytearray(sb)
    for i in list(range(0, 12, 2)) + [16, 18]:  # the u16 fields and the magic and state
        swapped[i:i + 2] = sb[i:i + 2][::-1]
    swapped[12:16] = sb[12:16][::-1]  # s_max_size
    img.patch(1024, bytes(swapped))
    ctx, got = run(tmp_path, monkeypatch, img)
    assert got == {"minix-volume": ("other", "")}
    assert any("big-endian" in w for w in ctx.warnings)


def _inode_pos(fs, n):
    return fs.sb["itab"] * fs.bs + (n - 1) * fs.isz


def test_minix_absurd_size_and_directory_loop(tmp_path, monkeypatch):
    img = load_xz("minix-v1-n14")
    fs = fs_minix._Minix(img, 0, img.size)
    ents = dict(fs.entries(fs.inode(1)))
    img.patch(_inode_pos(fs, ents[b"README.txt"]) + 4, struct.pack("<I", 0xF0000000))
    adir = fs.inode(ents[b"a"])
    block = adir["zones"][0]
    # entries of "a": ".", "..", "b": make "b" name the root directory
    img.patch(block * fs.bs + 2 * fs.entsz, struct.pack("<H", 1))
    ctx, got = run(tmp_path, monkeypatch, img)
    assert got["README.txt"][0] == "other" and got["etc/acme.conf"][0] == "file"
    assert any("loop" in w for w in ctx.warnings)


def test_minix_indirect_pointer_past_the_end(tmp_path, monkeypatch):
    img = load_xz("minix-v1-n14")
    fs = fs_minix._Minix(img, 0, img.size)
    ents = dict(fs.entries(fs.inode(1)))
    data = dict(fs.entries(fs.inode(ents[b"data"])))
    pos = _inode_pos(fs, data[b"big.bin"]) + 14 + 2 * 7  # the indirect zone pointer
    img.patch(pos, struct.pack("<H", 60000))
    ctx, got = run(tmp_path, monkeypatch, img)
    assert any("data/big.bin" in w for w in ctx.warnings) and got["README.txt"][0] == "file"
