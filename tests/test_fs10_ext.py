"""ext4 inline-data directories/files and bigalloc volumes (handlers/fs_a.py, fs10_extinline.py).
Fixtures: fixtures/fs10/README.md. The expected hashes come from the kernel's mount, not from firmbom."""

from __future__ import annotations

import hashlib
import json
import lzma
import struct
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import fs10_extinline

FIX = Path(__file__).parent / "fixtures" / "fs10"
WANT = json.loads((FIX / "ext4_expect.json").read_text())


def _img(name: str) -> bytes:
    return lzma.decompress((FIX / f"{name}.img.xz").read_bytes())


def _scan(tmp_path: Path, name: str, data: bytes | None = None):
    p = tmp_path / f"{name}.img"
    p.write_bytes(_img(name) if data is None else data)
    return Extractor(tmp_path / "w").scan(p), f"{name}.img/"


@pytest.mark.parametrize("name", ["ext4_inline", "ext4_inline_1k", "ext4_bigalloc", "ext4_bigalloc_inline"])
def test_volume_equals_the_kernels_view(tmp_path, name):
    tree, pre = _scan(tmp_path, name)
    got = {n.path[len(pre):]: n for n in tree.nodes if n.path.startswith(pre)}
    for rel, want in WANT[name].items():
        n = got[rel]
        if want[0] == "file":
            assert hashlib.sha256(tree.blob_path(n).read_bytes()).hexdigest() == want[1], rel
        elif want[0] == "link":
            assert n.kind == "symlink" and n.link_target == want[1], rel
        else:
            assert n.kind == "dir", rel


def test_bigalloc_with_1k_blocks_is_named_closed(tmp_path):
    tree, _ = _scan(tmp_path, "ext4_bigalloc_1k")
    warns = " ".join(str(w) for n in tree.nodes for w in n.meta.get("warnings", []))
    assert "bigalloc" in warns and "not read" in warns


def _inode(size: int, iblock: bytes, ea: bytes | None = None, mode: int = 0x41ED) -> bytes:
    raw = bytearray(256)
    struct.pack_into("<HH I", raw, 0, mode, 0, size)
    struct.pack_into("<I", raw, 32, fs10_extinline.INLINE_DATA_FL)
    raw[40:100] = iblock.ljust(60, b"\0")
    struct.pack_into("<H", raw, 128, 32)
    if ea is not None:
        struct.pack_into("<I", raw, 160, fs10_extinline.XATTR_MAGIC)
        # one entry: name_len 4, index 7, value offset, no EA inode, value size, hash
        voff = 0x40
        struct.pack_into("<BBHIII", raw, 164, 4, 7, voff, 0, len(ea), 0)
        raw[180:184] = b"data"
        raw[164 + voff: 164 + voff + len(ea)] = ea
    return bytes(raw)


def _ent(ino: int, name: bytes, rec: int) -> bytes:
    return (struct.pack("<IHBB", ino, rec, len(name), 1) + name).ljust(rec, b"\0")


def test_inline_directory_parser_reads_iblock_and_system_data():
    iblock = struct.pack("<I", 2) + _ent(12, b"a", 12) + _ent(13, b"bb", 44)
    ea = _ent(14, b"cc", 16) + _ent(15, b"d", 12)
    got = fs10_extinline.dir_entries(_inode(60 + len(ea), iblock, ea))
    assert got == [(b"a", 12), (b"bb", 13), (b"cc", 14), (b"d", 15)]


@pytest.mark.parametrize("mut", ["size", "recsplit", "eaptr"])
def test_inline_directory_damage_raises_inline_error_only(mut):
    iblock = struct.pack("<I", 2) + _ent(12, b"a", 12) + _ent(13, b"bb", 44)
    ea = _ent(14, b"cc", 16)
    raw = bytearray(_inode(60 + len(ea), iblock, ea))
    if mut == "size":
        struct.pack_into("<I", raw, 4, 60 + len(ea) + 50)
    elif mut == "recsplit":
        struct.pack_into("<H", raw, 40 + 4 + 4, 3)
    else:
        struct.pack_into("<I", raw, 164 + 8, 1)  # value in an EA inode
    with pytest.raises(fs10_extinline.InlineError):
        fs10_extinline.dir_entries(bytes(raw))


def test_inline_file_data_and_hostile_sizes():
    data = bytes(range(90))
    assert fs10_extinline.file_data(_inode(90, data[:60], data[60:], mode=0x81A4)) == (data, False)
    assert fs10_extinline.file_data(_inode(30, data[:30], None, mode=0x81A4)) == (data[:30], False)
    # a size larger than the stored bytes is a sparse tail (mke2fs -d of an all-zero file): zeros, flagged
    got, padded = fs10_extinline.file_data(_inode(500, data[:60], data[60:], mode=0x81A4))
    assert padded and got == data + bytes(410)
    with pytest.raises(fs10_extinline.InlineError):
        fs10_extinline.file_data(_inode(1 << 30, data[:60], data[60:], mode=0x81A4))


def test_damaged_inline_volume_does_not_raise(tmp_path):
    b = bytearray(_img("ext4_inline"))
    for p in range(0, len(b), 4096 * 3):
        b[p + 700] ^= 0xFF
    tree, _ = _scan(tmp_path, "ext4_inline", bytes(b))
    assert tree.nodes


def test_ext3_block_mapped_journal_is_replayed(tmp_path):
    want = json.loads((FIX / "ext3_unclean_expect.json").read_text())["unc3s"]
    tree, pre = _scan(tmp_path, "unc3s")
    got = {n.path[len(pre):]: n for n in tree.nodes if n.path.startswith(pre)}
    for rel, w in want.items():
        if w[0] == "file":
            assert hashlib.sha256(tree.blob_path(got[rel]).read_bytes()).hexdigest() == w[1], rel
    warns = " ".join(str(x) for n in tree.nodes for x in n.meta.get("warnings", []))
    assert "replayed" in warns and "magic is wrong" not in warns


def test_damaged_size_field_does_not_zero_fill_for_minutes(tmp_path):
    import time
    data = lzma.decompress((FIX / "ext3_hugesize.img.xz").read_bytes())
    t0 = time.time()
    tree, _ = _scan(tmp_path, "ext3_hugesize", data)
    assert time.time() - t0 < 60
    warns = " ".join(str(w) for n in tree.nodes for w in n.meta.get("warnings", []))
    assert "implausible" in warns
    assert any(n.path.endswith("/d/f12.txt") and n.kind == "other" for n in tree.nodes)
