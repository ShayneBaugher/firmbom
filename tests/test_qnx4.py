"""QNX4 filesystem handler: images built in Python (no QNX tools exist here), including multi-extent files, long-name
link entries, and hostile structures (directory loops, extent chains that loop, extents past the image)."""

from __future__ import annotations

import stat
import struct
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import qnx4

BS = 512


def entry(name: bytes, size: int, first: tuple[int, int], mode: int, *, xblk: int = 0, nxtnt: int = 1,
          status: int = 1, mtime: int = 1_000_000) -> bytes:
    e = bytearray(64)
    e[: len(name)] = name
    struct.pack_into("<I", e, 16, size)
    struct.pack_into("<II", e, 20, *first)
    struct.pack_into("<I", e, 28, xblk)
    struct.pack_into("<I", e, 36, mtime)
    struct.pack_into("<HH", e, 48, nxtnt, mode)
    e[63] = status
    return bytes(e)


def link_entry(name: bytes, blk: int, ndx: int) -> bytes:
    e = bytearray(64)
    e[: len(name)] = name
    struct.pack_into("<I", e, 48, blk)
    e[52] = ndx
    e[63] = 0x08
    return bytes(e)


class Img:
    def __init__(self):
        self.blocks: list[bytes] = [bytes(BS)] * 2  # block 0 boot, block 1 superblock (filled by finish)

    def alloc(self, data: bytes) -> tuple[int, int]:
        """Append data in whole blocks; returns (1-based start block, block count)."""
        n = -(-max(len(data), 1) // BS)
        start = len(self.blocks) + 1
        padded = data.ljust(n * BS, b"\0")
        for i in range(n):
            self.blocks.append(padded[i * BS:(i + 1) * BS])
        return start, n

    def finish(self, root_entries: bytes) -> bytes:
        first = self.alloc(root_entries)
        sb = entry(b"/", len(root_entries), first, stat.S_IFDIR | 0o755)
        sb += entry(b"/.inodes", 0, (0, 0), stat.S_IFREG | 0o600) + bytes(128)
        self.blocks[1] = sb.ljust(BS, b"\0")
        return b"".join(self.blocks)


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


BIG = bytes(range(256)) * 12  # 3072 bytes


def make(extra_root: bytes = b"") -> bytes:
    im = Img()
    sub_first = im.alloc(entry(b"inner.txt", 5, im.alloc(b"inner"), stat.S_IFREG | 0o644))
    f1 = im.alloc(b"hello qnx4\n")
    # BIG in three extents: the first in the inode, two in an extent block
    chunks = [BIG[i: i + BS] for i in range(0, len(BIG), BS)]  # 6 blocks
    e1 = im.alloc(b"".join(chunks[:2]))
    e2 = im.alloc(b"".join(chunks[2:5]))
    e3 = im.alloc(b"".join(chunks[5:]))
    xb = bytearray(BS)
    struct.pack_into("<I", xb, 0, 0)
    xb[8] = 2
    struct.pack_into("<II", xb, 16, *e2)
    struct.pack_into("<II", xb, 24, *e3)
    xb[496:504] = qnx4.XBLK_SIG
    xblk, _ = im.alloc(bytes(xb))
    longname = b"a-rather-long-file-name-over-sixteen.txt"
    real = im.alloc(b"payload of the long name")
    inode_blk = im.alloc(bytes(64 * 2) + entry(b"short", 24, real, stat.S_IFREG | 0o644))
    tgt = im.alloc(b"hello.txt")
    ents = (entry(b"hello.txt", 11, f1, stat.S_IFREG | 0o644)
            + entry(b"big", len(BIG), e1, stat.S_IFREG | 0o644, xblk=xblk, nxtnt=3)
            + entry(b"sub", 64, sub_first, stat.S_IFDIR | 0o755)
            + link_entry(longname, inode_blk[0] + 0, 2)
            + entry(b"sym", 9, tgt, stat.S_IFLNK | 0o777)
            + entry(b".inodes", 0, (0, 0), stat.S_IFREG) + entry(b"tty", 0, (0, 0), stat.S_IFCHR | 0o600)
            + extra_root)
    return im.finish(ents)


def test_qnx4_roundtrip(tmp_path):
    img = tmp_path / "t.qnx4"
    img.write_bytes(make())
    tree, out = scan(tmp_path, img)
    assert out["hello.txt"] == ("file", b"hello qnx4\n")
    assert out["big"] == ("file", BIG)
    assert out["sub"] == ("dir", None) and out["sub/inner.txt"] == ("file", b"inner")
    assert out["a-rather-long-file-name-over-sixteen.txt"] == ("file", b"payload of the long name")
    assert out["sym"] == ("symlink", "hello.txt")
    assert out["tty"] == ("other", "device")
    assert ".inodes" not in out
    root = next(n for n in tree.nodes if n.parent is None)
    assert root.fmt == "qnx4"
    assert not warns(tree)


def test_qnx4_in_a_larger_image_at_offset_zero_only(tmp_path):
    img = tmp_path / "t.qnx4"
    img.write_bytes(make() + bytes(10000))
    _t, out = scan(tmp_path, img)
    assert out["big"] == ("file", BIG)


def test_qnx4_directory_loop(tmp_path):
    im2 = Img()
    f_data = im2.alloc(b"x")
    root_first = (len(im2.blocks) + 1, 1)
    ents = entry(b"loop", 128, root_first, stat.S_IFDIR | 0o755) + entry(b"f", 1, f_data, stat.S_IFREG | 0o644)
    img = tmp_path / "t.qnx4"
    img.write_bytes(im2.finish(ents))
    tree, out = scan(tmp_path, img)
    assert out["f"] == ("file", b"x")
    assert any("loop" in w for w in warns(tree))


def test_qnx4_extent_chain_loop_and_bad_signature(tmp_path):
    im = Img()
    e1 = im.alloc(b"A" * BS)
    xb = bytearray(BS)
    xb[8] = 1
    struct.pack_into("<II", xb, 16, *e1)
    xb[496:504] = qnx4.XBLK_SIG
    xblk = len(im.blocks) + 1
    struct.pack_into("<I", xb, 0, xblk)  # next pointer: itself
    im.alloc(bytes(xb))
    bad = im.alloc(b"B" * BS)
    ents = (entry(b"loop", 4 * BS, e1, stat.S_IFREG | 0o644, xblk=xblk, nxtnt=100)
            + entry(b"sig", 2 * BS, bad, stat.S_IFREG | 0o644, xblk=bad[0], nxtnt=2)
            + entry(b"ok", 2, im.alloc(b"ok"), stat.S_IFREG | 0o644))
    img = tmp_path / "t.qnx4"
    img.write_bytes(im.finish(ents))
    tree, out = scan(tmp_path, img)
    assert out["ok"] == ("file", b"ok")
    assert any("loops" in w for w in warns(tree)) and any("signature" in w for w in warns(tree))


def test_qnx4_extent_past_the_image_and_huge_size(tmp_path):
    im = Img()
    ents = (entry(b"far", 4 * BS, (10_000_000, 4), stat.S_IFREG | 0o644)
            + entry(b"huge", 1 << 31, (3, 1 << 30), stat.S_IFREG | 0o644)
            + entry(b"ok", 2, im.alloc(b"ok"), stat.S_IFREG | 0o644))
    img = tmp_path / "t.qnx4"
    img.write_bytes(im.finish(ents))
    tree, out = scan(tmp_path, img)
    assert out["ok"] == ("file", b"ok")
    assert out["far"][0] == "file" and not any(out["far"][1])
    assert any("far" in w for w in warns(tree))


def test_qnx4_rejects_other_data(tmp_path):
    with open(tmp_path / "x", "wb") as f:
        f.write(bytes(4096))
    with open(tmp_path / "x", "rb") as f:
        assert qnx4.Qnx4().probe(f, 0, 4096) is None
