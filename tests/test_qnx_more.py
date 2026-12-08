"""QNX IFS and QNX6 paths test_qnx_erofs does not reach: IFS device/fifo/socket entries, the symlink target
fallback, LZO blocks, damaged compressed images, the probe's rejections; QNX6 indirect block trees, holes,
multi-block runs, device inodes, a superblock at offset 0 and damaged structures."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

import pytest

from firmbom.extract.base import Limits
from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import qnx

from test_qnx_erofs import IFS_ITEMS, QNX6_BASE, QNX6_ITEMS, QNX_BS, ifs_image, qnx6_image, root_info, scan


def _warns(tree) -> list[str]:
    return [w for n in tree.nodes for w in n.meta.get("warnings", [])]


def _scan_limits(tmp_path: Path, img: Path, limits: Limits):
    tree = Extractor(tmp_path / "wl", limits=limits).scan(img)
    prefix = img.name + "/"
    return tree, {n.path[len(prefix):]: n for n in tree.nodes if n.parent is not None and n.path.startswith(prefix)}


# ------------------------------------------------------------------------------------------------ IFS

def _ifs_entry(e: str, mode: int, ino: int, body: bytes) -> bytes:
    ln = 24 + len(body)
    pad = -ln % 4
    return struct.pack(e + "HHIIIII", ln + pad, 0, ino, mode, 0, 0, 0) + body + b"\0" * pad


def _plain_ifs(entries: bytes, e: str = "<", script_ino: int = 0) -> bytes:
    image = bytearray(96)
    image[0:7] = b"imagefs"
    image[7] = 1 if e == ">" else 0
    image += entries + b"\0\0"
    struct.pack_into(e + "III", image, 8, len(image), 0, 96)
    struct.pack_into(e + "I", image, 36, script_ino)
    return bytes(image)


def test_ifs_device_fifo_socket_unknown_and_symlink_fallback(tmp_path):
    e = "<"
    ents = (_ifs_entry(e, 0o20666, 2, struct.pack(e + "II", 0, 0x0503) + b"dev/ser1\0")
            + _ifs_entry(e, 0o60600, 3, struct.pack(e + "II", 0, 0x0801) + b"dev/hd0\0")
            + _ifs_entry(e, 0o10600, 4, b"dev/pipe\0")
            + _ifs_entry(e, 0o140600, 5, b"dev/sock\0")
            + _ifs_entry(e, 0o070600, 6, b"dev/odd\0")
            # sym_off 0: the target is read from after the path instead
            + _ifs_entry(e, 0o120777, 7, struct.pack(e + "HH", 0, 0) + b"bin/sh\0ksh\0"))
    img = tmp_path / "dev.ifs"
    img.write_bytes(_plain_ifs(ents, e, script_ino=2))  # the script inode is a device, not a file
    tree, out = scan(tmp_path, img)
    assert out["dev/ser1"] == ("other", "device") and out["dev/hd0"] == ("other", "device")
    assert out["dev/pipe"] == ("other", "fifo") and out["dev/sock"] == ("other", "socket")
    assert out["dev/odd"] == ("other", "unknown")
    assert out["bin/sh"] == ("symlink", "ksh")
    assert ".script" not in out and "script_path" not in root_info(tree)
    assert any("boot script inode 2" in w for w in _warns(tree))


def test_ifs_short_entry_is_skipped_and_the_rest_read(tmp_path):
    e = "<"
    short = struct.pack(e + "HH", 24, 0) + struct.pack(e + "III", 9, 0o100644, 0) + b"\0" * 8  # a file with no body
    good = _ifs_entry(e, 0o40755, 3, b"etc\0")
    img = tmp_path / "short.ifs"
    img.write_bytes(_plain_ifs(short + good, e))
    tree, out = scan(tmp_path, img)
    assert out["etc"] == ("dir", None)
    assert any("skipped imagefs entry" in w for w in _warns(tree))


def test_ifs_file_over_the_size_limit_and_past_the_image(tmp_path):
    raw = ifs_image(IFS_ITEMS, startup=False)
    img = tmp_path / "lim.ifs"
    img.write_bytes(raw)
    tree, nodes = _scan_limits(tmp_path, img, Limits(max_file_bytes=100))
    assert nodes["bin/sh"].kind != "file" and nodes["bin/sh"].meta.get("type") == "too-large"
    assert nodes["etc/motd"].kind == "file"
    # a file entry whose data lies past the image end
    bad = bytearray(raw)
    at = bad.find(b"etc/motd\0") - 8
    struct.pack_into("<I", bad, at, len(raw) - 4)
    img2 = tmp_path / "past.ifs"
    img2.write_bytes(bytes(bad))
    tree, out = scan(tmp_path, img2)
    assert out["etc/motd"] == ("other", "truncated")
    assert out["bin/sh"][0] == "file"


def _with_blocks(raw_startup_plain: bytes, blocks: bytes, comp_flag: int) -> bytes:
    """Replace the plain image after a 512-byte startup region with ``blocks``, compression flags ``comp_flag``."""
    head = bytearray(raw_startup_plain[:512])
    head[6] = (head[6] & ~0x1C) | comp_flag
    return bytes(head) + blocks


def _plain_with_startup() -> tuple[bytes, bytes]:
    raw = ifs_image(IFS_ITEMS, startup=True)
    return raw, raw[512:]


def test_ifs_lzo_compressed(tmp_path):
    from lzallright import LZOCompressor
    raw, body = _plain_with_startup()
    blocks = b"".join(struct.pack(">H", len(c)) + c
                      for c in (LZOCompressor().compress(body[i:i + 700]) for i in range(0, len(body), 700)))
    img = tmp_path / "lzo.ifs"
    img.write_bytes(_with_blocks(raw, blocks + b"\0\0", 0x08))
    tree, out = scan(tmp_path, img)
    assert out["etc/motd"] == ("file", b"welcome to QNX\n")
    assert root_info(tree)["compression"] == "lzo"


def test_ifs_lzo_garbage_block_keeps_startup(tmp_path):
    raw, _ = _plain_with_startup()
    img = tmp_path / "lzobad.ifs"
    img.write_bytes(_with_blocks(raw, struct.pack(">H", 40) + bytes(range(40)) + b"\0\0", 0x08))
    tree, out = scan(tmp_path, img)
    assert "startup.bin" in out and "etc/motd" not in out
    assert any("did not decode" in w for w in _warns(tree))


@pytest.mark.parametrize("case", ["no-terminator", "truncated-block", "zlib-cut", "decodes-to-nothing"])
def test_ifs_damaged_zlib_images(tmp_path, case):
    raw, body = _plain_with_startup()
    whole = zlib.compress(body)
    blocks = {
        "no-terminator": struct.pack(">H", len(whole)) + whole,
        "truncated-block": struct.pack(">H", len(whole) + 500) + whole,
        "zlib-cut": struct.pack(">H", len(whole) - 6) + whole[:-6] + b"\0\0",
        "decodes-to-nothing": b"\0\0" + bytes(16),  # padded: the probe wants 8 bytes past the startup code
    }[case]
    img = tmp_path / f"{case}.ifs"
    img.write_bytes(_with_blocks(raw, blocks, 0x04))
    tree, out = scan(tmp_path, img)
    assert "startup.bin" in out
    warn = {"no-terminator": "without a terminator", "truncated-block": "truncated compressed imagefs block",
            "zlib-cut": "did not decode", "decodes-to-nothing": "decoded to no data"}[case]
    assert any(warn in w for w in _warns(tree)), _warns(tree)
    if case == "no-terminator":
        assert out["etc/motd"] == ("file", b"welcome to QNX\n")  # everything before the missing terminator


def test_ifs_zlib_block_bomb_is_refused():
    with pytest.raises(ValueError):
        qnx._inflate_block(zlib.compress(bytes(qnx.MAX_BLOCK_OUT + 1)))


def test_ifs_decompressed_image_over_the_budget(tmp_path):
    raw, body = _plain_with_startup()
    blocks = struct.pack(">H", len(c := zlib.compress(body))) + c + b"\0\0"
    img = tmp_path / "budget.ifs"
    img.write_bytes(_with_blocks(raw, blocks, 0x04))
    tree, nodes = _scan_limits(tmp_path, img, Limits(max_container_bytes=len(body) - 1))
    assert "etc/motd" not in nodes


def test_ifs_probe_rejections():
    h = qnx.QnxIfs()
    raw = bytearray(ifs_image(IFS_ITEMS, startup=True))

    def probe(b: bytes):
        import io
        return h.probe(io.BytesIO(b), 0, len(b))

    assert probe(bytes(raw))
    bad = bytearray(raw)
    bad[6] = 0x10  # unknown compression
    assert probe(bytes(bad)) is None
    bad = bytearray(raw)
    bad[512:519] = b"garbage"  # uncompressed, but no imagefs after the startup code
    assert probe(bytes(bad)) is None
    plain = bytearray(ifs_image(IFS_ITEMS, startup=False))
    assert probe(bytes(plain))
    assert probe(bytes(plain[:100])) is None  # directory offset inside, but the image is cut
    bad = bytearray(plain)
    struct.pack_into("<H", bad, 96, 4)  # first entry too small
    assert probe(bytes(bad)) is None
    short_dir = bytes(plain[:96]) + b"\x18\0"  # entry header cut off
    bad = bytearray(short_dir)
    struct.pack_into("<I", bad, 8, len(bad))
    assert probe(bytes(bad)) is None


def test_ifs_unknown_compression_extracts_startup_only(tmp_path):
    """The probe refuses unknown compression flags; extract still handles a match made without it."""
    raw = bytearray(ifs_image(IFS_ITEMS, startup=True))
    raw[6] = 0x10
    src = tmp_path / "unk.ifs"
    src.write_bytes(bytes(raw))
    calls: list[str] = []

    class Ctx:  # the two ExtractContext methods this path uses
        meta: dict = {}

        def add_file(self, rel, data, **kw):
            calls.append(rel)

        def warn(self, msg):
            calls.append("warn:" + msg)

    h = qnx.QnxIfs()
    h.extract(src, 0, None, Ctx(), h.match(0, None, startup=True))
    assert calls[0] == "startup.bin" and "unknown imagefs compression" in calls[1] and len(calls) == 2


# ----------------------------------------------------------------------------------------------- QNX6

E = "<"


def _inode_at(img: bytes, n: int) -> int:
    """Byte offset of inode ``n``'s record (the test images keep the inode file in direct blocks)."""
    ptrs = struct.unpack_from(E + "16I", img, 0x2000 + 72 + 8)
    blk = ptrs[(n - 1) * 128 // QNX_BS]
    return QNX6_BASE + blk * QNX_BS + (n - 1) * 128 % QNX_BS


def _set_mode(img: bytearray, n: int, mode: int) -> None:
    struct.pack_into(E + "H", img, _inode_at(img, n) + 32, mode)


def _make_indirect(img: bytearray, n: int, free_blk: int, holes: tuple[int, ...] = ()) -> None:
    """Move inode n's direct pointers into one indirect block (tree level 1); pointers listed in ``holes``
    become 0xffffffff."""
    at = _inode_at(img, n)
    ptrs = list(struct.unpack_from(E + "16I", img, at + 36))
    for h in holes:
        ptrs[h] = 0xFFFFFFFF
    ind = struct.pack(E + "16I", *ptrs) + b"\xff" * (QNX_BS - 64)
    o = QNX6_BASE + free_blk * QNX_BS
    img[o:o + QNX_BS] = ind
    struct.pack_into(E + "16I", img, at + 36, free_blk, *([0xFFFFFFFF] * 15))
    img[at + 100] = 1


BIG = bytes(range(256)) * 9  # 2304 bytes: five 512-byte blocks, allocated contiguously


def _items_with_big():
    return QNX6_ITEMS + [("bin/big", "file", BIG)]  # inode 8


def test_qnx6_multi_block_file_and_indirect_tree(tmp_path):
    raw = bytearray(qnx6_image(_items_with_big()))
    _make_indirect(raw, 8, 150)
    _make_indirect(raw, 5, 151)  # bin/sh: a one-block file through an indirect block
    img = tmp_path / "ind.img"
    img.write_bytes(bytes(raw))
    tree, out = scan(tmp_path, img)
    assert out["bin/big"] == ("file", BIG)
    assert out["bin/sh"] == ("file", b"sh-binary\n" * 20)
    assert tree.stats.errors == []


def test_qnx6_holes_read_as_zeros(tmp_path):
    raw = bytearray(qnx6_image(_items_with_big()))
    _make_indirect(raw, 8, 150, holes=(1, 3))
    img = tmp_path / "holes.img"
    img.write_bytes(bytes(raw))
    _, out = scan(tmp_path, img)
    want = bytearray(BIG)
    want[512:1024] = bytes(512)
    want[1536:2048] = bytes(512)
    assert out["bin/big"] == ("file", bytes(want))
    # a hole at the top of a level-1 tree
    raw2 = bytearray(qnx6_image(_items_with_big()))
    _make_indirect(raw2, 8, 150)
    struct.pack_into(E + "I", raw2, _inode_at(raw2, 8) + 36, 0xFFFFFFFF)
    img2 = tmp_path / "tophole.img"
    img2.write_bytes(bytes(raw2))
    _, out2 = scan(tmp_path, img2)
    assert out2["bin/big"] == ("file", bytes(len(BIG)))


def test_qnx6_devices_fifos_and_odd_names(tmp_path):
    raw = bytearray(qnx6_image(QNX6_ITEMS + [("bin/dot", "file", "x")]))  # inode 8
    _set_mode(raw, 3, 0o20666)  # etc/motd -> character device
    _set_mode(raw, 5, 0o10644)  # bin/sh -> fifo
    # rename bin/dot to ".." and add an empty (inode 0) entry: both are skipped
    at = bytes(raw).find(b"\x03dot")
    raw[at + 1:at + 4] = b"..\0"
    raw[at] = 2
    img = tmp_path / "dev.img"
    img.write_bytes(bytes(raw))
    tree, out = scan(tmp_path, img)
    assert out["etc/motd"] == ("other", "device")
    assert out["bin/sh"] == ("other", "fifo")
    assert "bin/.." not in out and not any(k.endswith("/..") for k in out)


def test_qnx6_superblock_at_offset_zero(tmp_path):
    raw = qnx6_image(QNX6_ITEMS)
    # move the superblock to 0: data blocks then start at 0x1000
    moved = raw[0x2000:0x2000 + 512] + bytes(0x1000 - 512) + raw[QNX6_BASE:]
    img = tmp_path / "sb0.img"
    img.write_bytes(moved)
    tree, out = scan(tmp_path, img)
    assert out["etc/motd"] == ("file", b"welcome to QNX6\n")
    assert root_info(tree)["superblock_offset"] == 0


@pytest.mark.parametrize("damage", ["file-past-end", "symlink-past-end", "dir-past-end", "bad-long-name",
                                    "inode-out-of-range", "dir-too-large"])
def test_qnx6_damaged_entries_warn_and_continue(tmp_path, damage):
    raw = bytearray(qnx6_image(QNX6_ITEMS))
    far = 0x00FFFFFF  # a block number past the image
    if damage == "file-past-end":
        struct.pack_into(E + "I", raw, _inode_at(raw, 3) + 36, far)
    elif damage == "symlink-past-end":
        struct.pack_into(E + "I", raw, _inode_at(raw, 6) + 36, far)
    elif damage == "dir-past-end":
        struct.pack_into(E + "I", raw, _inode_at(raw, 2) + 36, far)
    elif damage == "bad-long-name":
        lf = struct.unpack_from(E + "I", raw, 0x2000 + 72 + 160 + 8)[0]
        struct.pack_into(E + "H", raw, QNX6_BASE + lf * QNX_BS, 0)
    elif damage == "inode-out-of-range":
        at = bytes(raw).find(b"\x04motd")
        struct.pack_into(E + "I", raw, at - 4, 999)
    else:
        struct.pack_into(E + "Q", raw, _inode_at(raw, 2), qnx.MAX_DIR_BYTES + 1)
    img = tmp_path / f"{damage}.img"
    img.write_bytes(bytes(raw))
    tree, out = scan(tmp_path, img)
    assert tree.stats.errors == []
    assert out["bin/sh"] == ("file", b"sh-binary\n" * 20)  # the rest of the tree is still read
    expect = {
        "file-past-end": ("etc/motd", ("other", "truncated")),
        "symlink-past-end": ("bin/ksh", ("other", "truncated")),
        "dir-past-end": ("etc/motd", None),
        "bad-long-name": ("bin/a-file-name-longer-than-27-bytes.txt", None),
        "inode-out-of-range": ("etc/motd", None),
        "dir-too-large": ("etc/motd", None),
    }[damage]
    assert out.get(expect[0]) == expect[1]
    assert _warns(tree)


def test_qnx6_too_deep_nesting(tmp_path, monkeypatch):
    monkeypatch.setattr(qnx, "MAX_TREE_DEPTH", 1)
    raw = qnx6_image([("a", "dir", None), ("a/b", "dir", None), ("a/b/c", "file", "deep")])
    img = tmp_path / "deep.img"
    img.write_bytes(raw)
    # in-process: the patched limit does not reach the isolated worker process
    tree = Extractor(tmp_path / "w", isolate=False).scan(img)
    out = {n.path[len(img.name) + 1:]: n for n in tree.nodes if n.parent is not None}
    assert "a" in out and "a/b/c" not in out
    assert any("nesting too deep" in w for w in _warns(tree))


@pytest.mark.parametrize("damage", ["block-size", "tree-depth", "root-not-dir"])
def test_qnx6_bad_superblock_or_root_not_matched(tmp_path, damage):
    raw = bytearray(qnx6_image(QNX6_ITEMS))
    if damage == "block-size":
        struct.pack_into(E + "I", raw, 0x2000 + 48, 1000)
    elif damage == "tree-depth":
        raw[0x2000 + 72 + 72] = 9
    else:
        _set_mode(raw, 1, 0o100644)
    import io
    assert qnx.Qnx6().probe(io.BytesIO(bytes(raw)), 0, len(raw)) is None
    img = tmp_path / f"{damage}.img"
    img.write_bytes(bytes(raw))
    _, out = scan(tmp_path, img)
    assert "etc/motd" not in out


def test_qnx6_extract_without_superblock_is_not_this_format(tmp_path):
    from firmbom.extract.base import NotThisFormat
    src = tmp_path / "none.img"
    src.write_bytes(bytes(0x4000))
    h = qnx.Qnx6()
    with pytest.raises(NotThisFormat):
        h.extract(src, 0, None, None, h.match(0, None, sb_rel=0x2000))
    raw = bytearray(qnx6_image(QNX6_ITEMS))
    struct.pack_into(E + "I", raw, 0x2000 + 48, 3)
    src.write_bytes(bytes(raw))
    with pytest.raises(NotThisFormat):
        h.extract(src, 0, None, None, h.match(0, None, sb_rel=0x2000))
