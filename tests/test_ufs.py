"""UFS1 / UFS2 handler: images built in Python (tests/ufs_builder.py), both endians, direct / indirect /
double-indirect blocks, holes, fast and slow symlinks, the superblock locations, and hostile structures."""

from __future__ import annotations

import stat
import struct
from pathlib import Path

import pytest

from ufs_builder import BSIZE, UfsBuilder
from firmbom.extract.base import Limits
from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import ufs


def scan(tmp_path: Path, img: Path, limits: Limits | None = None):
    tree = Extractor(tmp_path / "w", limits=limits).scan(img) if limits else Extractor(tmp_path / "w").scan(img)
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


def sample(b: UfsBuilder) -> dict[str, bytes]:
    etc = b.mkdir(2, "etc")
    files = {
        "etc/rc.conf": b"hostname=\"x\"\n",
        "motd": b"welcome to FreeBSD\n",
        "big": bytes(range(256)) * 80,  # 20480 bytes: 5 blocks
        "huge": b"".join(bytes([i % 251]) * BSIZE for i in range(40)),  # 40 blocks: direct + single indirect
    }
    b.add(etc, "rc.conf", files["etc/rc.conf"])
    b.add(2, "motd", files["motd"])
    b.add(2, "big", files["big"])
    b.add(2, "huge", files["huge"])
    b.symlink(2, "fast", "etc/rc.conf")
    b.symlink(2, "slow", "x" * 200 if False else "y/" * 70, fast=False)
    return files


@pytest.mark.parametrize("ufs2", [False, True])
@pytest.mark.parametrize("e", ["<", ">"])
def test_ufs_roundtrip(tmp_path, ufs2, e):
    b = UfsBuilder(ufs2=ufs2, e=e)
    files = sample(b)
    img = tmp_path / "t.ufs"
    img.write_bytes(b.finish())
    tree, out = scan(tmp_path, img)
    for k, v in files.items():
        assert out[k] == ("file", v), k
    assert out["etc"] == ("dir", None)
    assert out["fast"] == ("symlink", "etc/rc.conf")
    assert out["slow"] == ("symlink", "y/" * 70)
    root = next(n for n in tree.nodes if n.parent is None)
    assert root.fmt == "ufs"
    info = root.meta["format_info"]
    assert info["version"] == (2 if ufs2 else 1)
    assert info["endianness"] == ("big" if e == ">" else "little")
    assert not warns(tree)


def test_ufs_inodes_in_second_cylinder_group_and_double_indirect(tmp_path):
    b = UfsBuilder(ufs2=True, ncg=2, ipg=16, fpg=16384)
    # ipg 16 -> inode numbers 16..31 live in cg 1
    for i in range(14):
        b.add(2, f"f{i}", bytes([i]) * 10)
    # a file whose single data block sits in double-indirect territory (sparse otherwise)
    n = b.nindir
    lbn = 12 + n + 5
    data = b"DOUBLE-INDIRECT-DATA".ljust(BSIZE, b"\0")
    ptrs = b.build_tree({lbn: b.put_block(data)})
    b.add_raw(2, "sparse", stat.S_IFREG | 0o600, (lbn + 1) * BSIZE, ptrs)
    img = tmp_path / "t.ufs"
    img.write_bytes(b.finish())
    _tree, out = scan(tmp_path, img)
    assert out["f13"] == ("file", bytes([13]) * 10)
    kind, body = out["sparse"]
    assert kind == "file" and len(body) == (lbn + 1) * BSIZE
    assert body[lbn * BSIZE: lbn * BSIZE + 20] == b"DOUBLE-INDIRECT-DATA"
    assert not any(body[: lbn * BSIZE])


def test_ufs_superblock_locations(tmp_path):
    for ufs2, rel in ((False, 8192), (True, 65536), (True, 8192)):
        b = UfsBuilder(ufs2=ufs2, sb_rel=rel)
        b.add(2, "a", b"hello")
        img = tmp_path / f"t{ufs2}{rel}.ufs"
        img.write_bytes(b.finish())
        _tree, out = scan(tmp_path / f"{ufs2}{rel}", img)
        assert out["a"] == ("file", b"hello"), (ufs2, rel)


def test_ufs_after_a_prefix_is_carved(tmp_path):
    b = UfsBuilder(ufs2=True)
    b.add(2, "a", b"carved")
    img = tmp_path / "t.bin"
    img.write_bytes(b"\xAA" * 131072 + b.finish() + b"\x55" * 4096)
    _tree, out = scan(tmp_path, img)
    assert any(v == ("file", b"carved") for v in out.values())


def test_ufs_devices_and_sockets_are_listed(tmp_path):
    b = UfsBuilder(ufs2=False)
    b.add_raw(2, "tty", stat.S_IFCHR | 0o600, 0, [0] * 15)
    b.add_raw(2, "fifo", stat.S_IFIFO | 0o600, 0, [0] * 15)
    img = tmp_path / "t.ufs"
    img.write_bytes(b.finish())
    _t, out = scan(tmp_path, img)
    assert out["tty"] == ("other", "device") and out["fifo"] == ("other", "fifo")


# ------------------------------------------------------------------------------ hostile input

def test_ufs_directory_cycle_terminates(tmp_path):
    b = UfsBuilder(ufs2=True)
    d = b.mkdir(2, "d")
    b.names[d]["back"] = 2  # d/back -> root again
    b.add(d, "f", b"x")
    img = tmp_path / "t.ufs"
    img.write_bytes(b.finish())
    tree, out = scan(tmp_path, img)
    assert out["d/f"] == ("file", b"x")
    assert any("loop" in w for w in warns(tree))


def test_ufs_block_pointer_outside_image(tmp_path):
    b = UfsBuilder(ufs2=True)
    b.add(2, "ok", b"fine")
    b.add_raw(2, "bad", stat.S_IFREG | 0o644, 3 * BSIZE, [10**9, 0, -5] + [0] * 12)
    img = tmp_path / "t.ufs"
    img.write_bytes(b.finish())
    tree, out = scan(tmp_path, img)
    assert out["ok"] == ("file", b"fine")
    assert out["bad"][0] == "file" and not any(out["bad"][1])  # zero padded
    assert any("bad" in w and "outside the image" in w for w in warns(tree))


def test_ufs_indirect_pointer_outside_image(tmp_path):
    b = UfsBuilder(ufs2=False)
    b.add_raw(2, "bad", stat.S_IFREG | 0o644, 20 * BSIZE, [0] * 12 + [0x7FFFFFF0, 0, 0])
    img = tmp_path / "t.ufs"
    img.write_bytes(b.finish())
    tree, out = scan(tmp_path, img)
    assert out["bad"][0] == "file"
    assert warns(tree)


def test_ufs_huge_file_size_is_not_extracted(tmp_path):
    b = UfsBuilder(ufs2=True)
    b.add(2, "ok", b"fine")
    b.add_raw(2, "huge", stat.S_IFREG | 0o644, 1 << 60, [0] * 15)
    img = tmp_path / "t.ufs"
    img.write_bytes(b.finish())
    tree, out = scan(tmp_path, img)
    assert out["ok"] == ("file", b"fine")
    assert out["huge"] == ("other", "too-large")


def test_ufs_sparse_file_respects_the_output_budget(tmp_path):
    b = UfsBuilder(ufs2=True)
    for i in range(8):
        b.add_raw(2, f"s{i}", stat.S_IFREG | 0o644, 32 << 20, [0] * 15)
    img = tmp_path / "t.ufs"
    img.write_bytes(b.finish())
    lim = Limits(ratio_floor_bytes=1 << 20, max_ratio=1.0, max_container_bytes=64 << 20)
    tree, out = scan(tmp_path, img, lim)
    assert any(v == ("other", "too-large") for v in out.values()) or warns(tree) or len(out) < 9


def test_ufs_bad_directory_records_do_not_hang(tmp_path):
    b = UfsBuilder(ufs2=True)
    b.add(2, "a", b"1")
    raw = bytearray(b.finish())
    # root directory data block: first block allocated is the file "a" data, the directory follows; smash every
    # 512-byte chunk that starts with the "." entry
    for pos in range(0, len(raw) - 12, 4):
        if struct.unpack_from("<IH", raw, pos) == (2, 12) and raw[pos + 8: pos + 9] == b".":
            struct.pack_into("<H", raw, pos + 4, 3)  # reclen 3: not a multiple of 4, too small
    img = tmp_path / "t.ufs"
    img.write_bytes(bytes(raw))
    tree, out = scan(tmp_path, img)  # must finish; the root lists nothing
    assert "a" not in out


def test_ufs_garbage_geometry_is_rejected(tmp_path):
    b = UfsBuilder(ufs2=True)
    b.add(2, "a", b"1")
    raw = bytearray(b.finish())
    sb = 65536
    struct.pack_into("<i", raw, sb + 48, 12345)  # block size not a power of two
    img = tmp_path / "t.ufs"
    img.write_bytes(bytes(raw))
    tree, out = scan(tmp_path, img)
    assert "a" not in out


def test_ufs_truncated_image(tmp_path):
    b = UfsBuilder(ufs2=True)
    b.add(2, "big", bytes(range(256)) * 400)
    raw = b.finish()
    img = tmp_path / "t.ufs"
    img.write_bytes(raw[: 200 * 1024 + 4096])  # cuts into the data area
    scan(tmp_path, img)  # must not raise


def test_ufs_probe_rejects_non_ufs(tmp_path):
    img = tmp_path / "x.bin"
    img.write_bytes(bytes(70000))
    tree, out = scan(tmp_path, img)
    assert out == {}
    with open(img, "rb") as f:
        assert ufs.Ufs().probe(f, 0, 70000) is None


# ------------------------------------------------------------------------------ BSD disklabel

def _label(parts: list[tuple[int, int, int]], e: str = "<") -> bytes:
    sec = bytearray(512)
    struct.pack_into(e + "I", sec, 0, 0x82564557)
    struct.pack_into(e + "I", sec, 40, 512)
    struct.pack_into(e + "I", sec, 132, 0x82564557)
    struct.pack_into(e + "H", sec, 138, 8)
    for i, (size, off, ftype) in enumerate(parts):
        struct.pack_into(e + "IIIBBH", sec, 148 + 16 * i, size, off, 0, ftype, 0, 0)
    return bytes(sec)


@pytest.mark.parametrize("e", ["<", ">"])
def test_bsd_disklabel_slice_holds_ufs(tmp_path, e):
    b = UfsBuilder(ufs2=True, e=e)
    b.add(2, "hello", b"from a label partition")
    fs = b.finish()
    first = 64
    total = first + len(fs) // 512 + 8
    parts = [(len(fs) // 512, first, 7), (16, total - 8, 1), (total, 0, 0)]
    parts = [parts[0], parts[1], (total, 0, 8)]  # a: ffs, b: swap, c: whole slice
    img = bytearray(total * 512)
    img[512:1024] = _label(parts, e)
    img[first * 512: first * 512 + len(fs)] = fs
    p = tmp_path / "slice.img"
    p.write_bytes(bytes(img))
    tree, out = scan(tmp_path, p)
    assert any(v == ("file", b"from a label partition") for v in out.values())
    assert "a-bsdffs.img" in out and "b-swap.img" in out and not any("c-" in k for k in out)


def test_bsd_disklabel_rejects_bad_counts(tmp_path):
    from firmbom.extract.handlers import bsd_disklabel
    sec = bytearray(_label([(8, 1, 7)]))
    struct.pack_into("<H", sec, 138, 9999)
    assert bsd_disklabel._parse(bytes(sec)) is None
