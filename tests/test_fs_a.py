"""Tests for the squashfs, ext2/3/4, cramfs and romfs handlers (fs_a.py).

Fixtures are described in tests/fixtures/fs_a/README.md.
"""

from __future__ import annotations

import random
import struct
import time
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "fs_a"

EXPECTED_FILES = {
    "hello.txt": b"hello from fs_a\n",
    "dir/nested.txt": b"nested file content\n",
    "dir/deep/leaf.txt": b"leaf\n",
}
EXPECTED_DIRS = {"dir", "dir/deep"}
EXPECTED_LINKS = {"link": "hello.txt", "dirlink": "dir/deep"}

# Hostile inputs must finish quickly (container subprocesses included).
HOSTILE_BUDGET_S = 20.0


def _scan(tmp_path: Path, path: Path):
    return Extractor(tmp_path / f"w-{path.name}").scan(path)


def _fs_nodes(tree) -> dict[str, object]:
    return {n.rel.lstrip("/"): n for n in tree.nodes if n.root is not None and n.rel is not None}


def _check_standard_tree(tree, fmt: str) -> None:
    assert tree.nodes[0].fmt == fmt, f"format label was {tree.nodes[0].fmt!r}"
    nodes = _fs_nodes(tree)
    files = {rel for rel, n in nodes.items() if n.kind == "file"}
    assert files == set(EXPECTED_FILES), f"file set: {sorted(files)}"
    for rel, data in EXPECTED_FILES.items():
        assert tree.blob_path(nodes[rel]).read_bytes() == data, rel
    for rel in EXPECTED_DIRS:
        assert nodes[rel].kind == "dir", rel
    for rel, target in EXPECTED_LINKS.items():
        assert nodes[rel].kind == "symlink", rel
        assert nodes[rel].link_target == target, rel
    # the directory symlink must not have been followed
    assert not any(rel.startswith("dirlink/") for rel in nodes)


# ----------------------------------------------------------------- valid images

@pytest.mark.parametrize("name", ["squashfs-gzip.sqsh", "squashfs-xz.sqsh", "squashfs-zstd.sqsh"])
def test_squashfs_tree(tmp_path, name):
    tree = _scan(tmp_path, FIX / name)
    _check_standard_tree(tree, "squashfs")
    # inode times are kept: build stamps are release evidence for known files
    times = {(n.meta or {}).get("mtime") for n in tree.nodes if n.kind in ("file", "symlink") and n.rel}
    assert len(times) == 1 and isinstance(next(iter(times)), int) and next(iter(times)) > 0, times


def test_relative_work_directory_with_isolated_workers(tmp_path, monkeypatch):
    """Isolated workers run elsewhere and open job files by the work directory's path: a relative one used to
    make every isolated container fail (`firmbom scan img -w tmp\\w` extracted nothing)."""
    import shutil
    shutil.copy(FIX / "squashfs-gzip.sqsh", tmp_path / "fs.sqsh")
    monkeypatch.chdir(tmp_path)
    tree = Extractor(Path("w")).scan(Path("fs.sqsh"))
    _check_standard_tree(tree, "squashfs")


def test_ext4_tree(tmp_path):
    tree = _scan(tmp_path, FIX / "ext4.img")
    _check_standard_tree(tree, "ext4")
    times = [(n.meta or {}).get("mtime") for n in tree.nodes if n.kind in ("file", "symlink") and n.rel]
    assert times and all(isinstance(t, int) and t > 0 for t in times), times


def test_ext2_tree(tmp_path):
    tree = _scan(tmp_path, FIX / "ext2.img")
    _check_standard_tree(tree, "ext2")


def test_ext2_indirect_blocks(tmp_path):
    # 100 KB file on a 4 KB-block ext2: 25 blocks, so the data needs a single indirect block.
    tree = _scan(tmp_path, FIX / "ext2-indirect.img")
    assert tree.nodes[0].fmt == "ext2"
    nodes = _fs_nodes(tree)
    big = (b"abcdefghij\n" * 10000)[:102400]
    assert tree.blob_path(nodes["big.bin"]).read_bytes() == big
    assert tree.blob_path(nodes["hello.txt"]).read_bytes() == b"hello from fs_a\n"


def test_cramfs_tree(tmp_path):
    tree = _scan(tmp_path, FIX / "cramfs.cramfs")
    _check_standard_tree(tree, "cramfs")


def test_romfs_tree(tmp_path):
    tree = _scan(tmp_path, FIX / "romfs.romfs")
    _check_standard_tree(tree, "romfs")


def test_big_endian_squashfs_magic_is_declined(tmp_path):
    # "sqsh" magic with little-endian fields: the big-endian reading must not produce a tree.
    data = b"sqsh" + (FIX / "squashfs-gzip.sqsh").read_bytes()[4:]
    p = tmp_path / "be.sqsh"
    p.write_bytes(data)
    tree = _scan(tmp_path, p)
    # the big-endian reader declines it; salvage then reads the little-endian structure behind the altered magic,
    # and says so (extract/salvage/magics.py): no tree may come from a big-endian reading
    if _fs_nodes(tree):
        patched = [n.meta["salvage"]["magic_patched"] for n in tree.nodes
                   if n.meta.get("salvage", {}).get("method") == "altered_magic"]
        assert patched and patched[0]["format"] == "squashfs"
        assert not any(n.fmt == "squashfs" and n.meta.get("format_info", {}).get("endian") == "big"
                       for n in tree.nodes)


# ----------------------------------------------------------------- truncated images

@pytest.mark.parametrize("name", ["squashfs-gzip.sqsh", "ext4.img", "cramfs.cramfs", "romfs.romfs"])
def test_truncated_image_does_not_raise(tmp_path, name):
    data = (FIX / name).read_bytes()
    p = tmp_path / f"trunc-{name}"
    p.write_bytes(data[: len(data) // 2])
    t0 = time.monotonic()
    tree = _scan(tmp_path, p)
    assert time.monotonic() - t0 < HOSTILE_BUDGET_S
    assert tree.nodes


# ----------------------------------------------------------------- corrupted headers

def _patch(data: bytes, off: int, fmt: str, value: int) -> bytes:
    b = bytearray(data)
    struct.pack_into(fmt, b, off, value)
    return bytes(b)


def _romfs_fix_checksum(buf: bytes) -> bytes:
    b = bytearray(buf)
    n = min(512, len(b)) & ~3
    struct.pack_into(">I", b, 12, 0)
    total = sum(struct.unpack_from(f">{n // 4}I", b, 0)) & 0xFFFFFFFF
    struct.pack_into(">I", b, 12, (-total) & 0xFFFFFFFF)
    return bytes(b)


def _corrupt_cases():
    sq = (FIX / "squashfs-gzip.sqsh").read_bytes()
    ext = (FIX / "ext4.img").read_bytes()
    cram = (FIX / "cramfs.cramfs").read_bytes()
    rom = (FIX / "romfs.romfs").read_bytes()
    root_pos = 32  # romfs volume name "fsa" puts the root header at 32
    rom_root_spec = _patch(rom, root_pos + 4, ">I", 0x0FFFFFF0)
    first_child = struct.unpack_from(">I", rom, root_pos + 4)[0]
    # first child's link word points at itself: a sibling loop
    rom_loop = _patch(rom, first_child, ">I", first_child | 2)
    return {
        "squashfs-bytes-used-huge": _patch(sq, 40, "<Q", 0xFFFFFFFFFFFFFFF0),
        "squashfs-block-size-3": _patch(sq, 12, "<I", 3),
        "squashfs-inodes-zero": _patch(sq, 4, "<I", 0),
        "ext4-blocks-huge": _patch(ext, 1024 + 4, "<I", 0xFFFFFFF0),
        "ext4-log-block-size-9": _patch(ext, 1024 + 24, "<I", 9),
        "ext4-inodes-huge": _patch(ext, 1024, "<I", 0xFFFFFFFF),
        "cramfs-size-huge": _patch(cram, 4, "<I", 0xFFFFFFFF),
        "cramfs-root-offset-huge": _patch(cram, 72, "<I", 0xFFFFFFFF),
        "romfs-size-huge": _patch(rom, 8, ">I", 0x7FFFFFFF),
        "romfs-root-spec-huge-fixed-checksum": _romfs_fix_checksum(rom_root_spec),
        "romfs-chain-loop-fixed-checksum": _romfs_fix_checksum(rom_loop),
    }


@pytest.mark.parametrize("case", sorted(_corrupt_cases()))
def test_corrupted_headers_do_not_raise(tmp_path, case):
    data = _corrupt_cases()[case]
    p = tmp_path / f"{case}.bin"
    p.write_bytes(data)
    t0 = time.monotonic()
    tree = _scan(tmp_path, p)
    assert time.monotonic() - t0 < HOSTILE_BUDGET_S
    assert tree.nodes


# ----------------------------------------------------------------- random data with magics

def _random_after(magic: bytes, n: int, seed: int) -> bytes:
    rnd = random.Random(seed)
    return magic + bytes(rnd.getrandbits(8) for _ in range(n))


@pytest.mark.parametrize("seed", [1, 2])
def test_random_squashfs_magic(tmp_path, seed):
    p = tmp_path / "rand-sq.bin"
    p.write_bytes(_random_after(b"hsqs", 64 << 10, seed))
    t0 = time.monotonic()
    assert _scan(tmp_path, p).nodes
    assert time.monotonic() - t0 < HOSTILE_BUDGET_S


@pytest.mark.parametrize("seed", [1, 2])
def test_random_romfs_magic(tmp_path, seed):
    p = tmp_path / "rand-rom.bin"
    p.write_bytes(_random_after(b"-rom1fs-", 64 << 10, seed))
    t0 = time.monotonic()
    assert _scan(tmp_path, p).nodes
    assert time.monotonic() - t0 < HOSTILE_BUDGET_S


@pytest.mark.parametrize("seed", [1, 2])
def test_random_cramfs_magic(tmp_path, seed):
    rnd = random.Random(seed)
    body = bytes(rnd.getrandbits(8) for _ in range(64 << 10))
    head = b"\x45\x3d\xcd\x28" + body[:12] + b"Compressed ROMFS"
    p = tmp_path / "rand-cram.bin"
    p.write_bytes(head + body[12:])
    t0 = time.monotonic()
    assert _scan(tmp_path, p).nodes
    assert time.monotonic() - t0 < HOSTILE_BUDGET_S


@pytest.mark.parametrize("seed", [1, 2])
def test_random_ext_magic(tmp_path, seed):
    rnd = random.Random(seed)
    buf = bytearray(rnd.getrandbits(8) for _ in range(128 << 10))
    buf[0x400 + 0x38:0x400 + 0x3A] = b"\x53\xef"  # superblock magic at 1024 + 56
    p = tmp_path / "rand-ext.bin"
    p.write_bytes(bytes(buf))
    t0 = time.monotonic()
    assert _scan(tmp_path, p).nodes
    assert time.monotonic() - t0 < HOSTILE_BUDGET_S


def test_squashfs_empty_directories_do_not_hide_later_ones(tmp_path):
    """An empty directory's listing position is the next directory's: loops are cut by inode number."""
    tree = _scan(tmp_path, FIX / "emptydirs.sqsh")
    nodes = _fs_nodes(tree)
    files = {rel for rel, n in nodes.items() if n.kind == "file"}
    assert files == {"b/one.txt", "b/inner/two.txt", "d/three.txt"}, sorted(files)
    assert {rel for rel, n in nodes.items() if n.kind == "dir"} >= {"a_empty", "c_empty", "d/z_empty", "b/inner"}
    assert not any("loop" in w for w in (tree.nodes[0].meta or {}).get("warnings", []))