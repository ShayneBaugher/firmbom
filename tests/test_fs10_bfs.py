"""BFS (SCO UnixWare boot file system) reader, handlers/fs10_bfs.py. Fixtures: fixtures/fs10/README.md."""

from __future__ import annotations

import hashlib
import json
import lzma
import random
import struct
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "fs10"
WANT = json.loads((FIX / "bfs_expect.json").read_text())


def _img(name: str) -> bytes:
    return lzma.decompress((FIX / f"{name}.img.xz").read_bytes())


def _scan(tmp_path: Path, data: bytes, name: str = "v.img"):
    p = tmp_path / name
    p.write_bytes(data)
    return Extractor(tmp_path / "w").scan(p), f"{name}/"


@pytest.mark.parametrize("name", ["bfs_a", "bfs_b"])
def test_volume_equals_the_source_tree(tmp_path, name):
    tree, pre = _scan(tmp_path, _img(name))
    got = {n.path[len(pre):]: n for n in tree.nodes if n.path.startswith(pre)}
    assert tree.nodes[0].fmt == "bfs"
    for rel, want in WANT[name].items():
        assert hashlib.sha256(tree.blob_path(got[rel]).read_bytes()).hexdigest() == want[1], rel
    assert len([r for r in got if r]) == len(WANT[name])


def test_random_data_is_not_a_volume(tmp_path):
    rnd = random.Random(1)
    data = bytearray(rnd.randrange(256) for _ in range(20000))
    data[0:4] = struct.pack("<I", 0x1BADFACE)  # the magic alone must not make a volume
    tree, _ = _scan(tmp_path, bytes(data))
    assert all(n.fmt != "bfs" for n in tree.nodes)


def test_truncated_volume_keeps_what_is_there(tmp_path):
    data = _img("bfs_a")
    tree, pre = _scan(tmp_path, data[:60000])
    assert tree.nodes  # must not raise
    names = {n.path[len(pre):] for n in tree.nodes if n.path.startswith(pre)}
    assert "t3.txt" in names or "a" in names or any(n.fmt == "bfs" for n in tree.nodes)


@pytest.mark.parametrize("mut", ["eoffset", "sblock", "name", "root"])
def test_hostile_inodes_do_not_raise(tmp_path, mut):
    b = bytearray(_img("bfs_a"))
    ino = 512 + 64 * 4  # some file inode
    if mut == "eoffset":
        struct.pack_into("<I", b, ino + 8, 0xFFFFFFF0)
    elif mut == "sblock":
        struct.pack_into("<I", b, ino + 4, 0x7FFFFFFF)
    elif mut == "name":
        b[7 * 512 + 2:7 * 512 + 16] = b"\xff" * 14
    else:
        struct.pack_into("<I", b, 512 + 8, 0x40000000)  # the root directory claims a gigabyte
    tree, _ = _scan(tmp_path, bytes(b))
    assert tree.nodes


def test_other_entries_are_marked_not_dropped(tmp_path):
    b = bytearray(_img("bfs_a"))
    struct.pack_into("<I", b, 512 + 64 * 4 + 16, 99)  # unknown vtype on a file whose mode is also not regular
    struct.pack_into("<I", b, 512 + 64 * 4 + 20, 0o20644)
    tree, pre = _scan(tmp_path, bytes(b))
    kinds = {n.kind for n in tree.nodes if n.path.startswith(pre)}
    assert "other" in kinds and "file" in kinds
