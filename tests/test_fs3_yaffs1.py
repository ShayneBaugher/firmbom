"""yaffs1 (512-byte chunks, 16-byte spare): handlers/fs3_yaffs1.py. Fixtures: tests/fixtures/fs3/README.md."""

from __future__ import annotations

import hashlib
import random
import struct
import time
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "fs3"
BUDGET_S = 20.0
FRUITS = {"apple.txt": "303980bcb9e9", "banana.txt": "5a81483d96b0", "cherry.txt": "86baf3529da5"}


def _entries(tree):
    got = {}
    for n in tree.nodes:
        if n.root is None or n.rel is None:
            continue
        rel = n.rel.lstrip("/")
        if n.kind == "file":
            got[rel] = ("file", hashlib.sha256(tree.blob_path(n).read_bytes()).hexdigest())
        elif n.kind == "symlink":
            got[rel] = ("link", n.link_target)
        else:
            got[rel] = (n.kind, "-")
    return got


def test_mkyaffsimage_output_matches_the_source_tree(tmp_path):
    tree = Extractor(tmp_path / "w").scan(FIX / "y1_mk.img")
    assert tree.nodes[0].fmt == "yaffs1"
    man = {}
    for line in (FIX / "y1_manifest.txt").read_text().splitlines():
        rel, kind, x = line.split(" ", 2)
        man[rel] = (kind, x)
    assert _entries(tree) == man


@pytest.mark.parametrize("name", ["y1_fruits_le.yffs", "y1_fruits_be.yffs"])
def test_images_from_other_tools(tmp_path, name):
    got = _entries(Extractor(tmp_path / "w").scan(FIX / name))
    assert got["dir"] == ("dir", "-")
    assert {k[4:]: v[1][:12] for k, v in got.items() if v[0] == "file"} == FRUITS


def test_links(tmp_path):
    got = _entries(Extractor(tmp_path / "w").scan(FIX / "y1_links.yaffs"))
    assert got["symlink"] == ("link", "file") and got["dir/symlink"] == ("link", "../file")
    assert got["file"] == got["hardlink"] == got["dir/hardlink"] and got["file"][0] == "file"


def _scan(tmp_path, data, name="h.bin"):
    p = tmp_path / name
    p.write_bytes(data)
    t0 = time.monotonic()
    tree = Extractor(tmp_path / ("w-" + name)).scan(p)
    assert time.monotonic() - t0 < BUDGET_S
    return tree


@pytest.mark.parametrize("cut", [300, 528, 700, 1500, 3000])
def test_truncated(tmp_path, cut):
    _scan(tmp_path, (FIX / "y1_fruits_le.yffs").read_bytes()[:cut])


def test_flipped_bytes(tmp_path):
    base = (FIX / "y1_links.yaffs").read_bytes()
    rng = random.Random(4)
    for i in range(5):
        d = bytearray(base)
        for _ in range(8):
            d[rng.randrange(len(d))] ^= 1 << rng.randrange(8)
        _scan(tmp_path, bytes(d), f"f{i}.bin")


def test_huge_size_claim_is_clipped(tmp_path):
    d = bytearray((FIX / "y1_fruits_le.yffs").read_bytes())
    struct.pack_into("<I", d, 2 * 528 + 292, 0xFFFFFFF0)  # apple.txt header: file size
    tree = _scan(tmp_path, bytes(d))
    got = _entries(tree)
    assert got["dir/apple.txt"][0] == "file"


def test_random_data_with_the_root_header_is_not_yaffs1(tmp_path):
    rng = random.Random(8)
    d = bytearray(rng.randbytes(8000))
    d[:10] = b"\x03\x00\x00\x00\x01\x00\x00\x00\xff\xff"
    tree = _scan(tmp_path, bytes(d))
    assert tree.nodes[0].fmt != "yaffs1"


def test_parent_loop_is_cut(tmp_path):
    d = bytearray((FIX / "y1_fruits_le.yffs").read_bytes())
    struct.pack_into("<I", d, 1 * 528 + 4, 0x101)  # the "dir" object names itself as its parent
    _scan(tmp_path, bytes(d))
