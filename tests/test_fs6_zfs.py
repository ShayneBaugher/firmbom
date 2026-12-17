"""ZFS pool reader (handlers/fs6_zfs.py). Fixtures: fixtures/fs6/README.md.

The pool was written by the Ubuntu 6.8 kernel's OpenZFS module; ``zfs_tree.json`` lists the source tree (SHA-256 of
files, link targets) the pool was populated from, taken from the source, never from firmbom."""

from __future__ import annotations

import hashlib
import json
import lzma
import random
import struct
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import fs6_zfs

FIX = Path(__file__).parent / "fixtures" / "fs6"
# three small pools (each fixture is under 300 KB): the data sets each holds and what they test
POOLS = {"a": ["tank", "tank/off", "tank/gz"],                      # lz4 (root), off, gzip-9
         "b": ["tank", "tank/lzjb", "tank/zle", "tank/zstd"],       # lzjb, zle, zstd
         "c": ["tank", "tank/sha", "tank/nested/inner"]}            # SHA-256 checksums, a nested data set


def _pool(k: str = "a") -> bytes:
    return lzma.decompress((FIX / f"zfs_pool_{k}.img.xz").read_bytes())


def _scan(tmp_path: Path, data: bytes):
    tmp_path.mkdir(parents=True, exist_ok=True)
    p = tmp_path / "p.img"
    p.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(p)
    got = {}
    for n in tree.nodes[1:]:
        rel = n.path.split("p.img/", 1)[1] if "p.img/" in n.path else None
        if rel is None:
            continue
        if n.kind == "file":
            got[rel] = ("file", hashlib.sha256(tree.blob_path(n).read_bytes()).hexdigest())
        elif n.kind == "symlink":
            got[rel] = ("link", n.link_target)
        elif n.kind == "dir":
            got[rel] = ("dir", "-")
        else:
            got[rel] = ("other", "-")
    return tree, got


@pytest.mark.parametrize("k", sorted(POOLS))
def test_every_dataset_equals_the_source_tree(tmp_path, k):
    want = json.loads((FIX / "zfs_tree.json").read_text())
    tree, got = _scan(tmp_path, _pool(k))
    assert tree.nodes[0].fmt == "zfs"
    missing = []
    for ds in POOLS[k]:
        for rel, (kind, val) in want.items():
            if got.get(f"{ds}/{rel}") != (kind, val):
                missing.append((ds, rel, got.get(f"{ds}/{rel}"), (kind, val)))
    assert not missing, missing[:5]
    if k == "c":
        assert got["tank/nested"][0] == "dir"
    # the hard link and its target hold the same bytes; the long name (fat ZAP) and the sparse file are exact
    assert got["tank/hl.txt"] == got["tank/hello.txt"]
    assert not [w for n in tree.nodes for w in n.meta.get("warnings", [])]


def test_corrupted_block_is_not_used(tmp_path):
    img = bytearray(_pool())
    head = bytes.fromhex((FIX / "zfs_rnd_head.hex").read_text())  # first 64 bytes of rnd.bin, from the source tree
    first = bytes(img).index(head)
    img[first + 100] ^= 0xFF  # one of the stored copies of rnd.bin
    tree, got = _scan(tmp_path, bytes(img))
    warns = " ".join(str(w) for n in tree.nodes for w in n.meta.get("warnings", []))
    assert "checksum" in warns
    want = json.loads((FIX / "zfs_tree.json").read_text())["rnd.bin"]
    bad = [ds for ds in POOLS["a"] if got.get(f"{ds}/rnd.bin") != tuple(want)]
    assert len(bad) == 1


def test_truncated_and_noise_input(tmp_path):
    img = _pool()
    for cut in (4096, 200 << 10, 1 << 20):
        _scan(tmp_path / f"t{cut}", img[:cut])
    noise = bytes(random.Random(3).getrandbits(8) for _ in range(300000))
    tree, _ = _scan(tmp_path / "noise", noise)
    assert tree.nodes[0].fmt != "zfs"


def test_label_with_garbage_uberblocks_is_not_a_pool(tmp_path):
    img = bytearray(_pool())
    for lo in (0, 256 << 10, len(img) - (512 << 10), len(img) - (256 << 10)):
        img[lo + (128 << 10):lo + (256 << 10)] = bytes(128 << 10)
    tree, _ = _scan(tmp_path, bytes(img))
    assert tree.nodes[0].fmt != "zfs"


def test_xdr_list_limits():
    assert fs6_zfs._xdr_list(struct.pack(">II", 0, 0), 0) == ({}, 8)
    with pytest.raises(fs6_zfs._Bad):
        fs6_zfs._xdr_list(struct.pack(">II", 1 << 20, 0) + bytes(16), 0)
    with pytest.raises(fs6_zfs._Bad):
        fs6_zfs._xdr_list(b"\0" * 4, 0)


def test_zle_and_fletcher():
    # control byte b: b + 1 literals up to 64, then zeros of b + 1 - 64
    assert fs6_zfs._zle(bytes([2]) + b"abc" + bytes([64 + 4 - 1]), 7) == b"abc" + bytes(4)
    assert fs6_zfs._fletcher4(struct.pack("<4I", 1, 2, 3, 4)) == (10, 20, 35, 56)
