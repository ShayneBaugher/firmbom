"""squashfs 2.x-3.x read in pure Python; the image layouts were verified with an independent reader.

squashfs 1.0 has its own reader and tests (test_squashfs_v1.py); squashfs_legacy covers 2.x, 3.x and big-endian 4.0."""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from sq_writer import build, sample_tree

CASES = [(v, E, large) for v in (2, 3) for E in "<>" for large in (False, True)]


def _expected(tree, prefix=""):
    for k, v in tree.items():
        if isinstance(v, dict):
            yield from _expected(v, prefix + k + "/")
        elif isinstance(v, tuple):
            yield prefix + k, ("lnk", v[1])
        else:
            yield prefix + k, hashlib.md5(v).hexdigest()


def _got(tree, name):
    out = {}
    for n in tree.nodes:
        if name + "/" not in n.path:
            continue
        rel = n.path.split(name + "/", 1)[1]
        if n.kind == "file":
            out[rel] = hashlib.md5(Path(tree.blob_path(n)).read_bytes()).hexdigest()
        elif n.kind == "symlink":
            out[rel] = ("lnk", n.link_target)
    return out


@pytest.mark.parametrize("version,E,large", CASES)
def test_every_file_and_symlink_is_read(tmp_path: Path, version, E, large):
    img = tmp_path / "fs.sqfs"
    build(str(img), sample_tree(), version, E, large)
    tree = Extractor(tmp_path / "w").scan(img)
    assert tree.stats.errors == [] and tree.stats.unextracted_containers == []
    assert _got(tree, "fs.sqfs") == dict(_expected(sample_tree()))


@pytest.mark.parametrize("version,E", [(2, ">"), (3, "<"), (3, ">")])
def test_tables_of_several_metadata_blocks(tmp_path: Path, version, E):
    img = tmp_path / "fs.sqfs"
    build(str(img), sample_tree(many=600), version, E)
    tree = Extractor(tmp_path / "w").scan(img)
    assert _got(tree, "fs.sqfs") == dict(_expected(sample_tree(many=600)))


@pytest.mark.parametrize("version,E", [(2, "<"), (3, ">")])
def test_image_carved_from_a_vendor_blob(tmp_path: Path, version, E):
    raw = tmp_path / "fs.sqfs"
    build(str(raw), sample_tree(), version, E)
    img = tmp_path / "fw.bin"
    img.write_bytes(b"VENDOR-HEADER" * 64 + raw.read_bytes() + bytes(256))
    tree = Extractor(tmp_path / "w").scan(img)
    paths = [n.path for n in tree.nodes if n.kind == "file"]
    assert any(p.endswith("sub/deep/x.txt") for p in paths), paths
    assert tree.stats.carve_failures == []


def test_version3_size_comes_from_the_64_bit_field(tmp_path: Path):
    img = tmp_path / "fs.sqfs"
    build(str(img), sample_tree())
    raw = bytearray(img.read_bytes())
    struct.pack_into("<I", raw, 8, 0xFFFFFFFF)  # the superseded 32-bit bytes_used holds nothing usable
    img.write_bytes(raw)
    tree = Extractor(tmp_path / "w").scan(img)
    assert _got(tree, "fs.sqfs") == dict(_expected(sample_tree()))


@pytest.mark.parametrize("version", [1, 2, 3])
def test_damaged_images_do_not_raise(tmp_path: Path, version):
    img = tmp_path / "fs.sqfs"
    build(str(img), sample_tree(), version)
    raw = img.read_bytes()
    for i, damaged in enumerate((raw[:len(raw) - 40], raw[:len(raw) // 2], raw[:200] + bytes(len(raw) - 200))):
        p = tmp_path / f"d{i}.sqfs"
        p.write_bytes(damaged)
        assert Extractor(tmp_path / f"w{i}").scan(p).nodes
