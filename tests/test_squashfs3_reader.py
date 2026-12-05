"""squashfs 3 (both byte orders) read in pure Python; the image layout was verified with an independent reader."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from sq3_writer import build, sample_tree


def _files(tree, prefix=""):
    for k, v in tree.items():
        if isinstance(v, dict):
            yield from _files(v, prefix + k + "/")
        elif isinstance(v, tuple):
            yield prefix + k, ("lnk", v[1])
        else:
            yield prefix + k, ("f", v)


def _scan(tmp_path: Path, E: str, data_prefix: bytes = b""):
    img = tmp_path / "fs.sqfs"
    build(str(img), sample_tree(), E)
    if data_prefix:
        raw = img.read_bytes()
        img = tmp_path / "fw.bin"
        img.write_bytes(data_prefix + raw + bytes(256))
    return Extractor(tmp_path / "w").scan(img), img.name


@pytest.mark.parametrize("E", ["<", ">"])
def test_every_file_symlink_and_directory_is_read(tmp_path: Path, E):
    tree, name = _scan(tmp_path, E)
    assert tree.stats.errors == [] and tree.stats.unextracted_containers == []
    got = {}
    for n in tree.nodes:
        rel = n.path.split(name + "/", 1)[-1]
        if n.kind == "file" and rel != name:
            got[rel] = hashlib.md5(Path(tree.blob_path(n)).read_bytes()).hexdigest()
        elif n.kind == "symlink":
            got[rel] = ("lnk", n.link_target)
    for rel, (kind, v) in _files(sample_tree()):
        want = ("lnk", v) if kind == "lnk" else hashlib.md5(v).hexdigest()
        assert got.get(rel) == want, rel


@pytest.mark.parametrize("E", ["<", ">"])
def test_image_carved_from_a_vendor_blob(tmp_path: Path, E):
    tree, _ = _scan(tmp_path, E, b"VENDOR-HEADER" * 64)
    paths = [n.path for n in tree.nodes if n.kind == "file"]
    assert any(p.endswith("sub/deep/x.txt") for p in paths), paths
    assert tree.stats.carve_failures == []


def test_truncated_image_does_not_raise(tmp_path: Path):
    img = tmp_path / "t.sqfs"
    build(str(img), sample_tree())
    raw = img.read_bytes()
    img.write_bytes(raw[:len(raw) - 40])
    assert Extractor(tmp_path / "w").scan(img).nodes
