"""NILFS2 reader: handlers/fs4_nilfs2.py. Fixtures: tests/fixtures/fs4/README.md."""

from __future__ import annotations

import gzip
import hashlib
import random
import tempfile
import time
from pathlib import Path

import pytest

from firmbom.extract.base import BlobStore, ExtractContext, LimitExceeded, Limits, NotThisFormat
from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import fs4_nilfs2

FIX = Path(__file__).parent / "fixtures" / "fs4"


@pytest.fixture(scope="module")
def image(tmp_path_factory) -> bytes:
    return gzip.decompress((FIX / "nilfs2_mini.img.gz").read_bytes())


def _manifest() -> dict:
    man = {}
    for line in (FIX / "nilfs2_mini.manifest").read_text(encoding="utf-8").splitlines():
        rel, kind, x = line.split(" ", 2)
        man[rel] = (kind, x)
    return man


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
        elif n.kind == "dir":
            got[rel] = ("dir", "-")
        else:
            got[rel] = ("other", "-")
    return got


def test_kernel_written_volume_matches_the_source_tree(tmp_path, image):
    """A volume the Linux driver wrote (two checkpoints: the first tree was removed, a second one copied in)."""
    p = tmp_path / "n.img"
    p.write_bytes(image)
    tree = Extractor(tmp_path / "w").scan(p)
    assert tree.nodes[0].fmt == "nilfs2"
    assert _entries(tree) == _manifest()


def _run(data: bytes, tmp_path: Path):
    p = tmp_path / "h.bin"
    p.write_bytes(data)
    h = fs4_nilfs2.Nilfs2()
    with open(p, "rb") as f:
        m = h.probe(f, 0, len(data))
    if m is None:
        return None
    w = Path(tempfile.mkdtemp(dir=tmp_path))
    ctx = ExtractContext(BlobStore(w / "b"), Limits(), w)
    try:
        h.extract(p, 0, m.length, ctx, m)
    except (NotThisFormat, LimitExceeded):
        pass
    return ctx


def test_metadata_reported(tmp_path, image):
    ctx = _run(image, tmp_path)
    assert ctx.meta["block_size"] == 1024 and ctx.meta["label"] == "firmnmini"
    assert ctx.meta["checkpoint"] >= 2 and not ctx.warnings


def test_random_and_zero_data_do_not_match(tmp_path):
    rnd = random.Random(1).randbytes(1 << 16)
    assert _run(rnd, tmp_path) is None
    assert _run(bytes(1 << 16), tmp_path) is None
    # the magic alone is not enough: the superblock checksum has to hold
    blob = bytearray(1 << 16)
    blob[1024 + 6:1024 + 8] = b"\x34\x34"
    assert _run(bytes(blob), tmp_path) is None


@pytest.mark.parametrize("cut", [1100, 5000, 70_000, 400_000, 1_500_000, 3_000_000])
def test_truncated(tmp_path, image, cut):
    t0 = time.monotonic()
    ctx = _run(image[:cut], tmp_path)
    assert time.monotonic() - t0 < 10
    if ctx is not None:
        assert ctx.entries or ctx.warnings  # read in part (the log may stop at an empty tree) or named: never silent


def test_corrupt_super_root_is_named_not_read(tmp_path, image):
    """With every log block zeroed the volume is named with a reason, not silently empty."""
    data = bytearray(image)
    data[2048:] = bytes(len(data) - 2048)
    ctx = _run(bytes(data), tmp_path)
    assert ctx is not None and "nilfs2-volume" in ctx.entries
    assert any("not read" in w for w in ctx.warnings)


def test_random_corruption_never_escapes(tmp_path, image):
    rnd = random.Random(5)
    t0 = time.monotonic()
    for _ in range(8):
        data = bytearray(image)
        for _ in range(rnd.randrange(1, 40)):
            data[rnd.randrange(2048, len(data))] = rnd.randrange(256)
        _run(bytes(data), tmp_path)
    assert time.monotonic() - t0 < 30


def test_absurd_block_map_levels(tmp_path, image):
    """A B-tree root claiming level 14 and 3 children at nonsense block numbers is refused, not followed."""
    bm = bytearray(56)
    bm[0], bm[1] = 1, 14
    bm[2] = 3
    for i in range(3):
        bm[32 + 8 * i:40 + 8 * i] = (2 ** 60 + i).to_bytes(8, "little")
    p = tmp_path / "x.img"
    p.write_bytes(image)
    with open(p, "rb") as f:
        sb = fs4_nilfs2.parse_sb(f.read(2048)[1024:])
        fs = fs4_nilfs2._Nilfs(f, 0, len(image), sb)
        w = Path(tempfile.mkdtemp(dir=tmp_path))
        ctx = ExtractContext(BlobStore(w / "b"), Limits(), w)
        with pytest.raises(fs4_nilfs2._Bad):
            fs.items(bytes(bm), True, ctx, 100)
