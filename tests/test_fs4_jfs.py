"""JFS reader: handlers/fs4_jfs.py. Fixtures: tests/fixtures/fs4/README.md."""

from __future__ import annotations

import random
import time

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import fs4_jfs
from test_fs4_common import entries, load_image, manifest, run_handler


@pytest.fixture(scope="module")
def image() -> bytes:
    return load_image("jfs_mini.img.gz")


def _run(data, tmp_path):
    return run_handler(fs4_jfs.Jfs(), data, tmp_path)


def test_kernel_written_volume_matches_the_source_tree(tmp_path, image):
    """A volume the Linux driver wrote (the first tree was removed, a second one copied in)."""
    p = tmp_path / "j.img"
    p.write_bytes(image)
    tree = Extractor(tmp_path / "w").scan(p)
    assert tree.nodes[0].fmt == "jfs"
    assert entries(tree) == manifest("jfs_mini.manifest")


def test_metadata_reported_and_log_inside_the_volume(tmp_path, image):
    ctx = _run(image, tmp_path)
    assert ctx.meta["block_size"] == 4096 and ctx.meta["label"] == "firmjmini" and not ctx.warnings
    # the inline log lies after the aggregate: the volume is as long as the file, not shorter
    assert fs4_jfs.parse_sb(image[0x8000:0x8000 + 128])["size"] == len(image)


def test_random_and_zero_data_do_not_match(tmp_path):
    assert _run(random.Random(1).randbytes(1 << 17), tmp_path) is None
    assert _run(bytes(1 << 17), tmp_path) is None
    blob = bytearray(1 << 17)
    blob[0x8000:0x8004] = b"JFS1"  # the magic alone is not a superblock
    assert _run(bytes(blob), tmp_path) is None


@pytest.mark.parametrize("cut", [0x8040, 0xC000, 0x20000, 0x40000, 0x100000, 0xA00000])
def test_truncated(tmp_path, image, cut):
    t0 = time.monotonic()
    ctx = _run(image[:cut], tmp_path)
    assert time.monotonic() - t0 < 10
    if ctx is not None:
        assert ctx.entries or ctx.warnings


def test_trashed_inode_table_is_named_not_read(tmp_path, image):
    data = bytearray(image)
    data[0xB000:0xF000] = bytes(0x4000)  # the primary aggregate inode table
    data[0x18000:0x1C000] = bytes(0x4000)  # and the secondary copy
    ctx = _run(bytes(data), tmp_path)
    assert ctx is not None and "jfs-volume" in ctx.entries
    assert any("not read" in w for w in ctx.warnings)


def test_primary_inode_table_damage_uses_the_secondary_copy(tmp_path, image):
    data = bytearray(image)
    data[0xB000:0xF000] = bytes(0x4000)
    ctx = _run(bytes(data), tmp_path)
    assert len(ctx.entries) == len(manifest("jfs_mini.manifest")) and not ctx.warnings


def test_random_corruption_never_escapes(tmp_path, image):
    rnd = random.Random(5)
    t0 = time.monotonic()
    meta_pages = [0xB000, 0xC000, 0xD000, 0xE000, 0x1C000, 0x1D000, 0x1E000, 0x1F000, 0x20000, 0x21000, 0x36000]
    for _ in range(6):
        data = bytearray(image)
        for _ in range(rnd.randrange(1, 30)):
            data[rnd.choice(meta_pages) + rnd.randrange(4096)] = rnd.randrange(256)
        _run(bytes(data), tmp_path)
    assert time.monotonic() - t0 < 30


def test_xtree_that_points_back_at_itself_is_refused(tmp_path, image):
    """An internal xtree page listing its own address is a loop, not data."""
    p = tmp_path / "x.img"
    p.write_bytes(image)
    with open(p, "rb") as f:
        f.seek(0x8000)
        sb = fs4_jfs.parse_sb(f.read(128))
        fs = fs4_jfs._Jfs(f, 0, len(image), sb)
        raw = bytearray(fs.aggregate_inode(16)["raw"])
        raw[224 + 16] = 0x84  # root flagged internal instead of leaf: its entries are now "pages"
        ino = {"raw": bytes(raw)}
        with pytest.raises(fs4_jfs._Bad):
            fs.extents(ino)


def test_absurd_file_size_is_not_zero_filled(tmp_path):
    """A size field of a terabyte with nothing mapped is recorded as unreadable, not expanded."""
    from firmbom.extract.base import BlobStore, ExtractContext, Limits
    from firmbom.extract.handlers.fs4_util import add_sparse_stream
    ctx = ExtractContext(BlobStore(tmp_path / "b"), Limits(), tmp_path)
    assert add_sparse_stream(ctx, "f", 10 ** 12, 4096, iter(())) is False
    assert ctx.entries["f"].kind == "other" and any("sparse-size guard" in w for w in ctx.warnings)
