"""UBIFS seek budget: it bounds ubireader's master-node walk, not the index walk or the file data.

A valid image whose files compress well has far more data nodes than one per 256 bytes (a 32 MiB 0xFF file in a
2.5 MB image needs about 17k seeks against a budget of 12k): the old whole-life budget turned its blocks into holes.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from firmbom.extract import base
from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import fs_b

FIX = Path(__file__).parent / "fixtures" / "fs_b"
TREE = FIX / "tree"


def _master_walk_seeks(img: Path) -> int:
    """Seeks the UbifsImage constructor (the master-node walk) makes on ``img``."""
    from ubireader.ubifs import ubifs as UbifsImage

    with fs_b._quiet():
        f = fs_b._ubi_file(str(img), 15360, 0, None)
        try:
            UbifsImage(f)
            return f._seeks
        finally:
            f.close()


def test_seek_budget_covers_the_master_walk_only(tmp_path, monkeypatch):
    img = FIX / "ubifs.img"
    size = img.stat().st_size
    master = _master_walk_seeks(img)
    # a budget that the master walk fits in but that the index walk plus file data would exceed (57 seeks in all)
    monkeypatch.setattr(fs_b, "UBIFS_SEEK_FLOOR", master + 2 - size // 256)
    tree = Extractor(tmp_path / "work", isolate=False).scan(img)
    files = {n.rel.lstrip("/"): n for n in tree.nodes if n.kind == "file" and n.rel}
    assert "lib/blob.bin" in files, sorted(files)
    assert tree.blob_path(files["lib/blob.bin"]).read_bytes() == (TREE / "lib" / "blob.bin").read_bytes()


def test_master_walk_budget_still_applies(tmp_path):
    # the 7fcfeb2f guard: a walk that keeps seeking is stopped at one seek per 256 bytes plus the floor
    img = tmp_path / "small.bin"
    img.write_bytes(bytes(1024))
    f = fs_b._ubi_file(str(img), 4096, 0, None)
    for _ in range(1024 // 256 + fs_b.UBIFS_SEEK_FLOOR):
        f.seek(0)
    with pytest.raises(base.NotThisFormat, match="seek budget"):
        f.seek(0)
    f.set_seek_budget(None)
    for _ in range(3 * fs_b.UBIFS_SEEK_FLOOR):
        f.seek(0)  # lifted: no limit
    f.set_seek_budget(1, "index walk")
    f.seek(0)
    with pytest.raises(base.NotThisFormat, match="index walk"):
        f.seek(0)
    f.close()


class _File:
    def __init__(self, exc):
        self.exc = exc

    def seek(self, _):
        raise self.exc

    def read(self, _):
        return b""


class _Uf:
    master_key = None

    def __init__(self, exc):
        self.file = _File(exc)


class _Node:
    def __init__(self, i):
        from ubireader.ubifs.defines import UBIFS_DATA_KEY, UBIFS_S_KEY_BLOCK_BITS
        self.key = {"khash": (UBIFS_DATA_KEY << UBIFS_S_KEY_BLOCK_BITS) + i}
        self.offset = 0
        self.compr_len = 8
        self.compr_type = 0
        self.size = 8


@pytest.mark.parametrize("exc", [base.NotThisFormat("walk"), base.LimitExceeded("time")])
def test_write_file_does_not_turn_a_verdict_into_holes(tmp_path, exc):
    ctx = base.ExtractContext(base.BlobStore(tmp_path / "store"), base.Limits(), tmp_path / "work")
    inode = {"data": [_Node(0), _Node(1)]}
    with pytest.raises(type(exc)):
        fs_b._ubifs_write_file(_Uf(exc), inode, {}, "/f", tmp_path / "out.bin", ctx)


def test_write_file_still_skips_one_damaged_block(tmp_path):
    ctx = base.ExtractContext(base.BlobStore(tmp_path / "store"), base.Limits(), tmp_path / "work")
    inode = {"data": [_Node(0)]}
    fs_b._ubifs_write_file(_Uf(OSError("bad block")), inode, {}, "/f", tmp_path / "out.bin", ctx)
    assert (tmp_path / "out.bin").exists()
