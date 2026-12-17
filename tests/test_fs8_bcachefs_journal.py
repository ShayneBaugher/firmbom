"""bcachefs journal replay of a volume that was not shut down cleanly (handlers/fs8_bcachefs_journal.py).
Fixtures: fixtures/fs8/README.md. The image was written by the Ubuntu 6.8 kernel's bcachefs module and the guest was
powered off without unmounting; ``bcachefs_unclean_tree.json`` is the source tree with the guest's changes applied on the
host (SHA-256 of files, link targets), never taken from firmbom."""

from __future__ import annotations

import hashlib
import io
import json
import lzma
import struct
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import fs7_bcachefs_btree as B
from firmbom.extract.handlers import fs7_bcachefs_vol as V
from firmbom.extract.handlers import fs8_bcachefs_journal as J

FIX = Path(__file__).parent / "fixtures" / "fs8"
WANT = json.loads((FIX / "bcachefs_unclean_tree.json").read_text())


def _img(k: str = "a") -> bytes:
    return lzma.decompress((FIX / f"bcachefs_unclean_{k}.img.xz").read_bytes())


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
            got[rel] = ["file", hashlib.sha256(tree.blob_path(n).read_bytes()).hexdigest()]
        elif n.kind == "symlink":
            got[rel] = ["link", n.link_target]
        elif n.kind == "dir":
            got[rel] = ["dir", "-"]
        else:
            got[rel] = ["other", "-"]
    warns = [str(w) for n in tree.nodes for w in n.meta.get("warnings", [])]
    return tree, got, warns


def _bad(got):
    return [(k, got.get(k), v) for k, v in WANT.items() if got.get(k) != v]


def _sb(data: bytes):
    return B.find_sb(io.BytesIO(data), 0, len(data))


@pytest.mark.parametrize("k", ["a", "b"])
def test_unclean_volume_equals_the_source_with_the_changes(tmp_path, k):
    tree, got, warns = _scan(tmp_path, _img(k))
    assert tree.nodes[0].fmt == "bcachefs"
    assert not _bad(got), _bad(got)[:4]
    assert any("not shut down cleanly" in w for w in warns)
    assert got["hello.txt"] == WANT["hello.txt"] and len(WANT) > 1300 and "many/file_0005_with_a_rather_long_name_to_push_the_directory_into_a_fat_zap" not in got


class _Ctx:
    def check(self):
        pass


def _sizes(data: bytes, with_journal: bool) -> dict[int, int]:
    f = io.BytesIO(data)
    sb = B.find_sb(f, 0, len(data))
    tree = B.Tree(f, 0, len(data), sb)
    roots, extra = J.replay(tree, sb, lambda m: None, frozenset(V.Vol.BTREES))
    if not with_journal:
        tree.jint.clear()
        extra = None
    vol = V.Vol(tree, roots, _Ctx(), extra)
    rank = vol.rank(vol.subvols[1][0])
    out = {}
    for n in vol.inodes:
        try:
            ino = vol.inode(n, rank)
        except B.Closed:  # a record of another type (a logged-op marker): not a file
            continue
        if ino is not None:
            out[n] = ino.size
    return out


@pytest.mark.parametrize("k", ["a", "b"])
def test_the_journal_keys_matter(k):
    """The B-tree nodes on the disk still hold the inodes of the burst files as created (size 0); the journal has the
    sizes they got when they were written. Replaying the journal changes what the volume says."""
    data = _img(k)
    with_j, without = _sizes(data, True), _sizes(data, False)
    assert len([n for n, s in with_j.items() if s > 0 and without.get(n, 0) == 0]) >= 10

def test_journal_layout_is_read_from_the_superblock():
    data = _img()
    # the burst of 1200 files grew the inode B-tree: the newest entries hold updates to an interior node

    sb = _sb(data)
    assert not sb["clean"]
    buckets = J.journal_buckets(sb)
    assert len(buckets) >= 8 and J.bucket_sectors(sb) == 256
    jsets = J.read_jsets(B.Tree(io.BytesIO(data), 0, len(data), sb), sb)
    flush = [s for s, (fl, _l, _e) in jsets.items() if fl]
    assert flush and max(flush) == max(jsets)


def test_no_journal_is_named_not_guessed(tmp_path):
    data = bytearray(_img())
    sb = _sb(bytes(data))
    bs = J.bucket_sectors(sb) * 512
    for b in J.journal_buckets(sb):
        data[b * bs:(b + 1) * bs] = bytes(bs)
    tree, got, warns = _scan(tmp_path, bytes(data))
    assert "hello.txt" not in got
    assert any("flushed journal entry" in w for w in warns)


def test_a_torn_newest_journal_entry_does_not_crash(tmp_path):
    data = bytearray(_img())
    sb = _sb(bytes(data))
    t = B.Tree(io.BytesIO(bytes(data)), 0, len(data), sb)
    magic = struct.pack("<Q", struct.unpack_from("<Q", sb["uuid"], 0)[0] ^ J.JSET_MAGIC)
    bs = J.bucket_sectors(sb) * 512
    newest, where = 0, None
    for b in J.journal_buckets(sb):
        off = 0
        while True:
            i = bytes(data[b * bs:(b + 1) * bs]).find(magic, off)
            if i < 0:
                break
            seq = struct.unpack_from("<Q", data, b * bs + i + 8)[0]
            if seq > newest:
                newest, where = seq, b * bs + i - 16
            off = i + 1
    assert where is not None and t
    data[where + 60] ^= 0xFF  # inside the newest entry: its checksum fails
    tree, got, warns = _scan(tmp_path, bytes(data))
    assert tree.nodes[0].fmt == "bcachefs"  # opened or named, never a crash


def test_blacklist_and_interior_updates_are_named_closed():
    sb = {"fields": {8: b"\x01" * 16}}
    with pytest.raises(B.Closed):
        J.replay(None, sb, print, frozenset({1}))  # type: ignore[arg-type]


def test_random_blob_is_not_a_journal(tmp_path):
    import random
    r = random.Random(3)
    tree, _got, _w = _scan(tmp_path, bytes(r.getrandbits(8) for _ in range(300_000)))
    assert tree.nodes[0].fmt != "bcachefs"
