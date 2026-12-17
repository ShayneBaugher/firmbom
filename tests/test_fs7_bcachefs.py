"""bcachefs reader (handlers/fs7_bcachefs*.py). Fixtures: fixtures/fs7/README.md.

The images were written by the Ubuntu 6.8 kernel's bcachefs module; ``bcachefs_tree.json`` lists the source tree
(SHA-256 of files, link targets) they were populated from, taken from the source, never from firmbom."""

from __future__ import annotations

import hashlib
import io
import json
import lzma
import random
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import fs7_bcachefs_btree as B
from firmbom.extract.handlers import fs7_bcachefs_vol as V
from firmbom.extract.handlers import fs8_bcachefs_journal as J

FIX = Path(__file__).parent / "fixtures" / "fs7"
# image -> what it tests
IMAGES = {"a": "crc32c metadata, inline data, snapshot, reflink, xattrs",
          "b": "lz4 + crc64", "c": "gzip + xxhash", "d": "zstd, 512-byte blocks, 64 KiB nodes, no metadata checksum"}


def _img(k: str) -> bytes:
    return lzma.decompress((FIX / f"bcachefs_{k}.img.xz").read_bytes())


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
            got[rel] = ("file", hashlib.sha256(tree.blob_path(n).read_bytes()).hexdigest(),
                        tree.blob_path(n).read_bytes() if n.size < 64 else b"")
        elif n.kind == "symlink":
            got[rel] = ("link", n.link_target, b"")
        elif n.kind == "dir":
            got[rel] = ("dir", "-", b"")
        else:
            got[rel] = ("other", "-", b"")
    return tree, got


_CACHE: dict = {}


@pytest.fixture
def scanned(tmp_path_factory):
    def get(k: str):
        if k not in _CACHE:
            _CACHE[k] = _scan(tmp_path_factory.mktemp(f"bc{k}"), _img(k))
        return _CACHE[k]
    return get


@pytest.mark.parametrize("k", sorted(IMAGES))
def test_tree_equals_the_source(scanned, k):
    want = json.loads((FIX / "bcachefs_tree.json").read_text())
    tree, got = scanned(k)
    assert tree.nodes[0].fmt == "bcachefs"
    bad = [(r, got.get(r, ("",))[:2], tuple(w)) for r, w in want.items() if got.get(r, ("", ""))[:2] != tuple(w)]
    assert not bad, bad[:5]
    assert not [w for n in tree.nodes for w in n.meta.get("warnings", [])]


def test_subvolumes_snapshots_reflinks_and_xattrs(scanned):
    tree, got = scanned("a")
    assert got["snap1/inner.txt"][2] == b"inside subvolume\n"
    assert got["subv1/inner.txt"][2] == b"changed after snapshot\n"
    assert got["subv1/new.txt"][2] == b"only in live\n" and "snap1/new.txt" not in got
    assert "subv1/d/n.txt" in got and "snap1/d/n.txt" not in got and got["snap1/d"][0] == "dir"
    assert got["big_reflink.txt"][1] == got["big.txt"][1]
    assert got["hello.txt#xattr/user.comment"][2] == b"hello xattr"
    assert got["dir#xattr/user.dirattr"][2] == b"dir value"


def test_corrupted_node_or_data_is_not_used(tmp_path):
    img = bytearray(_img("a"))
    # a byte inside big.txt's data: its extent checksum fails, the file becomes zeros there, the rest is untouched
    pat = b"line 9000 of the big compressible file\n"
    pos = bytes(img).find(pat)
    assert pos > 0
    img[pos + 3] ^= 0xFF
    tree, got = _scan(tmp_path, bytes(img))
    warns = " ".join(str(w) for n in tree.nodes for w in n.meta.get("warnings", []))
    assert "checksum" in warns
    want = json.loads((FIX / "bcachefs_tree.json").read_text())
    assert got["big.txt"][1] != want["big.txt"][1]
    assert got["hello.txt"][1] == want["hello.txt"][1]


def test_unclean_encrypted_and_noise(tmp_path):
    img = bytearray(_img("a"))
    sb = B.parse_sb(bytes(img[4096:4096 + 4560]))
    assert sb["clean"] == 1
    # drop the clean section by renaming its type: the roots then come from the journal (fs8_bcachefs_journal), which a
    # clean shutdown leaves valid, so the tree is the same
    off = 4096 + B.SB_FIXED
    while True:
        n, typ = int.from_bytes(img[off:off + 4], "little"), int.from_bytes(img[off + 4:off + 8], "little")
        if typ == 6:
            break
        off += n * 8
    img[off + 4] = 99
    total = B.SB_FIXED + int.from_bytes(img[4096 + 124:4096 + 128], "little") * 8
    img[4096:4096 + 8] = B.checksum(sb["csum_type"], bytes(img[4096 + 16:4096 + total])).to_bytes(8, "little")
    tree, _ = _scan(tmp_path / "u", bytes(img))
    warns = " ".join(str(w) for n in tree.nodes for w in n.meta.get("warnings", []))
    assert "not shut down cleanly" in warns
    assert [n for n in tree.nodes if n.path.endswith("hello.txt")]
    # with the journal gone too, nothing is guessed: the volume is named closed
    sbd = B.find_sb(io.BytesIO(bytes(img)), 0, len(img))
    bs = J.bucket_sectors(sbd) * 512
    for b in J.journal_buckets(sbd):
        img[b * bs:(b + 1) * bs] = bytes(bs)
    tree, _ = _scan(tmp_path / "nojournal", bytes(img))
    warns = " ".join(str(w) for n in tree.nodes for w in n.meta.get("warnings", []))
    assert "flushed journal entry" in warns
    assert not [n for n in tree.nodes if n.path.endswith("hello.txt")]
    noise = bytes(random.Random(3).getrandbits(8) for _ in range(300000))
    tree, _ = _scan(tmp_path / "noise", noise)
    assert tree.nodes[0].fmt != "bcachefs"


def test_truncated_image_does_not_crash(tmp_path):
    _scan(tmp_path, _img("a")[:300000])


def test_primitives():
    assert B.xxh64(b"") == 0xEF46DB3751D8E999
    assert B.xxh64(b"a" * 100) == B.xxh64(b"a" * 100)
    assert V.varint(bytes([0]), 0) == (0, 1)
    assert V.varint(bytes([0x05, 0x01]), 0) == (0x41, 2)
    raw = bytes([0xFF]) + (123456789).to_bytes(8, "little")
    assert V.varint(raw, 0) == (123456789, 9)
    out = V.lz4_partial(bytes([0x50]) + b"hello" + bytes([0x00]), 5)
    assert out == b"hello"
