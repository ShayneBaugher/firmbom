"""Round 8, u8/real: git pack files and v2 indexes (``git-pack``, ``git-pack-index``)."""

from __future__ import annotations

import hashlib
import os
import struct
import zlib
from pathlib import Path

import pytest

from firmbom.extract.handlers.real8_gitpack import apply_delta
from firmbom.scan import scan

FIX = Path(__file__).parent / "fixtures" / "real8"
# `git ls-tree -r HEAD` of the repository the fixture was built from
HEAD = {
    "docs/readme.md": "8e695ec83aa8b1d596183b26206a514576570fff",
    "run.sh": "4163036efa65bd4a469e752267498f01ea36a55c",
    "src/lib/big.txt": "438e01248d389cf566b377b91f46c264169ddd32",
    "src/main.c": "f7e582f82533be28c5813e8ea91918eb7fa61cdc",
}
LINK = "8a03e9439ec4377b095a0e031e0f301a8888e6de"


def _scan(tmp_path: Path, data: bytes, name: str):
    p = tmp_path / name
    p.write_bytes(data)
    r = scan(p, tmp_path / "w", isolate=False)
    return r, {n.path.split("/", 1)[1]: n for n in r.tree.nodes if "/" in n.path}, r.tree.nodes[0]


def _blob_oid(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def test_pack_opens_and_matches_git(tmp_path: Path):
    r, nodes, root = _scan(tmp_path, (FIX / "sample.pack").read_bytes(), "pack-x.pack")
    assert root.fmt == "git-pack" and root.extracted
    info = root.meta["format_info"]
    assert info["pack_checksum"] == "verified" and info["objects"] == 20 and info["unresolved_deltas"] == 0
    assert info["commits"] == 3
    for path, oid in HEAD.items():
        n = nodes["worktree/" + path]
        assert n.kind == "file"
    assert nodes["worktree/src/link.c"].kind == "symlink"
    assert not r.tree.stats.errors and not r.tree.stats.limits_hit
    assert not any(n.meta.get("warnings") for n in r.tree.nodes)
    assert sum(1 for p in nodes if p.startswith("history/commits/")) == 3
    # the older versions of big.txt were deltas against the newest: both are present with git's object ids
    blobs = {p.rsplit("/", 1)[1] for p in nodes if p.startswith("history/blobs/")}
    assert len(blobs) == 2 and "438e01248d389cf566b377b91f46c264169ddd32" not in blobs


def test_pack_file_bytes_hash_to_the_tree_ids(tmp_path: Path):
    r, nodes, _ = _scan(tmp_path, (FIX / "sample.pack").read_bytes(), "p.pack")
    for path, oid in HEAD.items():
        data = _read_node(tmp_path / "w", nodes["worktree/" + path].sha256)
        assert _blob_oid(data) == oid, path
    assert hashlib.sha1(b"blob 6\0main.c").hexdigest() == LINK  # the symlink's target blob


def _read_node(work: Path, sha: str) -> bytes:
    for p in work.rglob(sha):
        if p.is_file():
            return p.read_bytes()
    raise AssertionError("blob not found in the store")


def test_index_is_verified_and_opened_empty(tmp_path: Path):
    r, nodes, root = _scan(tmp_path, (FIX / "sample.idx").read_bytes(), "pack-x.idx")
    assert root.fmt == "git-pack-index" and root.extracted
    info = root.meta["format_info"]
    assert info["objects"] == 20 and info["index_checksum"] == "verified"
    assert info["pack_sha1"] == (FIX / "sample.pack").read_bytes()[-20:].hex()  # the index names its pack by trailer
    assert not r.tree.stats.errors


def test_damaged_trailer_is_reported(tmp_path: Path):
    raw = bytearray((FIX / "sample.pack").read_bytes())
    raw[-1] ^= 1
    r, nodes, root = _scan(tmp_path, bytes(raw), "bad.pack")
    assert root.fmt == "git-pack"
    assert root.meta["format_info"]["pack_checksum"] == "mismatch"
    assert any("trailer" in w for n in r.tree.nodes for w in n.meta.get("warnings", []))
    bad = bytearray((FIX / "sample.idx").read_bytes())
    bad[-1] ^= 1
    _, _, root = _scan(tmp_path, bytes(bad), "bad.idx")
    assert "unextracted" in root.meta  # named, not opened: an index that fails its own checksum


def test_truncated_pack_keeps_what_was_read_and_says_so(tmp_path: Path):
    raw = (FIX / "sample.pack").read_bytes()
    r, nodes, root = _scan(tmp_path, raw[:1400], "cut.pack")
    assert root.fmt == "git-pack"
    assert root.meta["format_info"]["pack_checksum"] != "verified"
    assert any(n.meta.get("warnings") for n in r.tree.nodes)


def test_random_and_compressed_data_do_not_match(tmp_path: Path):
    for name, blob in (("r.bin", os.urandom(4096)), ("z.bin", zlib.compress(os.urandom(3000)) * 2),
                       ("p.bin", b"PACK\x00\x00\x00\x02" + os.urandom(100))):
        _, _, root = _scan(tmp_path, blob, name)
        assert root.fmt not in ("git-pack", "git-pack-index")


def test_absurd_object_count_and_size(tmp_path: Path):
    head = b"PACK" + struct.pack(">II", 2, 0xFFFFFFFF) + b"\x30" + zlib.compress(b"")
    _, _, root = _scan(tmp_path, head + bytes(40), "huge.pack")
    assert root.fmt != "git-pack"
    one = b"PACK" + struct.pack(">II", 2, 1) + bytes([0xBF]) + b"\xff" * 8 + b"\x7f" + zlib.compress(b"x") + bytes(20)
    _, _, root = _scan(tmp_path, one, "big.pack")
    assert "too large" in root.meta["unextracted"]


def test_delta_decoder_rejects_malformed_input():
    base = b"0123456789"
    good = bytes([10, 6]) + bytes([0x91, 2, 4]) + bytes([2]) + b"ab"  # copy 4 bytes from 2, insert "ab"
    assert apply_delta(base, good) == b"2345ab"
    for bad in (bytes([9, 1, 1]) + b"x",  # wrong source size
                bytes([10, 3]) + bytes([0x91, 8, 9]),  # copy outside the base
                bytes([10, 5]) + bytes([2]) + b"ab",  # shorter than declared
                bytes([10, 1]) + bytes([0]),  # opcode 0
                bytes([10, 9]) + bytes([5]) + b"ab"):  # cut insert
        with pytest.raises(ValueError):
            apply_delta(base, bad)


def test_delta_bomb_is_refused():
    base = bytes(4096)
    with pytest.raises(ValueError):
        apply_delta(base, bytes([0x80, 0x20, 0x80, 0x80, 0x80, 0x80, 0x10]) + b"\x91\x00\x10", limit=1 << 20)
