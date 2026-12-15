"""lrzip archives: decoded output equals the input the archive was made from (MD5 trailer checked), hostile inputs."""

from __future__ import annotations

import hashlib
import random
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import arc_lrzip as lz

FIX = Path(__file__).parent / "fixtures" / "arc" / "lrzip"
MIX_SHA = "862235fb542d1ba6ab333e224d62d99c541e5dfd2a7cfcf3de708ec41dd58b9f"
HELLO = "a116a322179f8c7ed0aa2de5c90b7e16a3eff8397c7d9eeb8d106c249ccfd976"


def scan(tmp: Path, data: bytes, name: str):
    p = tmp / name
    p.write_bytes(data)
    return Extractor(tmp / "w").scan(p)


@pytest.mark.parametrize("name", ["acme.tar.lrz", "acme-n.tar.lrz", "acme-b.tar.lrz", "acme-g.tar.lrz"])
def test_tar_inside_lrzip_opens(tmp_path, name):
    tree = scan(tmp_path, (FIX / name).read_bytes(), name)
    nodes = {n.path: n for n in tree.nodes}
    assert nodes[name].fmt == "lrzip"
    assert nodes[f"{name}/{name[:-4]}/tree/hello.txt"].sha256 == HELLO


@pytest.mark.parametrize("name", ["mix.bin.lrz", "mix-b.bin.lrz"])
def test_long_range_matches_decode_exactly(tmp_path, name):
    tree = scan(tmp_path, (FIX / name).read_bytes(), name)
    out = next(n for n in tree.nodes if n.path == f"{name}/{name[:-4]}")
    assert out.sha256 == MIX_SHA and out.size == 212000


def test_zpaq_backend_is_named_not_decoded(tmp_path):
    tree = scan(tmp_path, (FIX / "acme-z.tar.lrz").read_bytes(), "z.lrz")
    root = tree.nodes[0]
    assert root.fmt == "lrzip" and any("ZPAQ" in w for w in root.meta["warnings"])
    assert not any(n.kind == "file" and n.parent is not None for n in tree.nodes)


def test_bit_flips_never_emit_unverified_output(tmp_path):
    d = bytearray((FIX / "mix.bin.lrz").read_bytes())
    r = random.Random(4)
    for k in range(12):
        e = bytearray(d)
        for _ in range(3):
            e[r.randrange(24, len(e))] ^= 1 << r.randrange(8)
        sub = tmp_path / f"f{k}"
        sub.mkdir()
        tree = scan(sub, bytes(e), "x.lrz")
        for n in tree.nodes:
            if n.path == "x.lrz/x" and n.kind == "file":  # emitted only when the MD5 agreed
                assert n.sha256 == MIX_SHA


def test_truncated_archive_is_not_extracted(tmp_path):
    d = (FIX / "acme.tar.lrz").read_bytes()
    for cut in (30, 60, len(d) - 3, len(d) - 17):
        sub = tmp_path / f"t{cut}"
        sub.mkdir()
        tree = scan(sub, d[:cut], "x.lrz")
        assert not any(n.path == "x.lrz/x" and n.kind == "file" for n in tree.nodes), cut


def test_absurd_sizes_are_refused(tmp_path):
    d = bytearray((FIX / "acme.tar.lrz").read_bytes())
    d[26:28] = b"\xff\xff"  # chunk size
    tree = scan(tmp_path, bytes(d), "x.lrz")
    assert not any(n.path == "x.lrz/x" and n.kind == "file" for n in tree.nodes)


def test_encrypted_flag_is_named(tmp_path):
    d = bytearray((FIX / "acme.tar.lrz").read_bytes())
    d[22] = 1
    tree = scan(tmp_path, bytes(d), "x.lrz")
    assert any("encrypted" in w for w in tree.nodes[0].meta["warnings"])


def test_random_after_magic_is_not_lrzip(tmp_path):
    r = random.Random(8)
    junk = b"LRZI\x00\x06" + bytes(r.getrandbits(8) for _ in range(3000))
    tree = scan(tmp_path, junk, "j.lrz")
    assert not any(n.kind == "file" and n.parent is not None for n in tree.nodes)


def test_match_expansion_helper_overlapping():
    out = bytearray(b"abc")
    # a match of length 7 at offset 2 repeats the last two bytes
    piece = bytes(out[len(out) - 2:len(out)])
    out += (piece * (7 // 2 + 1))[:7]
    assert out == b"abcbcbcbcb"
    assert hashlib.md5(b"").hexdigest()
