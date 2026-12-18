"""LHA/LArc ``-lh1-``, ``-lzs-``, ``-lz5-``, ``-lz4-`` and ``-lhx-`` members. Fixtures: tests/fixtures/cod12/lzh/README.md
(archives of the original producers; expected hashes are those of lhasa's own extraction)."""

from __future__ import annotations

import random
import struct
from pathlib import Path

import pytest

from firmbom.extract.codecs import CodecError, lzh_old
from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.cod12_lzh import LzhOld

FIX = Path(__file__).parent / "fixtures" / "cod12" / "lzh"
TEXT = "8177f97513213526df2cf6184d8ff986c675afb514d4e68a404010521b880643"
BIN1M = "30e14955ebf1352266dc2ff8067e68104607e750abb9d3b36582b8af909fcb58"
BIN64K = "de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31"
ONE = "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
CASES = {
    "lh1-text.lzh": (TEXT, 18092), "lhx-text.lzh": (TEXT, 18092), "lz5-text.lzs": (TEXT, 18092),
    "lzs-text.lzs": (TEXT, 18092), "lh1-1.lzh": (ONE, 1), "lz4-1.lzs": (ONE, 1),
    "lh1-64k.lzh": (BIN64K, 65536), "lz5-64k.lzs": (BIN64K, 65536), "lh1-1m.lzh": (BIN1M, 1 << 20),
    "lz5-1m.lzs": (BIN1M, 1 << 20),
    "lz4-subdir.lzs": ("a948904f2f0f479b8f8197694b30184b0d2ed1c1cd2a1ec0fb85d299a192a447", 12),
}


def scan(tmp_path, path):
    tree = Extractor(tmp_path / "w").scan(path)
    root = tree.nodes[0]
    kids = [n for n in tree.nodes if n.kind == "file" and n.path.startswith(root.path + "/")]
    return root, kids


@pytest.mark.parametrize("name", sorted(CASES))
def test_member_equals_lhasa(tmp_path, name):
    root, kids = scan(tmp_path, FIX / name)
    assert root.fmt == "lzh"
    assert [(k.sha256, k.size) for k in kids] == [CASES[name]]


def test_damaged_member_is_reported_not_stored(tmp_path):
    d = bytearray((FIX / "lh1-text.lzh").read_bytes())
    d[len(d) // 2] ^= 0x10
    p = tmp_path / "bad.lzh"
    p.write_bytes(bytes(d))
    root, kids = scan(tmp_path, p)
    assert kids == []


def test_truncated_stream_is_an_error():
    d = (FIX / "lh1-text.lzh").read_bytes()
    hdr = d[0] + 2
    with pytest.raises(CodecError):
        lzh_old.lh1(d[hdr:hdr + 100], 18092)
    d = (FIX / "lz5-text.lzs").read_bytes()
    with pytest.raises(CodecError):
        lzh_old.lz5(d[40:140], 18092)
    d = (FIX / "lzs-text.lzs").read_bytes()
    with pytest.raises(CodecError):
        lzh_old.lzs(d[40:140], 18092)


def test_output_limit():
    with pytest.raises(CodecError):
        lzh_old.lh1(b"\0" * 8, 1 << 30, max_out=1 << 20)


def test_cooperative_check_and_tree_rebuild():
    # 1 MiB of data codes far more than 32768 symbols, so the tree is rebuilt (counts halved) many times
    import hashlib
    d = (FIX / "lh1-1m.lzh").read_bytes()
    calls = []
    out = lzh_old.lh1(d[d[0] + 2:], 1 << 20, progress=lambda: calls.append(1))
    assert hashlib.sha256(out).hexdigest() == BIN1M and len(calls) > 10


def test_random_data_with_a_method_tag_does_not_match():
    import io
    rnd = random.Random(7)
    for tag in (b"-lh1-", b"-lzs-", b"-lz5-", b"-lz4-", b"-lhx-"):
        for _ in range(20):
            b = bytearray(rnd.randbytes(300))
            b[2:7] = tag
            assert LzhOld().probe(io.BytesIO(bytes(b)), 0, len(b)) is None


def test_plain_lh5_archive_stays_with_the_older_handler():
    import io
    # no -lh1-/-lzs-/-lz5- member: this handler declines (a tiny stored lh0 archive, built by hand)
    name = b"a.txt"
    body = b"hello"
    hdr = bytearray(b"\x00\x00-lh0-" + struct.pack("<II", 5, 5) + b"\x00\x00\x00\x00\x20\x00" + bytes([len(name)]) + name)
    hdr += struct.pack("<H", 0)
    hdr[0] = len(hdr) - 2
    hdr[1] = sum(hdr[2:]) & 0xFF
    data = bytes(hdr) + body + b"\0"
    assert LzhOld().probe(io.BytesIO(data), 0, len(data)) is None


HEADER_CASES = {
    "osk-h2-lh1.lzh": ("gpl-2", TEXT),  # level 2, size field leaves out the closing zero word
    "amiga-level2-dir.lzh": ("subdir/subdir2/hello.txt", "a948904f2f0f479b8f8197694b30184b0d2ed1c1cd2a1ec0fb85d299a192a447"),
    "maclha-l1-subdir.lzh": ("subdir/subdir2/hello.txt", "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"),
    "maclha-l2-lh5.lzh": ("gpl-2", TEXT),  # MacBinary header stripped
}


@pytest.mark.parametrize("name", sorted(HEADER_CASES))
def test_header_quirks_match_lhasa(tmp_path, name):
    root, kids = scan(tmp_path, FIX / name)
    want, sha = HEADER_CASES[name]
    assert [(k.path[len(root.path) + 1:].lower(), k.sha256) for k in kids] == [(want, sha)]


def test_macbinary_strip_needs_every_check():
    from firmbom.extract.handlers.legacy_archives import _strip_macbinary
    hdr = bytearray(128)
    hdr[1] = 5
    hdr[2:7] = b"a.txt"
    hdr[0x53:0x57] = (3).to_bytes(4, "big")
    data = bytes(hdr) + b"abc" + bytes(125)
    assert _strip_macbinary(data, "a.txt") == b"abc"
    assert _strip_macbinary(data, "b.txt") == data
    bad = bytearray(data)
    bad[0x4A] = 1
    assert _strip_macbinary(bytes(bad), "a.txt") == bytes(bad)
    assert _strip_macbinary(data[:200], "a.txt") == data[:200]
