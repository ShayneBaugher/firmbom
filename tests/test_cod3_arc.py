"""ARC archives written by arc 5.21q (stored, packed, crunched, squashed) and read back by nomarch 1.4."""

from __future__ import annotations

import io
import random
import struct
from pathlib import Path

import pytest
from test_cod_support import root_warnings, scan_bytes, sha, shas

from firmbom.extract.handlers import cod3_arc as A

FIX = Path(__file__).parent / "fixtures" / "cod3" / "arc"


def originals() -> dict[str, bytes]:
    r = random.Random(9)
    words = [bytes(r.choice(b"abcdefghijklmnopqrstuvwxyz") for _ in range(r.randint(2, 8))) for _ in range(300)]
    out = {"text.txt": b" ".join(r.choice(words) for _ in range(30000))}
    out["runs.bin"] = (bytes(3000) + b"A" * 1000 + b"\x90" + b"B" * 7 + b"\x90\x90"
                       + bytes(r.getrandbits(8) for _ in range(500)) + b"Z" * 300)
    out["random.bin"] = bytes(r.getrandbits(8) for _ in range(20000))
    out["small.txt"] = b"small arc member\n"
    out["empty.txt"] = b""
    return out


ORIG = originals()
MEMBERS = {"mixed": ["text.txt", "runs.bin", "random.bin", "small.txt", "empty.txt"],
           "squash": ["text.txt", "runs.bin", "small.txt"], "stored": ["runs.bin", "small.txt"]}
METHODS = {"mixed": {8, 3, 2}, "squash": {9, 3, 2}, "stored": {2}}


def methods(data: bytes) -> set[int]:
    return {h[0] for _p, h in A.walk(io.BytesIO(data), 0, len(data))[0]}


@pytest.mark.parametrize("name", sorted(MEMBERS))
def test_archives_open_to_the_original_files(tmp_path, name):
    data = (FIX / f"{name}.arc").read_bytes()
    assert methods(data) == METHODS[name]  # the fixtures really use crunch, squash and pack
    tree = scan_bytes(tmp_path, f"{name}.arc", data)
    assert tree.nodes[0].fmt == "arc"
    for member in MEMBERS[name]:
        if ORIG[member]:
            assert sha(ORIG[member]) in shas(tree), member
    assert not root_warnings(tree)


def test_the_large_members_cross_a_clear_code():
    data = (FIX / "mixed.arc").read_bytes()
    _p, h = next(x for x in A.walk(io.BytesIO(data), 0, len(data))[0] if x[1][0] == 8)
    raw = data[_p + h[7]:_p + h[7] + h[2]]
    # a clear code (256) is present: the group padding after it is part of what the decoder must get right
    assert A.lzw(raw[1:], raw[0], 1 << 21) is not None and h[6] > 100000


def test_damaged_member_is_dropped_with_a_warning(tmp_path):
    d = bytearray((FIX / "mixed.arc").read_bytes())
    d[len(d) - 5000] ^= 0x40  # inside the crunched text, the last member
    tree = scan_bytes(tmp_path, "bad.arc", bytes(d))
    assert tree.nodes[0].fmt == "arc"
    assert sha(ORIG["text.txt"]) not in shas(tree)
    assert any("text" in w.lower() for w in root_warnings(tree))
    assert sha(ORIG["runs.bin"]) in shas(tree)  # the other members stay readable


def test_unverifiable_methods_are_named_not_guessed(tmp_path):
    # a header for method 4 (squeezed) with a 5-byte body
    h = b"\x1a\x04" + b"X.BIN".ljust(13, b"\0") + struct.pack("<IHHHI", 5, 0, 0, 0, 5) + b"12345" + b"\x1a\x00"
    tree = scan_bytes(tmp_path, "sq.arc", h)
    assert tree.nodes[0].fmt == "arc"
    assert any("squeezed" in w for w in root_warnings(tree))


def test_cut_archive_is_not_claimed():
    d = (FIX / "stored.arc").read_bytes()
    assert A.Cod3Arc().probe(io.BytesIO(d[:-30]), 0, len(d) - 30) is None
    assert A.Cod3Arc().probe(io.BytesIO(d), 0, len(d)) is not None


@pytest.mark.parametrize("blob", [b"\x1a", b"\x1a\x00", b"\x1a\x02" + b"\0" * 40, b"\x1a\x08" + b"a" * 100, b"\x1a\x63" + b"x.y\0" * 20])
def test_stray_bytes_are_refused(blob):
    assert A.Cod3Arc().probe(io.BytesIO(blob), 0, len(blob)) is None


def test_random_data_after_the_magic_is_refused():
    r = random.Random(4)
    for _ in range(300):
        blob = b"\x1a" + bytes(r.getrandbits(8) for _ in range(200))
        assert A.Cod3Arc().probe(io.BytesIO(blob), 0, len(blob)) is None


def test_lzw_bombs_and_garbage_are_bounded():
    r = random.Random(8)
    for _ in range(50):
        blob = bytes(r.getrandbits(8) for _ in range(400))
        for method in (3, 8, 9):
            try:
                A.decode(method, blob, 1000)
            except A.ArcError:
                pass
    with pytest.raises(A.ArcError):
        A.unpack_rle(b"a\x90\xff" * 100, 1000)  # 100 runs of 254 bytes: beyond the size claimed by the header
