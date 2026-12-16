"""zisofs: files written by mkzftree 1.0.7 (zisofs-tools), compared with the original data."""

from __future__ import annotations

import io
import random
import struct
import zlib
from pathlib import Path

import pytest
from test_cod_support import scan_bytes, sha, shas

from firmbom.extract.handlers import cod3_zisofs as Z

FIX = Path(__file__).parent / "fixtures" / "cod3" / "zisofs"


def originals() -> dict[str, bytes]:
    r = random.Random(7)
    out = {"text.txt": b"The quick brown fox jumps over the lazy dog.\n" * 5000, "zeros.bin": bytes(200000)}
    out["random.bin"] = bytes(r.getrandbits(8) for _ in range(70000))
    out["mixed.bin"] = (bytes(40000) + b"hello" * 20000 + bytes(r.getrandbits(8) for _ in range(40000))
                        + bytes(100000))
    out["small.txt"] = b"tiny\n"
    out["empty.bin"] = b""
    out["exact.bin"] = b"ab" * 32768
    return out


ORIG = originals()


@pytest.mark.parametrize("name", sorted(ORIG))
def test_mkzftree_output_is_opened(tmp_path, name):
    data = (FIX / f"{name}.zf").read_bytes()
    tree = scan_bytes(tmp_path, f"{name}.zf", data)
    assert tree.nodes[0].fmt == "zisofs"
    if ORIG[name]:
        assert sha(ORIG[name]) in shas(tree)
    assert not [w for n in tree.nodes for w in n.meta.get("warnings", [])]


def test_single_file_option_output(tmp_path):
    tree = scan_bytes(tmp_path, "single.zf", (FIX / "single.zf").read_bytes())
    assert sha(ORIG["text.txt"]) in shas(tree)


def test_cut_file_is_not_claimed_as_a_whole_zisofs(tmp_path):
    data = (FIX / "mixed.bin.zf").read_bytes()
    assert Z.Cod3Zisofs().probe(io.BytesIO(data[:-20]), 0, len(data) - 20) is None
    tree = scan_bytes(tmp_path, "cut.zf", data[:-20])
    assert sha(ORIG["mixed.bin"]) not in shas(tree)


def _bad(mut):
    d = bytearray((FIX / "text.txt.zf").read_bytes())
    mut(d)
    return bytes(d)


@pytest.mark.parametrize("mut", [
    lambda d: d.__setitem__(12, 3),  # header size
    lambda d: d.__setitem__(13, 14),  # block size below 32 KiB
    lambda d: d.__setitem__(13, 18),
    lambda d: d.__setitem__(14, 1),  # reserved bytes
    lambda d: struct.pack_into("<I", d, 16, 99),  # first offset not at the end of the table
    lambda d: d.__setitem__(slice(8, 12), (0xFFFFFFFF).to_bytes(4, "little")),  # absurd size, table cannot fit
    lambda d: d.__setitem__(slice(50, 60), b"\xff" * 10),  # first block damaged
])
def test_damaged_headers_are_refused(mut):
    d = _bad(mut)
    assert Z.Cod3Zisofs().probe(io.BytesIO(d), 0, len(d)) is None


def test_damaged_later_block_ends_output_with_a_warning(tmp_path):
    data = (FIX / "mixed.bin.zf").read_bytes()
    ptr = struct.unpack_from("<10I", data, 16)
    # corrupt the second stored block (mixed.bin: block 0 is zeros, block 1 data)
    i = next(i for i in range(1, 8) if ptr[i + 1] - ptr[i] > 100)
    d = bytearray(data)
    d[ptr[i] + 10: ptr[i] + 30] = b"\x00" * 20
    tree = scan_bytes(tmp_path, "bad.zf", bytes(d))
    assert tree.nodes[0].fmt == "zisofs"
    assert any("blocks kept" in w for n in tree.nodes for w in n.meta.get("warnings", []))
    assert sha(ORIG["mixed.bin"]) not in shas(tree)


def test_random_and_zlib_data_do_not_match():
    for blob in (random.Random(1).randbytes(5000), zlib.compress(b"x" * 9000)):
        assert Z.Cod3Zisofs().probe(io.BytesIO(blob), 0, len(blob)) is None
