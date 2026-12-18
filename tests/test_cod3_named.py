"""bzip3 is named (frame checked, content not decoded): streams written by bzip3 1.4.0."""

from __future__ import annotations

import io
import random
import struct
from pathlib import Path

import pytest
from test_cod_support import root_warnings, scan_bytes

from firmbom.extract.handlers import cod3_named as N

FIX = Path(__file__).parent / "fixtures" / "cod3" / "bzip3"
# (block size, blocks, uncompressed bytes) as bzip3 1.4.0 wrote them (see tests/fixtures/cod3/README.md)
EXPECT = {"text": (1 << 20, 1, 574890), "small": (1 << 20, 1, 12), "empty": (1 << 20, 0, 0), "random": (1 << 20, 1, 150000),
          "runs": (1 << 20, 1, 135300)}


def probe(data: bytes):
    return N.Bzip3().probe(io.BytesIO(data), 0, len(data))


@pytest.mark.parametrize("name", sorted(EXPECT))
def test_streams_are_named_with_their_frame_facts(tmp_path, name):
    data = (FIX / f"{name}.bz3").read_bytes()
    m = probe(data)
    assert m is not None and m.length == len(data)
    assert (m.info["block_size"], m.info["blocks"], m.info["uncompressed_size"]) == EXPECT[name]
    tree = scan_bytes(tmp_path, f"{name}.bz3", data)
    assert tree.nodes[0].fmt == "bzip3"
    # round 10 (cod10_bzip3) opens streams up to 4 MiB; the frame-only handler still names larger ones
    assert tree.nodes[0].extracted or any("not decoded" in w for w in root_warnings(tree))


def test_multi_block_streams_count_every_block():
    for name, blocks in (("multi", 4), ("multi_b2", 2)):
        data = (FIX / f"{name}.bz3").read_bytes()
        m = probe(data)
        assert (m.info["blocks"], m.info["uncompressed_size"], m.length) == (blocks, 3204450, len(data))


def test_cut_stream_is_named_and_flagged():
    data = (FIX / "text.bz3").read_bytes()
    m = probe(data[:-100])
    assert m is not None and m.info["complete"] is False and m.length is None


def test_trailing_bytes_are_not_part_of_the_stream():
    data = (FIX / "text.bz3").read_bytes()
    m = probe(data + b"\x00" * 3)
    assert m is None or m.length != len(data) + 3


@pytest.mark.parametrize("mut", [
    lambda d: d.__setitem__(slice(5, 9), struct.pack("<I", 100)),  # block size below 65 KiB
    lambda d: d.__setitem__(slice(5, 9), struct.pack("<I", 1 << 30)),  # above 511 MiB
    lambda d: d.__setitem__(slice(9, 13), struct.pack("<I", 1 << 30)),  # compressed size beyond the bound
    lambda d: d.__setitem__(slice(13, 17), struct.pack("<I", 0)),  # empty original size
    lambda d: d.__setitem__(slice(13, 17), struct.pack("<I", 2 << 20)),  # larger than the block size
    lambda d: d.__setitem__(0, 0x43),  # magic
])
def test_damaged_frames_are_refused(mut):
    d = bytearray((FIX / "text.bz3").read_bytes())
    mut(d)
    assert probe(bytes(d)) is None


def test_random_data_with_the_magic_is_refused():
    r = random.Random(2)
    for _ in range(200):
        blob = b"BZ3v1" + bytes(r.getrandbits(8) for _ in range(300))
        assert probe(blob) is None
