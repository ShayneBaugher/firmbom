"""Round 10: the MAM probe validates the Xpress-Huffman code-length table before claiming."""

from __future__ import annotations

import io
from pathlib import Path

import pytest

from firmbom.extract.codecs import CodecError, msxca
from firmbom.extract.handlers.cod7_mam import Mam

FIX7 = Path(__file__).parent / "fixtures" / "cod7" / "mam"
FIX10 = Path(__file__).parent / "fixtures" / "cod10"
NAMES = ("notepadpp.pf", "superfetch.mam")


def test_probe_rejects_over_subscribed_table():
    # a stray MAM\x04 in a Raspberry Pi start.elf (README.md): the table is over-subscribed
    d = (FIX10 / "rpi_start_elf_mam_slice.bin").read_bytes()
    assert d[16:20] == b"MAM\x04"
    assert Mam().probe(io.BytesIO(d), 16, len(d)) is None
    with pytest.raises(CodecError):
        msxca.check_huffman_header(d[24:280])


@pytest.mark.parametrize("name", NAMES)
def test_probe_accepts_real_files(name):
    d = (FIX7 / name).read_bytes()
    assert Mam().probe(io.BytesIO(d), 0, len(d)) is not None


def test_probe_rejects_incomplete_table_and_random_data():
    d = bytearray((FIX7 / "notepadpp.pf").read_bytes())
    d[8 + 100] = 0  # the code no longer fills the code space
    assert Mam().probe(io.BytesIO(bytes(d)), 0, len(d)) is None
    import random
    r = random.Random(5)
    for _ in range(50):
        blob = b"MAM\x04\x00\x10\x00\x00" + bytes(r.randrange(256) for _ in range(400))
        assert Mam().probe(io.BytesIO(blob), 0, len(blob)) is None
