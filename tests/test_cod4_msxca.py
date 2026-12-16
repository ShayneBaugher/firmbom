"""Microsoft compression codecs against streams written by independent encoders (fixtures/cod4/xca, README there)."""

from __future__ import annotations

import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent / "fixtures" / "cod4"))
from make_xca import text, xpress_compress  # noqa: E402

from firmbom.extract.codecs import CodecError, OutputLimit  # noqa: E402
from firmbom.extract.codecs import msxca as M  # noqa: E402

FIX = Path(__file__).parent / "fixtures" / "cod4" / "xca"
XH_RAW = text(20000, 6)
XP_RAW = text(9000, 8) + b"A" * 3000 + text(6000, 9) + bytes(range(256)) * 20 + b"\0" * 70000 + text(2000, 10)
LZNT_RAW = text(30000, 5)


def test_xpress_huffman_block_written_by_wimlib():
    assert M.xpress_huffman((FIX / "xh1.bin").read_bytes(), len(XH_RAW)) == XH_RAW


def test_lznt1_written_by_the_lznt1_package():
    assert M.lznt1((FIX / "lznt1.bin").read_bytes(), len(LZNT_RAW)) == LZNT_RAW


def test_xpress_written_by_the_test_encoder_and_read_by_dissect():
    comp = (FIX / "xp.bin").read_bytes()
    assert comp == xpress_compress(XP_RAW)
    assert M.xpress(comp, len(XP_RAW)) == XP_RAW


def test_xpress_round_trips_small_and_long_matches():
    r = random.Random(2)
    for data in (b"", b"a", b"abcabcabc" * 3, b"x" * 100000, bytes(r.getrandbits(8) for _ in range(500)) + b"q" * 400):
        assert M.xpress(xpress_compress(data), len(data)) == data


def test_damage_raises_codec_errors_only():
    for fn, name, raw in ((M.xpress_huffman, "xh1", XH_RAW), (M.lznt1, "lznt1", LZNT_RAW), (M.xpress, "xp", XP_RAW)):
        comp = (FIX / f"{name}.bin").read_bytes()
        for cut in (comp[:100], comp[: len(comp) // 2], b"", b"\xff" * 300):
            try:
                out = fn(cut, len(raw))
            except CodecError:
                continue
            assert out != raw
        try:  # a decoder never returns more than the size it was given
            assert len(fn(comp, 10)) <= 10
        except OutputLimit:
            pass


def test_several_huffman_blocks_are_refused():
    with pytest.raises(CodecError):
        M.xpress_huffman((FIX / "xh1.bin").read_bytes(), 70000)


def test_random_bytes_do_not_crash():
    r = random.Random(9)
    for _ in range(40):
        blob = bytes(r.getrandbits(8) for _ in range(r.randrange(0, 700)))
        for fn in (M.xpress_huffman, M.lznt1, M.xpress):
            try:
                fn(blob, 4096)
            except CodecError:
                pass
