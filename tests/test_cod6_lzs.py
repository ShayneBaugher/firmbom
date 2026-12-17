"""LZS (QIC-154 / RFC 1967 / RFC 2395) decoder: hand-assembled streams and a spec-driven encoder."""

from __future__ import annotations

import random

import pytest

from firmbom.extract.codecs import CodecError, OutputLimit, lzs


def bits(s: str) -> bytes:
    s = s.replace(" ", "")
    s += "0" * (-len(s) % 8)
    return bytes(int(s[i:i + 8], 2) for i in range(0, len(s), 8))


END = "110000000"


def lit(c: int) -> str:
    return "0" + format(c, "08b")


def length_bits(n: int) -> str:
    if n <= 4:
        return {2: "00", 3: "01", 4: "10"}[n]
    if n <= 7:
        return {5: "1100", 6: "1101", 7: "1110"}[n]
    n -= 8
    s = "1111"
    while n >= 15:
        s += "1111"
        n -= 15
    return s + format(n, "04b")


def match(offset: int, n: int) -> str:
    off = "1" + format(offset, "07b") if offset < 128 else "0" + format(offset, "011b")
    return "1" + off + length_bits(n)


def test_rfc_length_table_rows():
    # RFC 2395 section 2.2 length codes
    rows = {2: "00", 3: "01", 4: "10", 5: "1100", 6: "1101", 7: "1110", 8: "11110000", 9: "11110001", 14: "11110110",
            15: "11110111", 22: "11111110", 23: "111111110000", 24: "111111110001"}
    for n, code in rows.items():
        assert length_bits(n) == code


def test_literals_and_end_marker():
    out, used = lzs.decompress(bits(lit(0x41) + lit(0x42) + END) + b"\xaa\xbb")
    assert out == b"AB" and used == 4


def test_empty_stream_is_just_the_end_marker():
    assert lzs.decompress(bits(END)) == (b"", 2)


def test_matches_short_long_overlapping():
    s = lit(ord("a")) + lit(ord("b")) + match(2, 6) + match(1, 3) + END   # ababababab? a b ababab bbb
    assert lzs.decompress(bits(s))[0] == b"ab" + b"ababab" + b"bbb"
    big = "".join(lit(i) for i in range(200)) + match(150, 40) + match(1, 30) + END
    out, _ = lzs.decompress(bits(big))
    assert out[200:240] == bytes(range(50, 90)) and out[240:] == bytes([89]) * 30


def test_random_roundtrip_with_reference_semantics():
    rng = random.Random(5)
    for _ in range(40):
        data = bytearray()
        s = ""
        for _ in range(rng.randrange(1, 60)):
            if data and rng.random() < 0.5:
                off = rng.randint(1, min(len(data), 2047))
                ln = rng.randint(2, 70)
                s += match(off, ln)
                for _ in range(ln):
                    data.append(data[-off])
            else:
                c = rng.getrandbits(8)
                s += lit(c)
                data.append(c)
        assert lzs.decompress(bits(s + END))[0] == bytes(data)


@pytest.mark.parametrize("stream", [
    bits(lit(65)),                       # no end marker
    bits(lit(65) + "1"),                 # cut inside a match
    bits(match(5, 3) + END),             # offset before the start
    bits(lit(65) + "1" + "0" + "0" * 11 + "00" + END),   # zero 11-bit offset
    b"",
])
def test_bad_streams(stream):
    with pytest.raises(CodecError):
        lzs.decompress(stream)


def test_output_limit_and_runaway_length():
    with pytest.raises(OutputLimit):
        lzs.decompress(bits(lit(1) + match(1, 5000) + END), max_out=100)
    with pytest.raises(CodecError):
        lzs.decompress(bits(lit(1) + "1" + "1" + "0000001" + "1111" + "1111" * 100000))


def test_every_prefix_of_a_good_stream_is_rejected_or_ends_cleanly():
    good = bits(lit(1) + lit(2) + match(2, 9) + END)
    for k in range(len(good)):
        try:
            lzs.decompress(good[:k])
        except CodecError:
            pass