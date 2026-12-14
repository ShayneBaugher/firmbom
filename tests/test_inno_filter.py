"""Inno Setup's x86 call filter: decoders against encoders written from the same rules, and the 5.2.0 edge cases."""

from __future__ import annotations

import random
import re

from firmbom.extract.innofilter import BLOCK, decode_5200, decode_before_5200, decode_calls, parse_version


def encode_before_5200(data: bytes) -> bytes:
    buf = bytearray(data)
    i = 0
    while i < len(buf):
        m = re.compile(rb"[\xe8\xe9]").search(buf, i)
        if not m:
            break
        i = m.start()
        if i + 4 < len(buf):
            v = int.from_bytes(buf[i + 1:i + 5], "little")
            buf[i + 1:i + 5] = ((v + i + 5) & 0xFFFFFFFF).to_bytes(4, "little")
            i += 5
        else:
            # a cut-off operand is transformed byte-wise with the same carry rule
            addr = (i + 5) & 0xFFFFFFFF
            for k in range(i + 1, len(buf)):
                addr += buf[k]
                buf[k] = addr & 0xFF
                addr >>= 8
            break
    return bytes(buf)


def encode_5200(data: bytes, flip: bool) -> bytes:
    buf = bytearray(data)
    i = 0
    while i < len(buf):
        m = re.compile(rb"[\xe8\xe9]").search(buf, i)
        if not m:
            break
        i = m.start()
        if BLOCK - (i % BLOCK) < 5:
            i += 1
            continue
        if i + 4 >= len(buf):
            break
        if buf[i + 4] in (0, 0xFF):
            rel = buf[i + 1] | (buf[i + 2] << 8) | (buf[i + 3] << 16)
            hi = buf[i + 4]
            absval = (rel + ((i + 5) & 0xFFFFFF)) & 0xFFFFFF
            buf[i + 1:i + 4] = absval.to_bytes(3, "little")
            if flip and rel & 0x800000:
                buf[i + 4] = hi ^ 0xFF
        i += 5
    return bytes(buf)


def _code(seed, n):
    r = random.Random(seed)
    out = bytearray()
    while len(out) < n:
        k = r.random()
        if k < 0.25:
            rel = r.randrange(-(1 << 20), 1 << 20)
            out += bytes([r.choice((0xE8, 0xE9))]) + (rel & 0xFFFFFFFF).to_bytes(4, "little")
        elif k < 0.3:
            out += bytes([0xE8, 0xE8, 0xE9, 0xE8])
        else:
            out += bytes(r.randrange(256) for _ in range(r.randrange(1, 10)))
    return bytes(out[:n])


def test_before_5200_roundtrip():
    for seed in range(6):
        d = _code(seed, 5000 + seed)
        assert decode_before_5200(encode_before_5200(d)) == d


def test_5200_roundtrip_with_and_without_flip():
    for flip in (False, True):
        for seed in range(6):
            d = _code(seed, 3 * BLOCK + 123 + seed)  # crosses block boundaries
            assert decode_5200(encode_5200(d, flip), flip) == d


def test_5200_leaves_non_calls_and_block_spanning_calls_alone():
    d = bytearray(b"\x90" * 64)
    d[10:15] = b"\xe8\x01\x02\x03\x44"  # top byte neither 00 nor ff: not a call
    assert decode_5200(bytes(d), True) == bytes(d)
    big = bytearray(b"\x90" * (BLOCK + 16))
    big[BLOCK - 3:BLOCK + 2] = b"\xe8\x00\x01\x00\x00"  # spans the 64 KiB boundary
    assert decode_5200(bytes(big), True) == bytes(big)


def test_known_values():
    # absolute 0x1005 at offset 0: displacement 0x1005 - 5 = 0x1000
    assert decode_5200(b"\xe8\x05\x10\x00\x00", False) == b"\xe8\x00\x10\x00\x00"
    assert decode_before_5200(b"\xe8\x05\x10\x00\x00") == b"\xe8\x00\x10\x00\x00"
    # backwards: top byte ff, flipped to 00 by 5.3.9+ when bit 23 of the restored displacement is set
    enc = encode_5200(b"\x90" * 8 + b"\xe8\xf0\xff\xff\xff", True)
    assert decode_5200(enc, True) == b"\x90" * 8 + b"\xe8\xf0\xff\xff\xff"


def test_hostile_inputs():
    for d in (b"", b"\xe8", b"\xe8\xe8\xe8", b"\xe9\x00\x00", bytes([0xE8]) * 100000):
        for v in ((5, 1, 5), (5, 2, 0), (5, 5, 7), (6, 4, 0)):
            assert len(decode_calls(d, v)) == len(d)
    assert parse_version("5.5.7") == (5, 5, 7) and parse_version("6.7") == (6, 7, 0)
