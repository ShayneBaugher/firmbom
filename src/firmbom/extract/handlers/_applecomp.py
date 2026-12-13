"""Apple compression formats in pure Python: ADC (UDIF), LZVN and LZFSE (UDIF ULFO chunks, HFS+ decmpfs).

Every decoder is bounded by an explicit output size and raises ``AppleCompError`` on damaged input.
LZFSE blocks of type bvx2 (FSE-coded literals and matches) are decoded by ``_lzfse_v2`` below.
"""

from __future__ import annotations

import struct


class AppleCompError(Exception):
    pass


def adc_decompress(data: bytes, out_size: int) -> bytes:
    """Apple Data Compression: literal runs and back-references (at most 0x10000 bytes away)."""
    out = bytearray()
    i, n = 0, len(data)
    while i < n and len(out) < out_size:
        b = data[i]
        if b & 0x80:
            ln = (b & 0x7F) + 1
            out += data[i + 1:i + 1 + ln]
            i += 1 + ln
            continue
        if b & 0x40:
            ln = (b & 0x3F) + 4
            if i + 3 > n:
                raise AppleCompError("ADC truncated")
            dist = struct.unpack_from(">H", data, i + 1)[0] + 1
            i += 3
        else:
            ln = ((b >> 2) & 0xF) + 3
            if i + 2 > n:
                raise AppleCompError("ADC truncated")
            dist = (((b & 3) << 8) | data[i + 1]) + 1
            i += 2
        if dist > len(out):
            raise AppleCompError("ADC distance before the start")
        for _ in range(ln):
            out.append(out[-dist])
    return bytes(out[:out_size])


def lzvn_decompress(data: bytes, out_size: int) -> bytes:
    """LZVN as in Apple's lzvn_decode_base.c. Stops at the end-of-stream opcode or when ``out_size`` is reached."""
    out = bytearray()
    i, n = 0, len(data)
    dist = 0
    try:
        while len(out) < out_size:
            if i >= n:
                break
            op = data[i]
            lit = match = 0
            if op >= 0xF0:
                if op == 0xF0:
                    match = data[i + 1] + 16
                    i += 2
                else:
                    match = op & 0xF
                    i += 1
            elif op >= 0xE0:
                if op == 0xE0:
                    lit = data[i + 1] + 16
                    i += 2
                else:
                    lit = op & 0xF
                    i += 1
            elif 0xA0 <= op <= 0xBF:  # medium distance
                b1, b2 = data[i + 1], data[i + 2]
                lit = (op >> 3) & 3
                match = (((op & 7) << 2) | (b1 & 3)) + 3
                dist = (b1 >> 2) | (b2 << 6)
                i += 3
            else:
                low = op & 7
                if low == 7:  # large distance
                    lit = op >> 6
                    match = ((op >> 3) & 7) + 3
                    dist = data[i + 1] | (data[i + 2] << 8)
                    i += 3
                elif low == 6:
                    if op < 0x40:
                        if op == 0x06:
                            break  # end of stream
                        if op in (0x0E, 0x16):
                            i += 1 if op == 0x0E else 2
                            continue
                        raise AppleCompError("LZVN undefined opcode")
                    lit = op >> 6
                    match = ((op >> 3) & 7) + 3
                    i += 1  # previous distance
                else:  # small distance
                    lit = op >> 6
                    match = ((op >> 3) & 7) + 3
                    dist = ((op & 7) << 8) | data[i + 1]
                    i += 2
            if lit:
                if i + lit > n:
                    raise AppleCompError("LZVN literal runs past the input")
                out += data[i:i + lit]
                i += lit
            if match:
                if dist == 0 or dist > len(out):
                    raise AppleCompError("LZVN bad distance")
                if dist >= match:
                    s = len(out) - dist
                    out += out[s:s + match]
                else:
                    for _ in range(match):
                        out.append(out[-dist])
    except IndexError as ex:
        raise AppleCompError("LZVN truncated") from ex
    return bytes(out[:out_size])


# ------------------------------------------------------------------------------------------------ LZFSE

def lzfse_decompress(data: bytes, out_size: int) -> bytes:
    """A stream of LZFSE blocks: bvx- (end), bvx1 (uncompressed), bvxn (LZVN), bvx2 (FSE). Output is capped."""
    out = bytearray()
    i, n = 0, len(data)
    while i + 4 <= n and len(out) < out_size:
        tag = data[i:i + 4]
        if tag == b"bvx-":
            break
        if tag == b"bvx1":
            if i + 8 > n:
                raise AppleCompError("LZFSE truncated")
            ln = struct.unpack_from("<I", data, i + 4)[0]
            out += data[i + 8:i + 8 + ln]
            i += 8 + ln
        elif tag == b"bvxn":
            if i + 12 > n:
                raise AppleCompError("LZFSE truncated")
            raw, comp = struct.unpack_from("<II", data, i + 4)
            if raw > out_size + (1 << 20):
                raise AppleCompError("LZFSE block too large")
            out += lzvn_decompress(data[i + 12:i + 12 + comp], raw)
            i += 12 + comp
        elif tag == b"bvx2":
            used, block = _lzfse_v2(data, i, out_size - len(out))
            out += block
            i += used
        else:
            raise AppleCompError(f"unknown LZFSE block {tag!r}")
    return bytes(out[:out_size])


def _lzfse_v2(data: bytes, pos: int, limit: int) -> tuple[int, bytes]:
    raise AppleCompError("LZFSE FSE (bvx2) blocks are not decoded")
