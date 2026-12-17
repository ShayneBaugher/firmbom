"""LZS (Stac) decompression as in ANSI X3.241-1994 / QIC-154, RFC 1967 section 2 and RFC 2395 section 2.2.

Bit stream, most significant bit first:

    <stream>  := { <literal> | <match> } <end marker>
    <literal> := 0 <8 bits>
    <match>   := 1 <offset> <length>
    <offset>  := 1 <7 bits>   (1..127)  |  0 <11 bits>  (1..2047)
    <length>  := 00=2 01=3 10=4 1100=5 1101=6 1110=7, then 1111 <nibble>: 8 + nibble, and while a nibble is 1111
                 another nibble follows (8 + 15 + ... + last nibble)
    <end>     := 110000000   (a match with a 7-bit offset of 0); trailing bits and bytes are padding

Matches may overlap their own output. The window is 2047 bytes; an offset past the data written so far is an error.
Verification: the stream must end with the end marker (so a cut stream is rejected). There is no checksum in the format,
so callers that have a length or CRC (the embedding format) must check it themselves.
"""

from __future__ import annotations

from . import CodecError, OutputLimit

_SHORT = {0: 2, 1: 3, 2: 4}


class LzsError(CodecError):
    pass


def decompress(data: bytes, max_out: int | None = None) -> tuple[bytes, int]:
    """Decode one LZS stream. Returns (output, bytes of ``data`` used up to and including the end marker's byte)."""
    out = bytearray()
    acc = 0
    nbits = 0
    pos = 0
    n = len(data)

    def take(k: int) -> int:
        nonlocal acc, nbits, pos
        while nbits < k:
            if pos >= n:
                raise LzsError("stream ends before the end marker")
            acc = (acc << 8) | data[pos]
            pos += 1
            nbits += 8
        nbits -= k
        v = (acc >> nbits) & ((1 << k) - 1)
        acc &= (1 << nbits) - 1
        return v

    while True:
        if not take(1):
            out.append(take(8))
            if max_out is not None and len(out) > max_out:
                raise OutputLimit("LZS output limit")
            continue
        short = take(1)
        offset = take(7) if short else take(11)
        if offset == 0:
            if short:
                return bytes(out), pos
            raise LzsError("zero 11-bit offset")
        pre = take(2)
        if pre < 3:
            length = _SHORT[pre]
        else:
            nib = take(2)
            if nib < 3:
                length = 5 + nib
            else:
                length = 8
                while True:
                    q = take(4)
                    length += q
                    if q != 15:
                        break
                    if length > 1 << 20:
                        raise LzsError("implausible match length")
        if offset > len(out):
            raise LzsError("match offset before the start of the data")
        if max_out is not None and len(out) + length > max_out:
            raise OutputLimit("LZS output limit")
        start = len(out) - offset
        if offset >= length:
            out += out[start:start + length]
        else:
            for i in range(length):
                out.append(out[start + i])
