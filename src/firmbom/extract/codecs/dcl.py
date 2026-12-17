"""PKWARE Data Compression Library "implode" (DCL, zip method 10, also MPQ's PKWARE compression).

Format (the description in Mark Adler's ``blast.c`` comments, zlib/contrib/blast, and PKWARE's APPNOTE section on
method 10; the Huffman length tables below are the format's constants): byte 0 is 0 (literals stored as 8 bits) or 1
(literals Huffman coded), byte 1 is 4, 5 or 6, the number of low distance bits (dictionary of 1024, 2048 or 4096
bytes). Then, bits taken from the least significant end of each byte: a flag bit, 0 for a literal and 1 for a match.
A match is a length code (a Huffman symbol 0-15 giving a base and extra bits), then a distance: a 6-bit-class Huffman
symbol followed by 2 low bits when the length is 2, or the dictionary's low bits otherwise. Length 519 ends the stream.
Huffman codes are canonical and read bit-inverted (the shortest code is all ones).
"""

from __future__ import annotations

from . import CodecError, OutputLimit

LIT_LEN = bytes([
    11, 124, 8, 7, 28, 7, 188, 13, 76, 4, 10, 8, 12, 10, 12, 10, 8, 23, 8, 9, 7, 6, 7, 8, 7, 6, 55, 8, 23, 24, 12, 11, 7,
    9, 11, 12, 6, 7, 22, 5, 7, 24, 6, 11, 9, 6, 7, 22, 7, 11, 38, 7, 9, 8, 25, 11, 8, 11, 9, 12, 8, 12, 5, 38, 5, 38, 5,
    11, 7, 5, 6, 21, 6, 10, 53, 8, 7, 24, 10, 27, 44, 253, 253, 253, 252, 252, 252, 13, 12, 45, 12, 45, 12, 61, 12, 45,
    44, 173])
LEN_LEN = bytes([2, 35, 36, 53, 38, 23])
DIST_LEN = bytes([2, 20, 53, 230, 247, 151, 248])
BASE = (3, 2, 4, 5, 6, 7, 8, 9, 10, 12, 16, 24, 40, 72, 136, 264)
EXTRA = (0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8)
END = 519
MAXBITS = 13


def _table(rep: bytes) -> dict[tuple[int, int], int]:
    """(length, code as read bit-inverted) -> symbol for the run-length coded list of code lengths."""
    lengths: list[int] = []
    for b in rep:
        lengths += [b & 15] * ((b >> 4) + 1)
    count = [0] * (MAXBITS + 1)
    for ln in lengths:
        count[ln] += 1
    order = sorted((ln, sym) for sym, ln in enumerate(lengths) if ln)
    table: dict[tuple[int, int], int] = {}
    code = first = idx = 0
    for ln in range(1, MAXBITS + 1):
        code = first
        for k in range(count[ln]):
            table[(ln, code + k)] = order[idx + k][1]
        idx += count[ln]
        first = (first + count[ln]) << 1
    return table


LIT_TABLE, LEN_TABLE, DIST_TABLE = _table(LIT_LEN), _table(LEN_LEN), _table(DIST_LEN)


def explode(data: bytes, max_out: int) -> tuple[bytes, int]:
    """(decoded bytes, input bytes used). The stream ends at its own end code; ``max_out`` bounds the output."""
    if len(data) < 2 or data[0] > 1 or not 4 <= data[1] <= 6:
        raise CodecError("not a PKWARE DCL stream (header bytes)")
    lit, dict_bits = data[0], data[1]
    n = len(data)
    pos = 2
    acc = nacc = 0
    out = bytearray()

    def bits(k: int) -> int:
        nonlocal acc, nacc, pos
        while nacc < k:
            if pos >= n:
                raise CodecError("DCL stream cut short")
            acc |= data[pos] << nacc
            pos += 1
            nacc += 8
        v = acc & ((1 << k) - 1)
        acc >>= k
        nacc -= k
        return v

    def huff(table: dict) -> int:
        code = 0
        for ln in range(1, MAXBITS + 1):
            code = (code << 1) | (bits(1) ^ 1)
            sym = table.get((ln, code))
            if sym is not None:
                return sym
        raise CodecError("DCL invalid Huffman code")

    while True:
        if bits(1):
            sym = huff(LEN_TABLE)
            length = BASE[sym] + bits(EXTRA[sym])
            if length == END:
                break
            low = 2 if length == 2 else dict_bits
            dist = (huff(DIST_TABLE) << low | bits(low)) + 1
            if dist > len(out):
                raise CodecError("DCL match before the start of the output")
            if len(out) + length > max_out:
                raise OutputLimit(f"DCL output passes {max_out} bytes")
            if dist >= length:
                out += out[-dist:len(out) - dist + length]
            else:
                for _ in range(length):
                    out.append(out[-dist])
        else:
            if len(out) >= max_out:
                raise OutputLimit(f"DCL output passes {max_out} bytes")
            out.append(huff(LIT_TABLE) if lit else bits(8))
    return bytes(out), pos


def decompress(data: bytes, max_out: int) -> bytes:
    return explode(data, max_out)[0]
