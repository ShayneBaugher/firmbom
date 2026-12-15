"""LZSS decoder: Haruhiko Okumura's ``LZSS.C`` parameters plus a parameterised variant.

Okumura's LZSS (1989, public domain; the layout is described in his "Data Compression" pages, and many firmware
loaders reuse it): a ring buffer of ``N = 4096`` bytes filled with spaces (0x20), the write position starting at
``N - F`` with ``F = 18``. Groups of eight items follow a flag byte (least significant bit first): a set bit is a literal
byte, a clear bit is a two-byte match ``p0 p1`` with the ring position ``p0 | (p1 & 0xF0) << 4`` and the length
``(p1 & 0x0F) + threshold + 1`` (so 3 to 18). A match names an *absolute ring position*, not a distance, so matches may
read the initial fill. The stream carries no length or checksum; callers pass ``out_size`` when the container states one.

``decompress`` takes the defaults; ``decompress_with`` takes every parameter (ring size, length width, threshold,
initial fill, start position, flag polarity and bit order, the byte layout of a match) for the many variants.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import CodecError, OutputLimit


@dataclass(frozen=True)
class Params:
    index_bits: int = 12          # ring buffer of 2**index_bits bytes
    length_bits: int = 4          # bits of the stored length
    threshold: int = 2            # stored length + threshold + 1 = match length
    init_fill: int = 0x20         # initial ring contents
    start: int | None = None      # ring write position at the start (default: size - max match length)
    literal_flag: int = 1         # flag bit value that marks a literal
    msb_first: bool = False       # flag bits are consumed from bit 7 down
    layout: str = "okumura"       # "okumura", "be" (index high, length low) or "le" (the same word, little endian)
    relative: bool = False        # the stored index is a distance (1 = previous byte), not a ring position

    @property
    def size(self) -> int:
        return 1 << self.index_bits

    @property
    def max_match(self) -> int:
        return (1 << self.length_bits) - 1 + self.threshold + 1


OKUMURA = Params()


def decompress(data: bytes, max_out: int, out_size: int | None = None) -> bytes:
    return decompress_with(data, max_out, OKUMURA, out_size)


def decompress_with(data: bytes, max_out: int, p: Params, out_size: int | None = None) -> bytes:
    if p.index_bits + p.length_bits > 16 or p.index_bits < 4 or p.length_bits < 1:
        raise CodecError("lzss: unsupported parameters")
    if p.layout not in ("okumura", "be", "le") or (p.layout == "okumura" and (p.index_bits, p.length_bits) != (12, 4)):
        raise CodecError("lzss: unsupported layout")
    limit = max_out if out_size is None else min(max_out, out_size)
    if out_size is not None and out_size > max_out:
        raise OutputLimit(f"output of {out_size} bytes would pass {max_out}")
    n = len(data)
    size = p.size
    mask = size - 1
    ring = bytearray([p.init_fill & 0xFF]) * size
    r = (size - p.max_match if p.start is None else p.start) & mask
    out = bytearray()
    ip = 0
    lmask = (1 << p.length_bits) - 1
    while ip < n and len(out) < limit:
        flags = data[ip]
        ip += 1
        for bit in range(8):
            if ip >= n or len(out) >= limit:
                break
            set_ = (flags >> (7 - bit if p.msb_first else bit)) & 1
            if set_ == p.literal_flag:
                c = data[ip]
                ip += 1
                if len(out) >= max_out:
                    raise OutputLimit(f"output would pass {max_out} bytes")
                out.append(c)
                ring[r] = c
                r = (r + 1) & mask
                continue
            if ip + 2 > n:
                raise CodecError("lzss: truncated match")
            b0, b1 = data[ip], data[ip + 1]
            ip += 2
            if p.layout == "okumura":
                pos = b0 | ((b1 & 0xF0) << 4)
                length = (b1 & 0x0F) + p.threshold + 1
            else:
                word = (b0 << 8 | b1) if p.layout == "be" else (b1 << 8 | b0)
                pos = word >> p.length_bits
                length = (word & lmask) + p.threshold + 1
            if p.relative:
                if pos == 0 or pos > len(out):
                    raise CodecError("lzss: match distance outside the decoded data")
                pos = (r - pos) & mask
            for k in range(length):
                if len(out) >= limit:
                    break
                c = ring[(pos + k) & mask]
                out.append(c)
                ring[r] = c
                r = (r + 1) & mask
    if out_size is not None and len(out) < out_size:
        raise CodecError("lzss: input ends before the declared output size")
    return bytes(out)
