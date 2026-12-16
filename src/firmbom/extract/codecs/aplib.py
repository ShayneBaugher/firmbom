"""aPLib decompression (Jorgen Ibsen's aPLib, http://ibsensoftware.com/products_aPLib.html).

The stream has no header: the first byte is a literal, then tag bits (most significant bit first, a new tag byte is read
when the previous one is used up) choose among
  ``0``      a literal byte
  ``10``     a match: Elias-gamma coded high offset part (minus 3 after a literal, minus 2 after a match; a value
             below zero means "repeat the last offset"), one low offset byte, a gamma length (plus 2 when the offset is
             under 128 or at least 32000, plus 1 when it is at least 1280)
  ``110``    a byte holding offset (bits 7..1) and length 2 + bit 0; the byte 0 ends the stream
  ``111``    a 4-bit offset: one byte copied from that far back, or a zero byte when the offset is 0.
The layout was checked against ``apultra`` (Emmanuel Marty, https://github.com/emmanuel-marty/apultra, zlib/CC0), whose
output is aPLib compatible, on its own streams (tests/fixtures/cod5/README.md). The stream carries its own end code but no
checksum: callers accept the output only when a stated length or checksum agrees.
"""

from __future__ import annotations

from . import CodecError, OutputLimit, copy_match


class _Bits:
    def __init__(self, data: bytes, pos: int) -> None:
        self.data = data
        self.pos = pos
        self.tag = 0
        self.mask = 0

    def bit(self) -> int:
        if self.mask == 0:
            if self.pos >= len(self.data):
                raise CodecError("aplib: stream ends inside a code")
            self.tag = self.data[self.pos]
            self.pos += 1
            self.mask = 128
        b = 1 if self.tag & self.mask else 0
        self.mask >>= 1
        return b

    def byte(self) -> int:
        if self.pos >= len(self.data):
            raise CodecError("aplib: stream ends inside a code")
        self.pos += 1
        return self.data[self.pos - 1]

    def gamma(self) -> int:
        v = 1
        while True:
            v = (v << 1) + self.bit()
            if not self.bit():
                return v
            if v > 1 << 31:
                raise CodecError("aplib: gamma code too long")


def decompress_ex(data: bytes, max_out: int, offset: int = 0) -> tuple[bytes, int]:
    """(output, input bytes used) of the stream that starts at ``offset`` and ends with its end code."""
    if offset >= len(data):
        raise CodecError("aplib: empty stream")
    if max_out < 1:
        raise OutputLimit("output would pass 0 bytes")
    rd = _Bits(data, offset + 1)
    out = bytearray(data[offset:offset + 1])
    follows = 3
    last = -1
    while True:
        if not rd.bit():
            if len(out) >= max_out:
                raise OutputLimit(f"output would pass {max_out} bytes")
            out.append(rd.byte())
            follows = 3
        elif not rd.bit():
            hi = rd.gamma() - follows
            if hi >= 0:
                last = (hi << 8) | rd.byte()
                length = rd.gamma()
                if last < 128 or last >= 32000:
                    length += 2
                elif last >= 1280:
                    length += 1
            else:
                if last < 0:
                    raise CodecError("aplib: repeat match before any offset")
                length = rd.gamma()
            follows = 2
            copy_match(out, last, length, max_out)
        elif not rd.bit():
            cmd = rd.byte()
            if cmd == 0:
                return bytes(out), rd.pos - offset
            last = cmd >> 1
            follows = 2
            copy_match(out, last, (cmd & 1) + 2, max_out)
        else:
            dist = (rd.bit() << 3) | (rd.bit() << 2) | (rd.bit() << 1) | rd.bit()
            if len(out) >= max_out:
                raise OutputLimit(f"output would pass {max_out} bytes")
            if dist:
                copy_match(out, dist, 1, max_out)
            else:
                out.append(0)
            follows = 3


def decompress(data: bytes, max_out: int) -> bytes:
    return decompress_ex(data, max_out)[0]
