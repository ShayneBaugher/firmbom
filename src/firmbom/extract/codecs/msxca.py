"""Microsoft compression: LZNT1 (NTFS), Xpress (LZ77 plain) and Xpress-Huffman, written from the public Open
Specification [MS-XCA] (https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xca/, sections 2.1 to 2.4).

None of the three has a checksum or an end marker: the caller supplies the exact uncompressed size and accepts the result
only when a length, a checksum or a validated inner format agrees.

* ``lznt1(data, out_size)``: 4 KiB chunks, each ``u16`` header (bits 0-11 chunk length - 3, bit 15 set when compressed),
  eight-item groups behind a flag byte (bit set: a 16-bit match whose offset/length split follows the position inside
  the chunk). A zero header ends the stream.
* ``xpress(data, out_size)``: 32-bit flag words (most significant bit first), a literal byte or a 16-bit match
  (offset = value >> 3 + 1, length = value & 7; 7 pulls a shared 4-bit nibble, then a byte, a 16-bit and a 32-bit
  value for longer matches).
* ``xpress_huffman(data, out_size)``: one block of up to 64 KiB of output: 256 bytes of 4-bit code lengths for 512
  symbols, then 16-bit little-endian words read most significant bit first. A symbol below 256 is a literal; the others
  encode ``(offset bits << 4) | length`` and long lengths come from whole bytes read in line with the words. Streams of
  several blocks are refused (see the function).

Verified against independent implementations: Xpress-Huffman blocks written by wimlib 1.14.4, LZNT1 written by the
``lznt1`` 0.2 package and read by libfwnt and dissect.util, Xpress streams written by the test encoder and read by
libfwnt and dissect.util (``tests/fixtures/cod4/README.md``).
"""

from __future__ import annotations

from typing import Callable

from . import CodecError, OutputLimit

BLOCK = 1 << 16


def lznt1(data: bytes, out_size: int, *, stop_at_end: bool = True) -> bytes:
    out = bytearray()
    i, n = 0, len(data)
    while i + 2 <= n and len(out) < out_size:
        h = data[i] | (data[i + 1] << 8)
        if h == 0:
            break
        if (h >> 12) & 7 != 3:
            raise CodecError("LZNT1 chunk signature")
        i += 2
        end = i + (h & 0xFFF) + 1
        if end > n:
            raise CodecError("LZNT1 chunk cut short")
        if not h & 0x8000:
            out += data[i:end]
            i = end
            continue
        base = len(out)
        while i < end:
            flags = data[i]
            i += 1
            for bit in range(8):
                if i >= end:
                    break
                if not flags >> bit & 1:
                    out.append(data[i])
                    i += 1
                    continue
                if i + 2 > end:
                    raise CodecError("LZNT1 token cut short")
                tok = data[i] | (data[i + 1] << 8)
                i += 2
                pos = len(out) - base
                bits, v = 12, pos - 1
                while v >= 0x10 and bits > 4:
                    v >>= 1
                    bits -= 1
                dist = (tok >> bits) + 1
                length = (tok & ((1 << bits) - 1)) + 3
                if dist > pos:
                    raise CodecError("LZNT1 match before the start of its chunk")
                if len(out) + length > out_size:
                    raise OutputLimit(f"LZNT1 output passes {out_size} bytes")
                chunk = bytes(out[-dist:])
                reps, rem = divmod(length, dist)
                out += chunk * reps + chunk[:rem]
        if len(out) - base > 4096:
            raise CodecError("LZNT1 chunk expands past 4096 bytes")
        if len(out) > out_size:
            raise OutputLimit(f"LZNT1 output passes {out_size} bytes")
    return bytes(out)


def xpress(data: bytes, out_size: int) -> bytes:
    out = bytearray()
    n = len(data)
    pos = 0
    flags = nflags = 0
    nib_at = -1
    while len(out) < out_size:
        if nflags == 0:
            if pos + 4 > n:
                raise CodecError("Xpress stream cut short")
            flags = int.from_bytes(data[pos:pos + 4], "little")
            pos += 4
            nflags = 32
        bit = flags >> 31 & 1
        flags = (flags << 1) & 0xFFFFFFFF
        nflags -= 1
        if not bit:
            if pos >= n:
                raise CodecError("Xpress stream cut short")
            out.append(data[pos])
            pos += 1
            continue
        if pos + 2 > n:
            raise CodecError("Xpress stream cut short")
        m = data[pos] | (data[pos + 1] << 8)
        pos += 2
        dist, length = (m >> 3) + 1, m & 7
        if length == 7:
            if nib_at < 0:
                if pos >= n:
                    raise CodecError("Xpress stream cut short")
                nib_at = pos
                length = data[pos] & 15
                pos += 1
            else:
                length = data[nib_at] >> 4
                nib_at = -1
            if length == 15:
                if pos >= n:
                    raise CodecError("Xpress stream cut short")
                length = data[pos]
                pos += 1
                if length == 255:
                    if pos + 2 > n:
                        raise CodecError("Xpress stream cut short")
                    length = data[pos] | (data[pos + 1] << 8)
                    pos += 2
                    if length == 0:
                        if pos + 4 > n:
                            raise CodecError("Xpress stream cut short")
                        length = int.from_bytes(data[pos:pos + 4], "little")
                        pos += 4
                    length -= 15 + 7
                length += 15
            length += 7
        length += 3
        if dist > len(out):
            raise CodecError("Xpress match before the start of the output")
        if len(out) + length > out_size:
            raise OutputLimit(f"Xpress output passes {out_size} bytes")
        if dist >= length:
            out += out[-dist:len(out) - dist + length]
        else:
            chunk = bytes(out[-dist:])
            reps, rem = divmod(length, dist)
            out += chunk * reps + chunk[:rem]
    return bytes(out)


def check_huffman_header(table: bytes) -> int:
    """Validate the 256-byte code-length table that opens an Xpress-Huffman block; returns the number of coded symbols.

    Windows and wimlib encoders write complete prefix codes (the lengths fill the code space exactly); a lone symbol is
    the only exception. An over-subscribed or incomplete table raises ``CodecError``."""
    if len(table) < 256:
        raise CodecError("Xpress-Huffman block header cut short")
    kraft = used = 0
    for b in table[:256]:
        for ln in (b & 15, b >> 4):
            if ln:
                kraft += 1 << (15 - ln)
                used += 1
    if used == 0:
        raise CodecError("Xpress-Huffman table codes no symbol")
    if kraft > 1 << 15:
        raise CodecError("Xpress-Huffman code is over-subscribed")
    if kraft != 1 << 15 and used > 1:
        raise CodecError("Xpress-Huffman code is incomplete")
    return used


def _table(lens: list[int]) -> list[int]:
    """15-bit lookup table: entry = symbol << 4 | length (0: unused code)."""
    table = [0] * (1 << 15)
    code = 0
    for ln in range(1, 16):
        for sym in range(512):
            if lens[sym] != ln:
                continue
            span = 1 << (15 - ln)
            start = code << (15 - ln)
            if start + span > 1 << 15:
                raise CodecError("Xpress-Huffman code is over-subscribed")
            table[start:start + span] = [(sym << 4) | ln] * span
            code += 1
        code <<= 1
    return table


def _block(data: bytes, pos: int, out: bytearray, end: int, cross: int = 0,
           check: Callable[[], None] | None = None) -> tuple[int, int]:
    """Decode one block into ``out`` until it holds ``end`` bytes; (input position, unused bits in the window).

    With ``cross`` (the total output size) the last match of the block may run past ``end`` (Windows encoders do that in\n    multi-block streams) but never past ``cross``. ``check`` (the caller's time and size check) is called at the start of the block and every 16,384
    symbols; it may raise, and has no other effect on the output."""
    n = len(data)
    if pos + 256 > n:
        raise CodecError("Xpress-Huffman block header cut short")
    lens = [0] * 512
    for k in range(256):
        b = data[pos + k]
        lens[2 * k], lens[2 * k + 1] = b & 15, b >> 4
    table = _table(lens)
    pos += 256

    def word(p: int) -> int:
        return data[p] | (data[p + 1] << 8) if p + 1 < n else 0

    bitbuf = (word(pos) << 16) | word(pos + 2)
    pos += 4
    left = 32
    ticks = 0
    if check is not None:
        check()
    while len(out) < end:
        ticks += 1
        if check is not None and not ticks & 0x3FFF:
            check()
        if pos > n + 8:
            raise CodecError("Xpress-Huffman stream cut short")
        e = table[(bitbuf >> 17) & 0x7FFF]
        ln = e & 15
        if ln == 0:
            raise CodecError("Xpress-Huffman invalid code")
        sym = e >> 4
        bitbuf = (bitbuf << ln) & 0xFFFFFFFF
        left -= ln
        if left < 16:
            bitbuf |= word(pos) << (16 - left)
            pos += 2
            left += 16
        if sym < 256:
            out.append(sym)
            continue
        sym -= 256
        length, obits = sym & 15, sym >> 4
        if length == 15:
            if pos >= n:
                raise CodecError("Xpress-Huffman stream cut short")
            length = data[pos]
            pos += 1
            if length == 255:
                if pos + 2 > n:
                    raise CodecError("Xpress-Huffman stream cut short")
                length = data[pos] | (data[pos + 1] << 8)
                pos += 2
                if length == 0:
                    if pos + 4 > n:
                        raise CodecError("Xpress-Huffman stream cut short")
                    length = int.from_bytes(data[pos:pos + 4], "little")
                    pos += 4
            else:
                length += 15
        length += 3
        dist = (1 << obits) | (bitbuf >> (32 - obits) if obits else 0)
        bitbuf = (bitbuf << obits) & 0xFFFFFFFF
        left -= obits
        if left < 16:
            bitbuf |= word(pos) << (16 - left)
            pos += 2
            left += 16
        if dist > len(out):
            raise CodecError("Xpress-Huffman match before the start of the output")
        if len(out) + length > (cross or end):
            raise CodecError("Xpress-Huffman match crosses its block")
        if dist >= length:
            out += out[-dist:len(out) - dist + length]
        else:
            chunk = bytes(out[-dist:])
            reps, rem = divmod(length, dist)
            out += chunk * reps + chunk[:rem]
    return pos, left


def xpress_huffman(data: bytes, out_size: int, check: Callable[[], None] | None = None) -> bytes:
    """Xpress-Huffman: one block (``out_size`` at most 65536, the unit WIM and NTFS-WOF chunks use) or a Windows
    multi-block stream (Prefetch, SuperFetch and hibernation data), where each block holds 64 KiB of output.

    In a multi-block stream a block starts at the input position where the previous one stopped (no padding; the
    prefetched window bits are not rewound) and its last match may run past the 64 KiB mark. Nothing fixes whether the
    next block then ends 64 KiB after the previous block's real end or at the next multiple of 64 KiB (the only
    Windows-written sample seen ended before the difference showed), so both are tried and the result is accepted only
    when it has exactly ``out_size`` bytes and uses exactly all of ``data``."""
    if out_size <= BLOCK:
        out = bytearray()
        _block(data, 0, out, out_size, check=check)
        return bytes(out)
    last: CodecError | None = None
    for absolute in (False, True):
        out, pos = bytearray(), 0
        try:
            while len(out) < out_size:
                base = len(out) // BLOCK * BLOCK if absolute else len(out)
                pos, _left = _block(data, pos, out, min(out_size, base + BLOCK), cross=out_size, check=check)
        except CodecError as e:
            last = e
            continue
        if len(out) == out_size and pos == len(data):
            return bytes(out)
        last = CodecError(f"Xpress-Huffman multi-block stream decodes to {len(out)} bytes using {pos} of {len(data)}")
    raise last or CodecError("Xpress-Huffman multi-block stream")