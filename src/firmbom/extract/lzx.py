"""LZX decompression as used in Microsoft Cabinet folders (window 2^15..2^21, 32 KiB frames).

The bit stream is a sequence of 16-bit little-endian words read most-significant bit first. A stream
starts with the Intel E8 translation flag (and translation size); then blocks: type (verbatim, aligned
offset, uncompressed) and 24-bit length, Huffman tree lengths sent as deltas against the previous
block's (through a 20-symbol pre-tree), and LZ77 literals/matches with three repeated-offset registers.
Each 32 KiB output frame realigns the input to a 16-bit boundary, and with E8 translation enabled the
absolute CALL targets in a frame are turned back into relative ones.
"""

from __future__ import annotations

import struct

FRAME = 32768
MIN_MATCH = 2
NUM_CHARS = 256
PRETREE_SYMS = 20
LENGTH_SYMS = 249
ALIGNED_SYMS = 8
MAX_BITS = 16
_POSITION_SLOTS = {15: 30, 16: 32, 17: 34, 18: 36, 19: 38, 20: 42, 21: 50}

EXTRA_BITS: list[int] = []
_j = 0
for _i in range(0, 52, 2):
    EXTRA_BITS += [_j, _j]
    if _i and _j < 17:
        _j += 1
POSITION_BASE: list[int] = []
_j = 0
for _i in range(52):
    POSITION_BASE.append(_j)
    _j += 1 << EXTRA_BITS[_i]


class LzxError(ValueError):
    pass


class _Bits:
    __slots__ = ("data", "pos", "buf", "left")

    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0
        self.buf = 0
        self.left = 0

    def ensure(self, n: int) -> None:
        while self.left < n:
            w = self.data[self.pos] | (self.data[self.pos + 1] << 8) if self.pos + 1 < len(self.data) else 0
            self.pos += 2
            self.buf = ((self.buf << 16) | w) & 0xFFFFFFFFFFFF
            self.left += 16

    def peek(self, n: int) -> int:
        self.ensure(n)
        return (self.buf >> (self.left - n)) & ((1 << n) - 1)

    def read(self, n: int) -> int:
        if n == 0:
            return 0
        v = self.peek(n)
        self.left -= n
        return v

    def overrun(self) -> bool:
        return self.pos > len(self.data) + 4


def _table(lengths: list[int]) -> list | None:
    """Canonical Huffman decode table over 16-bit peeks: entry = (symbol << 5) | length, or -1."""
    if not any(lengths):
        return None
    table = [-1] * (1 << MAX_BITS)
    code = 0
    for bits in range(1, MAX_BITS + 1):
        for sym, ln in enumerate(lengths):
            if ln != bits:
                continue
            span = 1 << (MAX_BITS - bits)
            start = code << (MAX_BITS - bits)
            if start + span > len(table):
                raise LzxError("over-subscribed Huffman code")
            entry = (sym << 5) | bits
            table[start:start + span] = [entry] * span
            code += 1
        code <<= 1
    return table


def _sym(bits: _Bits, table: list | None) -> int:
    if table is None:
        raise LzxError("symbol from an empty Huffman tree")
    e = table[bits.peek(MAX_BITS)]
    if e < 0:
        raise LzxError("invalid Huffman code")
    bits.left -= e & 31
    return e >> 5


def _read_lengths(bits: _Bits, lens: list[int], first: int, last: int) -> None:
    pre = _table([bits.read(4) for _ in range(PRETREE_SYMS)])
    x = first
    while x < last:
        z = _sym(bits, pre)
        if z == 17:
            n = bits.read(4) + 4
            lens[x:x + n] = [0] * min(n, last - x)
            x += n
        elif z == 18:
            n = bits.read(5) + 20
            lens[x:x + n] = [0] * min(n, last - x)
            x += n
        elif z == 19:
            n = bits.read(1) + 4
            z = _sym(bits, pre)
            v = (lens[x] - z) % 17
            lens[x:x + n] = [v] * min(n, last - x)
            x += n
        else:
            lens[x] = (lens[x] - z) % 17
            x += 1


def decompress(data: bytes, window_bits: int, out_size: int, *, wim: bool = False) -> bytes:
    """Decode ``out_size`` bytes of a CAB LZX folder whose CFDATA payloads are concatenated in ``data``.

    ``wim=True`` decodes one WIM chunk: there is no stream header, E8 translation is always on (size 12000000)."""
    if window_bits not in _POSITION_SLOTS:
        raise LzxError(f"LZX window 2^{window_bits} not supported")
    wsize = 1 << window_bits
    num_main = NUM_CHARS + _POSITION_SLOTS[window_bits] * 8
    main_lens = [0] * num_main
    len_lens = [0] * LENGTH_SYMS
    bits = _Bits(data)
    out = bytearray()  # decoded window (untranslated), trimmed to the last window's worth of history
    result = bytearray()
    base = 0  # absolute output position of out[0]
    r0 = r1 = r2 = 1
    if wim:
        e8, e8_size = 1, 12000000
    else:
        e8 = bits.read(1)
        e8_size = (bits.read(16) << 16 | bits.read(16)) if e8 else 0
    block_type = 0
    remaining = 0
    main_t = len_t = aligned_t = None
    frame_end = min(FRAME, out_size)
    while len(out) < out_size:
        if remaining == 0:
            block_type = bits.read(3)
            remaining = (bits.read(16) << 8) | bits.read(8)
            if block_type == 2:
                aligned_t = _table([bits.read(3) for _ in range(ALIGNED_SYMS)])
            if block_type in (1, 2):
                _read_lengths(bits, main_lens, 0, NUM_CHARS)
                _read_lengths(bits, main_lens, NUM_CHARS, num_main)
                main_t = _table(main_lens)
                _read_lengths(bits, len_lens, 0, LENGTH_SYMS)
                len_t = _table(len_lens)
            elif block_type == 3:
                if bits.left == 0:
                    bits.ensure(16)
                bits.left = 0
                bits.buf = 0
                if bits.pos + 12 > len(data):
                    raise LzxError("truncated uncompressed block header")
                r0, r1, r2 = struct.unpack_from("<III", data, bits.pos)
                bits.pos += 12
            else:
                raise LzxError(f"bad LZX block type {block_type}")
            if remaining == 0:
                raise LzxError("empty LZX block")
        if bits.overrun():
            raise LzxError("LZX input exhausted")
        if block_type == 3:
            n = min(remaining, frame_end - len(out))
            chunk = data[bits.pos:bits.pos + n]
            if len(chunk) < n:
                raise LzxError("truncated uncompressed block")
            out += chunk
            bits.pos += n
            remaining -= n
            if remaining == 0 and n and (bits.pos & 1):
                bits.pos += 1  # an odd-length uncompressed block is padded to a word
        else:
            # decode literals/matches until the block or the frame ends
            while remaining > 0 and len(out) < frame_end:
                m = _sym(bits, main_t)
                if m < NUM_CHARS:
                    out.append(m)
                    remaining -= 1
                    if bits.pos > len(data) + 4:
                        raise LzxError("LZX input exhausted")
                    continue
                m -= NUM_CHARS
                length = m & 7
                if length == 7:
                    length += _sym(bits, len_t)
                length += MIN_MATCH
                slot = m >> 3
                if slot > 2:
                    extra = EXTRA_BITS[slot]
                    off = POSITION_BASE[slot] - 2
                    if block_type == 2 and extra >= 3:
                        if extra > 3:
                            off += bits.read(extra - 3) << 3
                        off += _sym(bits, aligned_t)
                    elif extra:
                        off += bits.read(extra)
                    else:
                        off = 1
                    r2, r1, r0 = r1, r0, off
                elif slot == 0:
                    off = r0
                elif slot == 1:
                    off = r1
                    r1, r0 = r0, off
                else:
                    off = r2
                    r2, r0 = r0, off
                if off > len(out) or off > wsize or off <= 0:
                    raise LzxError("match offset before the start of the output")
                start = len(out) - off
                if off >= length:
                    out += out[start:start + length]
                else:
                    for k in range(length):
                        out.append(out[start + k])
                remaining -= length
                if remaining < 0:  # a match that runs past its block (libmspack: error); otherwise the loop never ends
                    raise LzxError("match overruns its LZX block")
                if bits.overrun():
                    raise LzxError("LZX input exhausted")
        if len(out) >= frame_end:
            if len(out) > frame_end:
                raise LzxError("match crosses a frame boundary")
            frame_start = ((frame_end - 1) // FRAME) * FRAME
            frame = bytearray(out[frame_start:frame_end])  # the window keeps the untranslated bytes
            if e8 and e8_size and len(frame) > 10:
                _e8(frame, base + frame_start, e8_size)
            result += frame
            if bits.left > 0:
                bits.ensure(16)
            bits.left -= bits.left & 15
            frame_end = min(frame_end + FRAME, out_size)
            if len(out) > 2 * wsize + FRAME:
                drop = len(out) - wsize - FRAME  # keep one window of history
                drop -= drop % FRAME
                del out[:drop]
                base += drop
                frame_end -= drop
                out_size -= drop
    return bytes(result)


def _e8(frame: bytearray, frame_pos: int, size: int) -> None:
    i = 0
    stop = len(frame) - 10
    while i < stop:
        if frame[i] != 0xE8:
            i += 1
            continue
        abs_off = struct.unpack_from("<i", frame, i + 1)[0]
        cur = frame_pos + i
        if -cur <= abs_off < size:
            rel = abs_off - cur if abs_off >= 0 else abs_off + size
            struct.pack_into("<i", frame, i + 1, rel if rel < 0x80000000 else rel - 0x100000000)
        i += 5
