"""LZX as used inside CHM files (the ``MSCompressed`` section): the CAB bit stream (``extract/lzx.py`` has the cabinet
form) with periodic resets.

The uncompressed stream is cut into frames of 32 KiB. Every ``reset_frames`` frames the compressor resets its state: the
bit stream restarts at a byte offset the file's ResetTable lists (so each *segment* is decoded from its own bytes), the three
repeated offsets go back to 1, the Huffman length tables to zero, and the stream header (the Intel E8 translation flag
and file size) is written again. The window is not cleared: matches of a later segment may point into earlier ones.

Layout: Matthew Russotto's CHM description (http://www.russotto.net/chm/chmformat.html) and the libmspack ``chmd``/``lzxd``
and chmlib ``lzx.c`` decoders, read for the layout only. Output is accepted by the caller when the stated length is reached
and every segment is used up (:func:`decompress` raises otherwise).
"""

from __future__ import annotations

import struct
from typing import Callable

from ..lzx import (ALIGNED_SYMS, EXTRA_BITS, FRAME, LENGTH_SYMS, MIN_MATCH, NUM_CHARS, POSITION_BASE, LzxError, _Bits,
                   _e8, _POSITION_SLOTS, _read_lengths, _sym, _table)
from . import CodecError

MAX_MATCH = 257 + MIN_MATCH  # longest match (a frame's last match may run into the next frame)
_CHECK_EVERY = 4096  # symbols between two calls of the caller's check


class _State:
    """Per-segment decoder state (everything a reset clears)."""

    def __init__(self, num_main: int):
        self.main_lens = [0] * num_main
        self.len_lens = [0] * LENGTH_SYMS
        self.r0 = self.r1 = self.r2 = 1
        self.block_type = 0
        self.remaining = 0
        self.main_t = self.len_t = self.aligned_t = None


def _read_block_header(bits: _Bits, st: _State, data: bytes, num_main: int) -> None:
    st.block_type = bits.read(3)
    st.remaining = (bits.read(16) << 8) | bits.read(8)
    if st.block_type == 2:
        st.aligned_t = _table([bits.read(3) for _ in range(ALIGNED_SYMS)])
    if st.block_type in (1, 2):
        _read_lengths(bits, st.main_lens, 0, NUM_CHARS)
        _read_lengths(bits, st.main_lens, NUM_CHARS, num_main)
        st.main_t = _table(st.main_lens)
        _read_lengths(bits, st.len_lens, 0, LENGTH_SYMS)
        st.len_t = _table(st.len_lens)
    elif st.block_type == 3:
        if bits.left == 0:
            bits.ensure(16)
        bits.left = 0
        bits.buf = 0
        if bits.pos + 12 > len(data):
            raise LzxError("truncated uncompressed block header")
        st.r0, st.r1, st.r2 = struct.unpack_from("<III", data, bits.pos)
        bits.pos += 12
    else:
        raise LzxError(f"bad LZX block type {st.block_type}")
    if st.remaining == 0:
        raise LzxError("empty LZX block")


def _decode_frame(bits: _Bits, st: _State, data: bytes, out: bytearray, frame_end: int, limit: int, wsize: int,
                  check: Callable[[], None] | None) -> None:
    """Decode until ``out`` holds ``frame_end`` bytes (positions relative to ``out``). A match may run past the frame's end
    (the next frame then starts that much further on) but never past ``limit``."""
    ticks = 0
    while len(out) < frame_end:
        if st.remaining == 0:
            _read_block_header(bits, st, data, len(st.main_lens))
        if bits.overrun():
            raise LzxError("LZX input exhausted")
        if st.block_type == 3:
            n = min(st.remaining, limit - len(out), max(frame_end - len(out), 0))
            chunk = data[bits.pos:bits.pos + n]
            if len(chunk) < n:
                raise LzxError("truncated uncompressed block")
            out += chunk
            bits.pos += n
            st.remaining -= n
            if st.remaining == 0 and n and (bits.pos & 1):
                bits.pos += 1
            continue
        while st.remaining > 0 and len(out) < frame_end:
            ticks += 1
            if check is not None and not ticks % _CHECK_EVERY:
                check()
            m = _sym(bits, st.main_t)
            if m < NUM_CHARS:
                out.append(m)
                st.remaining -= 1
                if bits.pos > len(data) + 4:
                    raise LzxError("LZX input exhausted")
                continue
            m -= NUM_CHARS
            length = m & 7
            if length == 7:
                length += _sym(bits, st.len_t)
            length += MIN_MATCH
            slot = m >> 3
            if slot > 2:
                extra = EXTRA_BITS[slot]
                off = POSITION_BASE[slot] - 2
                if st.block_type == 2 and extra >= 3:
                    if extra > 3:
                        off += bits.read(extra - 3) << 3
                    off += _sym(bits, st.aligned_t)
                elif extra:
                    off += bits.read(extra)
                else:
                    off = 1
                st.r2, st.r1, st.r0 = st.r1, st.r0, off
            elif slot == 0:
                off = st.r0
            elif slot == 1:
                off = st.r1
                st.r1, st.r0 = st.r0, off
            else:
                off = st.r2
                st.r2, st.r0 = st.r0, off
            if off > len(out) or off > wsize or off <= 0:
                raise LzxError("match offset before the start of the window")
            start = len(out) - off
            if len(out) + length > limit:
                raise LzxError("match runs past the stated length")
            if off >= length:
                out += out[start:start + length]
            else:
                for k in range(length):
                    out.append(out[start + k])
            st.remaining -= length
            if st.remaining < 0:
                raise LzxError("a match runs past the end of its block")
            if bits.overrun():
                raise LzxError("LZX input exhausted")


def decompress(read_segment: Callable[[int], bytes], window_bits: int, out_size: int, reset_frames: int,
               check: Callable[[], None] | None = None) -> bytes:
    """Decode ``out_size`` bytes. ``read_segment(k)`` returns the compressed bytes of segment ``k`` (frames
    ``k * reset_frames`` up to the next reset). Raises ``CodecError`` unless the stated length is reached with every
    segment used up (the bit stream at most one 16-bit word short of its end: frames are word-aligned)."""
    if window_bits not in _POSITION_SLOTS:
        raise CodecError(f"LZX window 2^{window_bits} not supported")
    if reset_frames < 1:
        raise CodecError("LZX reset interval is zero")
    wsize = 1 << window_bits
    num_main = NUM_CHARS + _POSITION_SLOTS[window_bits] * 8
    out = bytearray()  # untranslated window, trimmed to the last window's worth
    result = bytearray()
    base = 0  # absolute position of out[0]
    seg = 0
    nframes = (out_size + FRAME - 1) // FRAME
    try:
        while len(result) < nframes * FRAME and seg * reset_frames < nframes:
            if check is not None:
                check()
            data = read_segment(seg)
            bits = _Bits(data)
            e8 = bits.read(1)
            e8_size = (bits.read(16) << 16 | bits.read(16)) if e8 else 0
            st = _State(num_main)
            first = seg * reset_frames
            for fr in range(first, min(first + reset_frames, nframes)):
                f_start, f_end = fr * FRAME, (fr + 1) * FRAME  # the last frame is coded whole, whatever the stated length
                _decode_frame(bits, st, data, out, f_end - base, f_end - base + MAX_MATCH, wsize, check)
                frame = bytearray(out[f_start - base:f_end - base])
                if e8 and e8_size and len(frame) > 10:
                    _e8(frame, f_start, e8_size)
                result += frame
                if bits.left > 0:
                    bits.ensure(16)
                bits.left -= bits.left & 15
            if st.remaining:
                raise LzxError("a block runs across a reset")
            if bits.pos < len(data) - 2 or bits.pos > len(data) + 4:
                raise LzxError(f"segment {seg} is not used up exactly ({bits.pos} of {len(data)} bytes)")
            if len(out) > 2 * wsize + FRAME:
                drop = len(out) - wsize - FRAME
                drop -= drop % FRAME
                del out[:drop]
                base += drop
            seg += 1
    except LzxError as e:
        raise CodecError(f"CHM LZX: {e}") from e
    except (IndexError, struct.error) as e:
        raise CodecError(f"CHM LZX: damaged stream ({type(e).__name__})") from e
    return bytes(result[:out_size])
