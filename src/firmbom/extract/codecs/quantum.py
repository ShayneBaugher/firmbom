"""Quantum decompression (the Quantum method, as used by Microsoft CAB folders with compression type 2).

The method was researched by Matthew Russotto (http://www.speakeasy.org/~russotto/quantumcomp.html) and implemented in
libmspack (``qtmd.c``, LGPL, https://github.com/kyz/libmspack) and cabextract. The layout below was read from that
description and written here from scratch; ``tests/test_cod6_quantum.py`` checks it against cabinets cabextract opens.

A folder is a series of frames of 32768 output bytes (the last one shorter). Each frame is an arithmetic-coded bit
stream (16-bit ``low`` and ``high``, a 16-bit code value read MSB first) of selector symbols (model 7: 0-3 literal
through models 0-3 of 64 symbols each, 4 and 5 fixed-length matches of 3 and 4 bytes, 6 a variable-length match). A match
offset is a position slot (``position_base`` plus ``extra_bits`` raw bits). Models adapt by adding 8 to the cumulative
frequencies of the coded symbol and those before it, rescaling above 3800. At the end of a frame the reader realigns to
a byte and skips to a 0xFF byte (the CAB reader injects one after every CFDATA block, whose Quantum payload may be
followed by 0-4 zero bytes). No checksum of its own: callers accept the output when the container's sizes and the CFDATA
checksums agree.
"""

from __future__ import annotations

from . import CodecError, OutputLimit

FRAME = 32768
POSITION_BASE = (0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072,
                 4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608, 262144, 393216,
                 524288, 786432, 1048576, 1572864)
EXTRA_BITS = (0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14,
              15, 15, 16, 16, 17, 17, 18, 18, 19, 19)
LENGTH_BASE = (0, 1, 2, 3, 4, 5, 6, 8, 10, 12, 14, 18, 22, 26, 30, 38, 46, 54, 62, 78, 94, 110, 126, 158, 190, 222, 254)
LENGTH_EXTRA = (0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0)


class QuantumError(CodecError):
    """The stream is not valid Quantum data."""


class Model:
    """An adaptive frequency model over ``entries`` symbols ``start .. start+entries-1`` (libmspack's ``qtmd_model``)."""

    __slots__ = ("n", "shifts", "sym", "cum")

    def __init__(self, start: int, entries: int) -> None:
        self.n = entries
        self.shifts = 4
        self.sym = [start + i for i in range(entries + 1)]
        self.cum = [entries - i for i in range(entries + 1)]

    def update(self) -> None:
        cum, sym, n = self.cum, self.sym, self.n
        self.shifts -= 1
        if self.shifts:
            for i in range(n - 1, -1, -1):
                cum[i] >>= 1
                if cum[i] <= cum[i + 1]:
                    cum[i] = cum[i + 1] + 1
            return
        self.shifts = 50
        for i in range(n):
            cum[i] = ((cum[i] - cum[i + 1]) + 1) >> 1
        for i in range(n - 1):  # in-place selection sort, decreasing frequency (same swaps as the reference)
            for j in range(i + 1, n):
                if cum[i] < cum[j]:
                    cum[i], cum[j] = cum[j], cum[i]
                    sym[i], sym[j] = sym[j], sym[i]
        for i in range(n - 1, -1, -1):
            cum[i] += cum[i + 1]


class _Reader:
    def __init__(self, data: bytes, pos: int = 0) -> None:
        self.data = data
        self.bit = pos * 8  # bits consumed
        self.limit = len(data) * 8 + 16  # the reference tolerates a little zero padding past the end

    def bits(self, n: int) -> int:
        if n == 0:
            return 0
        end = self.bit + n
        if end > self.limit:
            raise QuantumError("input ends inside a frame")
        data = self.data
        first = self.bit >> 3
        last = (end - 1) >> 3
        chunk = int.from_bytes(data[first:last + 1].ljust(last - first + 1, b"\x00"), "big")
        shift = (last + 1) * 8 - end
        v = (chunk >> shift) & ((1 << n) - 1)
        self.bit = end
        return v

    def align_to_ff(self) -> None:
        pos = (self.bit + 7) >> 3
        data = self.data
        while True:
            if pos >= len(data):
                raise QuantumError("no 0xFF frame terminator")
            b = data[pos]
            pos += 1
            if b == 0xFF:
                break
        self.bit = pos * 8


def decompress(data: bytes, window_bits: int, out_len: int, max_out: int | None = None) -> bytes:
    """Decode ``out_len`` bytes from ``data``: the CFDATA payloads of one folder, each followed by one 0xFF byte."""
    if not 10 <= window_bits <= 21:
        raise QuantumError(f"window of 2^{window_bits} bytes is outside 2^10..2^21")
    if max_out is not None and out_len > max_out:
        raise OutputLimit(f"output would pass {max_out} bytes")
    window = 1 << window_bits
    i2 = window_bits * 2
    m = [Model(0, 64), Model(64, 64), Model(128, 64), Model(192, 64)]
    m4, m5, m6 = Model(0, min(i2, 24)), Model(0, min(i2, 36)), Model(0, i2)
    m6len, m7 = Model(0, 27), Model(0, 7)
    rd = _Reader(data)
    out = bytearray()
    H = L = C = 0

    def symbol(model: Model) -> int:
        nonlocal H, L, C
        cum, n = model.cum, model.n
        rng = ((H - L) & 0xFFFF) + 1
        symf = ((((C - L + 1) * cum[0]) - 1) // rng) & 0xFFFF
        i = 1
        while i < n:
            if cum[i] <= symf:
                break
            i += 1
        s = model.sym[i - 1]
        rng = (H - L) + 1
        tot = cum[0]
        H = (L + (cum[i - 1] * rng) // tot - 1) & 0xFFFF
        L = (L + (cum[i] * rng) // tot) & 0xFFFF
        for k in range(i):
            cum[k] += 8
        if cum[0] > 3800:
            model.update()
        while True:
            if (L & 0x8000) != (H & 0x8000):
                if (L & 0x4000) and not (H & 0x4000):
                    C ^= 0x4000
                    L &= 0x3FFF
                    H |= 0x4000
                else:
                    break
            L = (L << 1) & 0xFFFF
            H = ((H << 1) | 1) & 0xFFFF
            C = ((C << 1) | rd.bits(1)) & 0xFFFF
        return s

    while len(out) < out_len:
        H, L = 0xFFFF, 0
        C = rd.bits(16)
        todo = FRAME
        while todo > 0 and len(out) < out_len:
            sel = symbol(m7)
            if sel < 4:
                out.append(symbol(m[sel]))
                todo -= 1
                continue
            if sel == 4:
                s = symbol(m4)
                length = 3
            elif sel == 5:
                s = symbol(m5)
                length = 4
            else:
                ls = symbol(m6len)
                length = LENGTH_BASE[ls] + rd.bits(LENGTH_EXTRA[ls]) + 5
                s = symbol(m6)
            if s >= 42:
                raise QuantumError("position slot out of range")
            offset = POSITION_BASE[s] + rd.bits(EXTRA_BITS[s]) + 1
            if offset > len(out) or offset > window:
                raise QuantumError("match offset beyond the decoded data")
            todo -= length
            if todo < 0:  # a match may run past the bytes asked for in the last frame, never past its frame
                raise QuantumError("match runs past the end of its frame")
            start = len(out) - offset
            if offset >= length:
                out += out[start:start + length]
            else:
                chunk = bytes(out[start:])
                reps, rem = divmod(length, offset)
                out += chunk * reps + chunk[:rem]
        if todo == 0 and len(out) < out_len:
            rd.align_to_ff()
    return bytes(out[:out_len])


def decompress_folder(blocks: list[bytes], window_bits: int, out_len: int, max_out: int | None = None) -> bytes:
    """``decompress`` for the CFDATA payloads of a CAB folder (the 0xFF terminators are added here)."""
    return decompress(b"".join(b + b"\xff" for b in blocks), window_bits, out_len, max_out)
