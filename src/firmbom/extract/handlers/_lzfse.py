"""LZFSE decoder (pure Python, written from the published format): block framing, the v1/v2 headers, the FSE
(finite state entropy) tables and the backward bit streams for literals and (literal length, match length,
distance) triples. Output is capped by the caller's ``out_size``.
"""

from __future__ import annotations

import struct

from ._applecomp import AppleCompError, lzvn_decompress

L_SYMS, M_SYMS, D_SYMS, LIT_SYMS = 20, 20, 64, 256
L_STATES, M_STATES, D_STATES, LIT_STATES = 64, 64, 256, 1024

L_EXTRA = [0] * 16 + [2, 3, 5, 8]
L_BASE = list(range(16)) + [16, 20, 28, 60]
M_EXTRA = [0] * 16 + [3, 5, 8, 11]
M_BASE = list(range(16)) + [16, 24, 56, 312]
D_EXTRA = [e for e in range(16) for _ in range(4)]
D_BASE = []
_b = 0
for _x in D_EXTRA:
    D_BASE.append(_b)
    _b += 1 << _x

_FREQ_NBITS = (2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14, 2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14)
_FREQ_VALUE = (0, 2, 1, 4, 0, 3, 1, -1, 0, 2, 1, 5, 0, 3, 1, -1, 0, 2, 1, 6, 0, 3, 1, -1, 0, 2, 1, 7, 0, 3, 1, -1)


def _build_table(nstates: int, freq: list[int]) -> list[tuple[int, int, int]]:
    """FSE decode table: per state (symbol, k, delta)."""
    n_clz = 32 - nstates.bit_length()
    table: list[tuple[int, int, int]] = []
    total = 0
    for sym, f in enumerate(freq):
        if not f:
            continue
        total += f
        if f > nstates or total > nstates:
            raise AppleCompError("LZFSE frequency table over-subscribed")
        k = (32 - f.bit_length()) - n_clz
        j0 = ((2 * nstates) >> k) - f
        for j in range(f):
            if j < j0:
                table.append((sym, k, ((f + j) << k) - nstates))
            else:
                table.append((sym, k - 1, (j - j0) << (k - 1)))
    if total != nstates:
        raise AppleCompError("LZFSE frequency table does not fill the states")
    return table


class _Back:
    """Bits consumed from the end of a payload towards its start."""

    __slots__ = ("data", "pos")

    def __init__(self, data: bytes, n: int):
        if not -7 <= n <= 0 or not data:
            raise AppleCompError("bad LZFSE stream bit count")
        self.data = data
        self.pos = 8 * len(data) + n

    def pull(self, k: int) -> int:
        if k == 0:
            return 0
        self.pos -= k
        if self.pos < 0:
            raise AppleCompError("LZFSE bit stream underrun")
        s = self.pos >> 3
        e = (self.pos + k + 7) >> 3
        return (int.from_bytes(self.data[s:e], "little") >> (self.pos & 7)) & ((1 << k) - 1)


def _freqs(data: bytes, start: int, end: int) -> list[int]:
    out: list[int] = []
    acc = nb = 0
    pos = start
    total = L_SYMS + M_SYMS + D_SYMS + LIT_SYMS
    while len(out) < total:
        while nb < 14 and pos < end:
            acc |= data[pos] << nb
            nb += 8
            pos += 1
        b = acc & 31
        n = _FREQ_NBITS[b]
        v = _FREQ_VALUE[b]
        if v < 0:
            v = 8 + ((acc >> 4) & 0xF) if n == 8 else 24 + ((acc >> 4) & 0x3FF)
        if n > nb:
            raise AppleCompError("LZFSE frequency table truncated")
        acc >>= n
        nb -= n
        out.append(v)
    return out


def _parse_header(data: bytes, pos: int) -> dict:
    magic = data[pos:pos + 4]
    if magic == b"bvx2":
        if len(data) < pos + 32:
            raise AppleCompError("LZFSE truncated header")
        n_raw, p0, p1, p2 = struct.unpack_from("<IQQQ", data, pos + 4)
        n_lit = p0 & 0xFFFFF
        lit_bytes = (p0 >> 20) & 0xFFFFF
        n_match = (p0 >> 40) & 0xFFFFF
        lit_bits = ((p0 >> 60) & 7) - 7
        lit_state = [(p1 >> (10 * i)) & 0x3FF for i in range(4)]
        lmd_bytes = (p1 >> 40) & 0xFFFFF
        lmd_bits = ((p1 >> 60) & 7) - 7
        hsize = p2 & 0xFFFFFFFF
        l_st, m_st, d_st = (p2 >> 32) & 0x3FF, (p2 >> 42) & 0x3FF, (p2 >> 52) & 0x3FF
        if hsize < 32 or pos + hsize > len(data):
            raise AppleCompError("LZFSE bad v2 header size")
        fr = _freqs(data, pos + 32, pos + hsize)
    else:  # bvx1
        if len(data) < pos + 770:
            raise AppleCompError("LZFSE truncated header")
        n_raw, n_payload, n_lit, n_match, lit_bytes, lmd_bytes = struct.unpack_from("<6I", data, pos + 4)
        lit_bits = struct.unpack_from("<i", data, pos + 28)[0]
        lit_state = list(struct.unpack_from("<4H", data, pos + 32))
        lmd_bits = struct.unpack_from("<i", data, pos + 40)[0]
        l_st, m_st, d_st = struct.unpack_from("<3H", data, pos + 44)
        fr = list(struct.unpack_from("<360H", data, pos + 50))
        hsize = 772  # sizeof the C struct: 770 bytes of fields padded to a multiple of 4
    return {"n_raw": n_raw, "n_lit": n_lit, "lit_bytes": lit_bytes, "n_match": n_match, "lit_bits": lit_bits,
            "lit_state": lit_state, "lmd_bytes": lmd_bytes, "lmd_bits": lmd_bits, "hsize": hsize,
            "l": l_st, "m": m_st, "d": d_st, "freq": fr}


def decode_fse_block(data: bytes, pos: int, out: bytearray, limit: int) -> int:
    """Decode one bvx1/bvx2 block at ``pos`` into ``out``; returns the number of input bytes it used."""
    h = _parse_header(data, pos)
    if h["n_raw"] > limit + (1 << 20) or h["n_lit"] > (1 << 20) + 4 or h["n_match"] > (1 << 20):
        raise AppleCompError("LZFSE block exceeds its limits")
    fr = h["freq"]
    a, b, c = L_SYMS, L_SYMS + M_SYMS, L_SYMS + M_SYMS + D_SYMS
    lt = _build_table(L_STATES, fr[:a])
    mt = _build_table(M_STATES, fr[a:b])
    dt = _build_table(D_STATES, fr[b:c])
    litt = _build_table(LIT_STATES, fr[c:])
    lp = pos + h["hsize"]
    litdata = data[lp:lp + h["lit_bytes"]]
    lmdata = data[lp + h["lit_bytes"]:lp + h["lit_bytes"] + h["lmd_bytes"]]
    if len(litdata) != h["lit_bytes"] or len(lmdata) != h["lmd_bytes"]:
        raise AppleCompError("LZFSE block payload truncated")
    # literals: four interleaved states
    lits = bytearray()
    if h["n_lit"]:
        br = _Back(litdata, h["lit_bits"])
        st = list(h["lit_state"])
        if h["n_lit"] % 4:
            raise AppleCompError("LZFSE literal count not a multiple of four")
        for _ in range(h["n_lit"] // 4):
            for j in range(4):
                sym, k, delta = litt[st[j]]
                st[j] = delta + br.pull(k)
                lits.append(sym)
                if st[j] >= LIT_STATES:
                    raise AppleCompError("LZFSE literal state out of range")
    base = len(out)
    lpos = 0
    d_prev = 0
    if h["n_match"]:
        br = _Back(lmdata, h["lmd_bits"])
        ls, ms, ds = h["l"], h["m"], h["d"]
        for _ in range(h["n_match"]):
            sym, k, delta = lt[ls]
            e = L_EXTRA[sym]
            v = br.pull(k + e)
            ls = delta + (v >> e)
            L = L_BASE[sym] + (v & ((1 << e) - 1))
            sym, k, delta = mt[ms]
            e = M_EXTRA[sym]
            v = br.pull(k + e)
            ms = delta + (v >> e)
            M = M_BASE[sym] + (v & ((1 << e) - 1))
            sym, k, delta = dt[ds]
            e = D_EXTRA[sym]
            v = br.pull(k + e)
            ds = delta + (v >> e)
            D = D_BASE[sym] + (v & ((1 << e) - 1))
            if ls >= L_STATES or ms >= M_STATES or ds >= D_STATES:
                raise AppleCompError("LZFSE state out of range")
            if D == 0:
                D = d_prev
            d_prev = D
            if lpos + L > len(lits):
                raise AppleCompError("LZFSE literal run past the literals")
            out += lits[lpos:lpos + L]
            lpos += L
            if M:
                if D == 0 or D > len(out):
                    raise AppleCompError("LZFSE bad match distance")
                if D >= M:
                    s = len(out) - D
                    out += out[s:s + M]
                else:
                    for _i in range(M):
                        out.append(out[-D])
            if len(out) - base > h["n_raw"] or len(out) > limit + (1 << 20):
                raise AppleCompError("LZFSE block output overrun")
    # the literal count is padded to a multiple of four: only what the block still needs is taken
    out += lits[lpos:lpos + max(0, h["n_raw"] - (len(out) - base))]
    if len(out) - base != h["n_raw"]:
        raise AppleCompError("LZFSE block size mismatch")
    return h["hsize"] + h["lit_bytes"] + h["lmd_bytes"]


def lzfse_decompress(data: bytes, out_size: int) -> bytes:
    out = bytearray()
    i, n = 0, len(data)
    while i + 4 <= n and len(out) < out_size:
        tag = data[i:i + 4]
        if tag == b"bvx$":
            break
        if tag == b"bvx-":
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
        elif tag in (b"bvx1", b"bvx2"):
            i += decode_fse_block(data, i, out, out_size) + (0 if tag == b"bvx2" else 0)
        else:
            raise AppleCompError(f"unknown LZFSE block {tag!r}")
    return bytes(out[:out_size])
