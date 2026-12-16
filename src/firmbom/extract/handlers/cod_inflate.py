"""Deflate and Deflate64 ("enhanced deflate", zip method 9, 7z coder 04 01 09), decoded in pure Python.

Layout: RFC 1951; Deflate64 as documented in the PKWARE APPNOTE (section 4.4.5): a 64 KiB window, length code 285
meaning "3 + 16 extra bits" instead of 258, and distance codes 30 and 31 (14 extra bits, bases 32769 and 49153).
The output is checked by the caller (zip and 7z carry CRC-32s). No handler of its own.
"""

from __future__ import annotations

HANDLERS: list = []

_LBASE = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258]
_LEXT = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0]
_DBASE = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097,
          6145, 8193, 12289, 16385, 24577, 32769, 49153]
_DEXT = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14]
_ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]


class InflateError(Exception):
    pass


def _table(lengths: list[int]) -> tuple[list[int], int]:
    """Lookup table indexed by the next ``maxlen`` stream bits: (length << 16) | symbol, 0 for no code."""
    maxlen = max(lengths) if lengths else 0
    if maxlen == 0:
        return [], 0
    count = [0] * (maxlen + 1)
    for n in lengths:
        count[n] += 1
    count[0] = 0
    left = 1
    for n in range(1, maxlen + 1):
        left = (left << 1) - count[n]
        if left < 0:
            raise InflateError("over-subscribed Huffman code")
    nxt = [0] * (maxlen + 2)
    code = 0
    for n in range(1, maxlen + 1):
        code = (code + count[n - 1]) << 1
        nxt[n] = code
    table = [0] * (1 << maxlen)
    for sym, n in enumerate(lengths):
        if not n:
            continue
        c = nxt[n]
        nxt[n] += 1
        rev = int(format(c, f"0{n}b")[::-1], 2)
        entry = (n << 16) | sym
        for k in range(rev, 1 << maxlen, 1 << n):
            table[k] = entry
    return table, maxlen


_FIXED_L = _table([8] * 144 + [9] * 112 + [7] * 24 + [8] * 8)
_FIXED_D = _table([5] * 32)


class _Inflater:
    def __init__(self, data: bytes, deflate64: bool, max_out: int, start: int):
        self.data, self.n = data, len(data)
        self.d64, self.max_out = deflate64, max_out
        self.pos = start
        self.bitbuf = 0
        self.bitcnt = 0
        self.pad = 0  # zero bits appended past the end of the data so a code can be peeked at; using them is an error
        self.out = bytearray()

    def need(self, k: int) -> None:
        while self.bitcnt < k:
            if self.pos >= self.n:
                if self.pad >= 64:
                    raise InflateError("deflate data ends early")
                self.pad += 8
            else:
                self.bitbuf |= self.data[self.pos] << self.bitcnt
                self.pos += 1
            self.bitcnt += 8

    def bits(self, k: int) -> int:
        self.need(k)
        v = self.bitbuf & ((1 << k) - 1)
        self.bitbuf >>= k
        self.bitcnt -= k
        return v

    def symbol(self, table: list[int], m: int) -> int:
        self.need(m)
        e = table[self.bitbuf & ((1 << m) - 1)]
        if not e:
            raise InflateError("bad Huffman code")
        k = e >> 16
        self.bitbuf >>= k
        self.bitcnt -= k
        return e & 0xFFFF

    def used_padding(self) -> bool:
        return self.bitcnt < self.pad

    def dynamic_tables(self) -> tuple[list[int], int, list[int], int]:
        hlit = self.bits(5) + 257
        hdist = self.bits(5) + 1
        hclen = self.bits(4) + 4
        cl = [0] * 19
        for i in range(hclen):
            cl[_ORDER[i]] = self.bits(3)
        ct, cm = _table(cl)
        if not cm:
            raise InflateError("empty code-length code")
        lens: list[int] = []
        while len(lens) < hlit + hdist:
            s = self.symbol(ct, cm)
            if s < 16:
                lens.append(s)
            elif s == 16:
                if not lens:
                    raise InflateError("repeat with no previous length")
                lens.extend([lens[-1]] * (3 + self.bits(2)))
            elif s == 17:
                lens.extend([0] * (3 + self.bits(3)))
            else:
                lens.extend([0] * (11 + self.bits(7)))
        if len(lens) != hlit + hdist:
            raise InflateError("code lengths overrun")
        lt, lm = _table(lens[:hlit])
        dt, dm = _table(lens[hlit:])
        if not lm:
            raise InflateError("no literal codes")
        return lt, lm, dt, dm

    def stored(self) -> None:
        if self.used_padding():
            raise InflateError("deflate data ends early")
        self.pos -= (self.bitcnt - self.pad) // 8  # whole unread bytes in the bit buffer go back
        self.bitbuf = self.bitcnt = self.pad = 0
        d, p = self.data, self.pos
        if p + 4 > self.n:
            raise InflateError("stored block header cut")
        ln = d[p] | d[p + 1] << 8
        if ln != (~(d[p + 2] | d[p + 3] << 8)) & 0xFFFF:
            raise InflateError("stored block length check")
        p += 4
        if p + ln > self.n:
            raise InflateError("stored block cut")
        self.out += d[p:p + ln]
        self.pos = p + ln

    def codes(self, lt: list[int], lm: int, dt: list[int], dm: int) -> None:
        out = self.out
        d64 = self.d64
        while True:
            s = self.symbol(lt, lm)
            if s < 256:
                out.append(s)
                continue
            if s == 256:
                return
            s -= 257
            if s >= 29:
                raise InflateError("bad length code")
            if s == 28 and d64:
                length = 3 + self.bits(16)
            else:
                length = _LBASE[s] + self.bits(_LEXT[s])
            if not dm:
                raise InflateError("distance code used but none defined")
            s = self.symbol(dt, dm)
            if s >= (32 if d64 else 30):
                raise InflateError("bad distance code")
            dist = _DBASE[s] + self.bits(_DEXT[s])
            if dist > len(out):
                raise InflateError("distance reaches before the start")
            if dist >= length:
                out += out[-dist:len(out) - dist + length]
            else:
                chunk = out[-dist:]
                reps, rest = divmod(length, dist)
                out += chunk * reps + chunk[:rest]
            if len(out) > self.max_out:
                raise InflateError("output over the limit")

    def run(self) -> tuple[bytes, int]:
        while True:
            final = self.bits(1)
            btype = self.bits(2)
            if btype == 0:
                self.stored()
            elif btype == 3:
                raise InflateError("reserved block type")
            elif btype == 1:
                self.codes(*_FIXED_L, *_FIXED_D)
            else:
                self.codes(*self.dynamic_tables())
            if len(self.out) > self.max_out:
                raise InflateError("output over the limit")
            if final:
                break
        if self.used_padding():
            raise InflateError("deflate data ends early")
        return bytes(self.out), self.pos - (self.bitcnt - self.pad) // 8


def inflate(data: bytes, deflate64: bool = False, max_out: int = 1 << 30, start: int = 0) -> tuple[bytes, int]:
    """Decode one deflate stream from ``data[start:]``: (output, offset just after the stream). InflateError on damage,
    when the output would pass ``max_out`` or when the input ends first."""
    return _Inflater(data, deflate64, max_out, start).run()