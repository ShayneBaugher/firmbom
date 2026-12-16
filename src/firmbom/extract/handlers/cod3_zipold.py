"""Zip methods 1 to 6 of the first PKZIP generation: Shrink, Reduce (factors 1-4) and Implode. No handler of its own:
``cod_zipmethods.decode`` calls these, and the caller checks the size and CRC-32 of the result.

Layouts (APPNOTE 6.3.10, https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT, sections 5.1 to 5.4); all bit
streams are read least significant bit first.

* Shrink (5.1): LZW with codes of 9 to 13 bits. The code 256 introduces a control code: 1 widens the codes by one bit, 2
  frees every table entry that no other entry uses as its prefix ("partial clear"). New entries take the lowest free
  slot from 257 up.
* Reduce (5.2): for each byte value from 255 down to 0 a follower set (6 bits for the count, at most 32, then that many
  bytes). The bytes of the stream are coded relative to the previous byte's follower set (a flag bit, then an index of
  ceil(log2 n) bits, or the byte itself in 8 bits); the result is expanded by the repeat marker 0x90 (a length and a
  distance into the output so far, sizes depending on the factor 1-4).
* Implode (5.3, 5.4): an optional literal tree and two trees for the lengths and distances (Shannon-Fano codes built from
  a table of lengths), a 4 KiB or 8 KiB window (general purpose bit 1) and two or three trees (bit 2).

Every function gets the exact size of the member and returns exactly that many bytes or raises ValueError.
"""

from __future__ import annotations

HANDLERS: list = []


class _Bits:
    """LSB-first bit reader over bytes; reading past the end raises ValueError."""

    __slots__ = ("data", "pos", "acc", "n")

    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0
        self.acc = 0
        self.n = 0

    def read(self, k: int) -> int:
        while self.n < k:
            if self.pos >= len(self.data):
                raise ValueError("compressed data ends early")
            self.acc |= self.data[self.pos] << self.n
            self.pos += 1
            self.n += 8
        v = self.acc & ((1 << k) - 1)
        self.acc >>= k
        self.n -= k
        return v

    def peek(self, k: int) -> int:
        """The next ``k`` bits, zero-padded past the end (the caller checks the code length it matched)."""
        while self.n < k and self.pos < len(self.data):
            self.acc |= self.data[self.pos] << self.n
            self.pos += 1
            self.n += 8
        return self.acc & ((1 << k) - 1)

    def drop(self, k: int) -> None:
        if k > self.n:
            raise ValueError("compressed data ends early")
        self.acc >>= k
        self.n -= k


# ----------------------------------------------------------------------------------------------------- shrink
def unshrink(raw: bytes, usize: int) -> bytes:
    parent = [-1] * 8192
    suffix = [0] * 8192
    used = [False] * 8192
    for i in range(256):
        used[i] = True
    bits = _Bits(raw)
    size = 9
    out = bytearray()
    prev = -1
    free = 257

    def expand(code: int) -> bytes:
        s = bytearray()
        n = 0
        while code >= 0:
            s.append(suffix[code])
            code = parent[code]
            n += 1
            if n > 8192:
                raise ValueError("shrink table loops")
        s.reverse()
        return bytes(s)

    for i in range(256):
        suffix[i] = i
    while len(out) < usize:
        try:
            code = bits.read(size)
        except ValueError:
            break
        if code == 256:
            ctl = bits.read(size)
            if ctl == 1:
                if size >= 13:
                    raise ValueError("shrink code size above 13 bits")
                size += 1
            elif ctl == 2:
                has_child = [False] * 8192
                for c in range(257, 8192):
                    if used[c] and parent[c] >= 256:
                        has_child[parent[c]] = True
                for c in range(257, 8192):
                    if used[c] and not has_child[c]:
                        used[c] = False
                free = 257
            else:
                raise ValueError(f"shrink control code {ctl}")
            continue
        while free < 8192 and used[free]:
            free += 1
        if prev < 0:
            if code > 255:
                raise ValueError("shrink stream starts with a table code")
            s = bytes((code,))
        else:
            if used[code]:
                s = expand(code)
                first = s[0]
            elif code == free and free < 8192:
                first = expand(prev)[0]
                s = None
            else:
                raise ValueError("shrink code not in the table")
            if free < 8192:
                parent[free], suffix[free], used[free] = prev, first, True
                if s is None:
                    s = expand(free)
            elif s is None:
                raise ValueError("shrink table full")
        out += s
        prev = code
    if len(out) < usize:
        raise ValueError("shrink data ends before the member's size")
    return bytes(out[:usize])


# ----------------------------------------------------------------------------------------------------- reduce
_LEN_BITS = {1: 7, 2: 6, 3: 5, 4: 4}


def _ceil_log2(n: int) -> int:
    return (n - 1).bit_length() if n > 1 else 0


def unreduce(raw: bytes, usize: int, factor: int) -> bytes:
    if factor not in _LEN_BITS:
        raise ValueError(f"reduce factor {factor}")
    bits = _Bits(raw)
    follow: list[list[int]] = [[] for _ in range(256)]
    for x in range(255, -1, -1):
        n = bits.read(6)
        if n > 32:
            raise ValueError("reduce follower set larger than 32")
        follow[x] = [bits.read(8) for _ in range(n)]
    lbits = _LEN_BITS[factor]
    lmask = (1 << lbits) - 1
    out = bytearray()
    last = 0

    def nxt() -> int:
        nonlocal last
        fs = follow[last]
        if not fs:
            b = bits.read(8)
        elif bits.read(1):
            b = bits.read(8)
        else:
            idx = bits.read(_ceil_log2(len(fs)))
            if idx >= len(fs):
                raise ValueError("reduce follower index out of range")
            b = fs[idx]
        last = b
        return b

    while len(out) < usize:
        try:
            b = nxt()
        except ValueError:
            break
        if b != 0x90:
            out.append(b)
            continue
        v = nxt()
        if v == 0:
            out.append(0x90)
            continue
        length = v & lmask
        if length == lmask:
            length += nxt()
        length += 3
        dist = (v >> lbits) * 256 + nxt() + 1
        if dist > len(out):
            raise ValueError("reduce distance before the start of the output")
        for _ in range(length):
            out.append(out[-dist])
            if len(out) >= usize + 0x10000:
                raise ValueError("reduce match runs past the member's size")
    if len(out) < usize:
        raise ValueError("reduce data ends before the member's size")
    return bytes(out[:usize])


# ----------------------------------------------------------------------------------------------------- implode
def _read_lengths(bits: _Bits, count: int) -> list[int]:
    n = bits.read(8) + 1
    out: list[int] = []
    for _ in range(n):
        b = bits.read(8)
        out += [(b & 15) + 1] * ((b >> 4) + 1)
    if len(out) != count:
        raise ValueError(f"implode tree describes {len(out)} codes, not {count}")
    return out


def _table(lengths: list[int]) -> tuple[list[tuple[int, int] | None], int]:
    """A decoding table indexed by the next ``maxlen`` stream bits: (symbol, code length), from the Shannon-Fano
    construction of APPNOTE 5.4 (codes counted down from the longest, then bit-reversed)."""
    count = len(lengths)
    order = sorted(range(count), key=lambda i: (lengths[i], i))  # ascending lengths, original order kept
    code = incr = last = 0
    codes: dict[int, int] = {}
    for sym in reversed(order):
        code += incr
        if lengths[sym] != last:
            last = lengths[sym]
            incr = 1 << (16 - last)
        codes[sym] = code
    maxlen = max(lengths)
    table: list[tuple[int, int] | None] = [None] * (1 << maxlen)
    for sym, c in codes.items():
        n = lengths[sym]
        if c >= 1 << 16:
            raise ValueError("implode code lengths over-subscribed")
        rev = int(format(c >> (16 - n), f"0{n}b")[::-1], 2)  # the top n bits of the 16-bit code, reversed
        for fill in range(rev, 1 << maxlen, 1 << n):
            if table[fill] is not None:
                raise ValueError("implode codes overlap")
            table[fill] = (sym, n)
    return table, maxlen


def _sym(bits: _Bits, t: tuple[list, int]) -> int:
    table, maxlen = t
    e = table[bits.peek(maxlen)]
    if e is None:
        raise ValueError("implode code not in its tree")
    bits.drop(e[1])
    return e[0]


def explode(raw: bytes, usize: int, flags: int) -> bytes:
    big_window = bool(flags & 2)
    literal_tree = bool(flags & 4)
    bits = _Bits(raw)
    lit = _table(_read_lengths(bits, 256)) if literal_tree else None
    ltree = _table(_read_lengths(bits, 64))
    dtree = _table(_read_lengths(bits, 64))
    low = 7 if big_window else 6
    minlen = 3 if literal_tree else 2
    out = bytearray()
    while len(out) < usize:
        try:
            flag = bits.read(1)
            if flag:
                out.append(_sym(bits, lit) if lit else bits.read(8))
                continue
            dlow = bits.read(low)
            dist = (_sym(bits, dtree) << low | dlow) + 1
            length = _sym(bits, ltree)
            if length == 63:
                length += bits.read(8)
        except ValueError:
            break
        length += minlen
        if dist > len(out):
            raise ValueError("implode distance before the start of the output")
        if len(out) + length > usize + 0x10000:
            raise ValueError("implode match runs past the member's size")
        for _ in range(length):
            out.append(out[-dist])
    if len(out) < usize:
        raise ValueError("implode data ends before the member's size")
    return bytes(out[:usize])
