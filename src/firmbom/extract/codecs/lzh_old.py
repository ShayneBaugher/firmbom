"""The older LHA/LArc methods: ``-lh1-`` (adaptive Huffman), ``-lzs-`` and ``-lz5-`` (LArc LZSS).

Written from the descriptions in the LHa format notes and the public ``lhasa`` test archives (the layouts are the ones
Haruhiko Okumura's LHarc 1.x and Haruyasu Yoshizaki's LHA used; ``lhasa`` is ISC licensed, https://github.com/fragglet/lhasa),
then compared with ``lhasa``'s decoder on the original producers' archives. The code below is a fresh implementation.

* ``-lh1-``: a 4096-byte window pre-filled with spaces, a dynamic Huffman tree of 314 codes (256 literals, 58 match
  lengths of 3..60) that is updated after every code (nodes kept ordered by frequency, a node that gains a count first swaps
  with the leftmost node of its frequency) and rebuilt with halved counts when the root reaches 32768. A match is followed
  by a 6-bit-prefix-coded offset (the prefix is a fixed code of 3..8 bits, then 6 raw bits). Bits are read from the most
  significant end of each byte.
* ``-lzs-``: 2048-byte window of spaces, writing starts at 2031. One flag bit: 1 is a literal byte, 0 a match of an 11-bit
  absolute window position and a 4-bit length (+2).
* ``-lz5-``: 4096-byte window with a fixed starting pattern, writing starts at 4078. A control byte holds eight flags (least
  significant first): 1 literal, 0 a match of two bytes (position low 8 bits, then position high 4 bits and length - 3).

None has a check of its own: callers accept the output when the header CRC-16 agrees.
"""

from __future__ import annotations

from . import CodecError, OutputLimit

_NCODES = 314
_NNODES = 2 * _NCODES - 1
_LIMIT = 32768
# offset prefix codes: number of codes with 3, 4, ... 8 bits (they cover 64 offsets)
_OFF_COUNTS = (1, 3, 8, 12, 24, 16)


def _offset_tables() -> tuple[list[int], list[int]]:
    lookup = [0] * 256
    length = [0] * 64
    code = 0
    off = 0
    for i, n in enumerate(_OFF_COUNTS):
        ln = i + 3
        step = 1 << (8 - ln)
        for _ in range(n):
            for k in range(step):
                lookup[code + k] = off
            length[off] = ln
            code += step
            off += 1
    return lookup, length


_OFF_LOOKUP, _OFF_LEN = _offset_tables()


class _Tree:
    """The adaptive code tree of -lh1-; node 0 is the root and frequencies never increase to the right."""

    def __init__(self) -> None:
        n = _NNODES
        self.leaf = [False] * n
        self.child = [0] * n  # leaf: the code; branch: index of the right child (the left one is child - 1)
        self.parent = [0] * n
        self.freq = [0] * n
        self.where = [0] * _NCODES  # code -> node index
        self.first = [-1] * (_LIMIT + 2)  # frequency -> leftmost node with it
        for code in range(_NCODES):
            i = n - 1 - code
            self.leaf[i] = True
            self.child[i] = code
            self.freq[i] = 1
            self.where[code] = i
        c = n - 1
        for i in range(n - _NCODES - 1, -1, -1):
            self.child[i] = c
            self.parent[c] = self.parent[c - 1] = i
            self.freq[i] = self.freq[c] + self.freq[c - 1]
            c -= 2
        self._firsts()

    def _firsts(self) -> None:
        first = self.first
        for k in range(len(first)):
            first[k] = -1
        for i in range(_NNODES - 1, -1, -1):
            first[self.freq[i]] = i

    def _lead(self, i: int) -> int:
        j = self.first[self.freq[i]]
        if j == i:
            return i
        leaf, child, parent, where = self.leaf, self.child, self.parent, self.where
        leaf[i], leaf[j] = leaf[j], leaf[i]
        child[i], child[j] = child[j], child[i]
        for k in (i, j):
            if leaf[k]:
                where[child[k]] = k
            else:
                parent[child[k]] = parent[child[k] - 1] = k
        return j

    def update(self, code: int) -> None:
        freq, first = self.freq, self.first
        if freq[0] >= _LIMIT:
            self._rebuild()
        old = freq[0]
        freq[0] = old + 1
        first[old] = -1
        first[old + 1] = 0
        i = self.where[code]
        parent = self.parent
        while i:
            i = self._lead(i)
            f = freq[i]
            freq[i] = f + 1
            if i + 1 < _NNODES and freq[i + 1] == f:
                first[f] = i + 1
            else:
                first[f] = -1
            if freq[i - 1] != f + 1:
                first[f + 1] = i
            i = parent[i]

    def _rebuild(self) -> None:
        leaf, child, freq, parent, where = self.leaf, self.child, self.freq, self.parent, self.where
        j = 0
        for i in range(_NNODES):
            if leaf[i]:
                leaf[j] = True
                child[j] = child[i]
                freq[j] = (freq[i] + 1) // 2
                j += 1
        lp = _NCODES - 1
        c = _NNODES - 1
        i = _NNODES - 1
        while i >= 0:
            while c - i < 2:
                leaf[i], child[i], freq[i] = True, child[lp], freq[lp]
                where[child[i]] = i
                i -= 1
                lp -= 1
            f = freq[c] + freq[c - 1]
            while lp >= 0 and f >= freq[lp]:
                leaf[i], child[i], freq[i] = True, child[lp], freq[lp]
                where[child[i]] = i
                i -= 1
                lp -= 1
            leaf[i], child[i], freq[i] = False, c, f
            parent[c] = parent[c - 1] = i
            i -= 1
            c -= 2
        self._firsts()


def lh1(data: bytes, out_size: int, max_out: int | None = None, progress=None) -> bytes:
    """Decode an ``-lh1-`` stream to exactly ``out_size`` bytes."""
    if max_out is not None and out_size > max_out:
        raise OutputLimit(f"output would pass {max_out} bytes")
    nbits = len(data) * 8
    buf = bytes(data) + b"\0\0\0"
    tree = _Tree()
    leaf, child = tree.leaf, tree.child
    ring = bytearray(b" " * 4096)
    rpos = 0
    out = bytearray()
    bp = 0
    nxt = 1 << 15
    while len(out) < out_size:
        if progress is not None and len(out) >= nxt:
            progress()
            nxt = len(out) + (1 << 15)
        node = 0
        while not leaf[node]:
            if bp >= nbits:
                raise CodecError("LH1 stream cut short")
            node = child[node] - ((buf[bp >> 3] >> (7 - (bp & 7))) & 1)
            bp += 1
        code = child[node]
        tree.update(code)
        if code < 256:
            out.append(code)
            ring[rpos] = code
            rpos = (rpos + 1) & 4095
            continue
        if bp + 9 > nbits:
            raise CodecError("LH1 stream cut short")
        w = buf[bp >> 3] << 16 | buf[(bp >> 3) + 1] << 8 | buf[(bp >> 3) + 2]
        off = _OFF_LOOKUP[(w >> (16 - (bp & 7))) & 0xFF]
        bp += _OFF_LEN[off]
        if bp + 6 > nbits:
            raise CodecError("LH1 stream cut short")
        w = buf[bp >> 3] << 16 | buf[(bp >> 3) + 1] << 8 | buf[(bp >> 3) + 2]
        off = off << 6 | ((w >> (18 - (bp & 7))) & 0x3F)
        bp += 6
        src = (rpos - off - 1) & 4095
        for _ in range(code - 253):
            b = ring[src]
            src = (src + 1) & 4095
            out.append(b)
            ring[rpos] = b
            rpos = (rpos + 1) & 4095
    del out[out_size:]
    return bytes(out)


def lzs(data: bytes, out_size: int, max_out: int | None = None, progress=None) -> bytes:
    if max_out is not None and out_size > max_out:
        raise OutputLimit(f"output would pass {max_out} bytes")
    nbits = len(data) * 8
    buf = bytes(data) + b"\0\0\0"
    ring = bytearray(b" " * 2048)
    rpos = 2048 - 17
    out = bytearray()
    bp = 0
    nxt = 1 << 16
    while len(out) < out_size:
        if progress is not None and len(out) >= nxt:
            progress()
            nxt = len(out) + (1 << 16)
        if (buf[bp >> 3] >> (7 - (bp & 7))) & 1:
            if bp + 9 > nbits:
                raise CodecError("LZS stream cut short")
            bp += 1
            v = buf[bp >> 3] << 16 | buf[(bp >> 3) + 1] << 8 | buf[(bp >> 3) + 2]
            b = (v >> (16 - (bp & 7))) & 0xFF
            bp += 8
            out.append(b)
            ring[rpos] = b
            rpos = (rpos + 1) & 2047
        else:
            if bp + 16 > nbits:
                raise CodecError("LZS stream cut short")
            bp += 1
            v = buf[bp >> 3] << 16 | buf[(bp >> 3) + 1] << 8 | buf[(bp >> 3) + 2]
            v = (v >> (9 - (bp & 7))) & 0x7FFF
            bp += 15
            src, n = v >> 4, (v & 15) + 2
            for _ in range(n):
                b = ring[src]
                src = (src + 1) & 2047
                out.append(b)
                ring[rpos] = b
                rpos = (rpos + 1) & 2047
    del out[out_size:]
    return bytes(out)


def _lz5_ring() -> bytes:
    r = bytearray()
    for i in range(256):
        r += bytes([i]) * 13
    r += bytes(range(256))
    r += bytes(255 - i for i in range(256))
    r += bytes(128) + b" " * 110 + bytes(18)
    assert len(r) == 4096
    return bytes(r)


_LZ5_RING = _lz5_ring()


def lz5(data: bytes, out_size: int, max_out: int | None = None, progress=None) -> bytes:
    if max_out is not None and out_size > max_out:
        raise OutputLimit(f"output would pass {max_out} bytes")
    ring = bytearray(_LZ5_RING)
    rpos = 4096 - 18
    out = bytearray()
    i, n = 0, len(data)
    nxt = 1 << 16
    while len(out) < out_size:
        if progress is not None and len(out) >= nxt:
            progress()
            nxt = len(out) + (1 << 16)
        if i >= n:
            raise CodecError("LZ5 stream cut short")
        ctrl = data[i]
        i += 1
        for bit in range(8):
            if len(out) >= out_size:
                break
            if ctrl >> bit & 1:
                if i >= n:
                    raise CodecError("LZ5 stream cut short")
                b = data[i]
                i += 1
                out.append(b)
                ring[rpos] = b
                rpos = (rpos + 1) & 4095
            else:
                if i + 2 > n:
                    raise CodecError("LZ5 stream cut short")
                lo, hi = data[i], data[i + 1]
                i += 2
                src = lo | (hi & 0xF0) << 4
                for _ in range((hi & 15) + 3):
                    b = ring[src]
                    src = (src + 1) & 4095
                    out.append(b)
                    ring[rpos] = b
                    rpos = (rpos + 1) & 4095
    del out[out_size:]
    return bytes(out)
