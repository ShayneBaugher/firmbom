"""LZMS decompression (the raw block format used by solid / ESD WIM resources and LZMS WIM chunks).

Written from the format description in the public wimlib sources (layout and constants only; no code is copied). A block is
read from both ends in 16-bit little-endian units, most significant bit first:

* forwards: a binary range decoder (range and code start at 0xffffffff and the first 32 bits). Every decision (literal or
  match, LZ or delta, explicit or repeated offset, which repeat) has a context table indexed by the last 4 / 5 / 6 decisions
  of that kind; an entry keeps the last 64 bits coded with it, the probability of a 0 is (zeros among them) / 64, clamped
  to 1..63;
* backwards: Huffman codes and raw bits. Five adaptive canonical codes (literals, LZ offset slots, length slots, delta offset
  slots, delta powers) start with all frequencies 1, are rebuilt after 1024 / 1024 / 512 / 1024 / 512 symbols and halve
  their frequencies (f >> 1) + 1 at each rebuild. The code is the plain Huffman code with ties broken in favour of leaves.

Matches: LZ (length, offset) with three repeat offsets (a used offset leaves the queue at once and re-enters at the front
after the *next* item), and delta matches (span 2^power, raw offset in spans) with three repeat (power, offset) pairs. After
the last item an x86 call/jump filter is undone over the whole block. Anything inconsistent raises LzmsError.
"""

from __future__ import annotations

import re
import struct

HANDLERS: list = []  # a helper module, not a format

MASK64 = (1 << 64) - 1
MAX_LEN = 15
_OFF_RLE = [(0, 8), (2, 9), (3, 7), (4, 10), (5, 15), (6, 15), (7, 20), (8, 20), (9, 30), (10, 33), (11, 40), (12, 42),
            (13, 45), (14, 60), (15, 73), (16, 80), (17, 85), (18, 95), (19, 105), (20, 6), (30, 1)]
LEN_EXTRA = [0] * 26 + [1] * 4 + [2] * 6 + [3] * 4 + [4] * 5 + [5, 5, 6, 7, 8, 9, 10, 16, 30]
OFF_EXTRA = [e for e, n in _OFF_RLE for _ in range(n)]
OFF_BASE = [1]
for _e in OFF_EXTRA:
    OFF_BASE.append(OFF_BASE[-1] + (1 << _e))
LEN_BASE = [1]
for _e in LEN_EXTRA:
    LEN_BASE.append(LEN_BASE[-1] + (1 << _e))
_OPCODES = re.compile(rb"[\x48\x4c\xe8\xe9\xf0\xff]")


class LzmsError(Exception):
    pass


def _num_offset_slots(size: int) -> int:
    if size < 2:
        return 0
    v, lo, hi = size - 1, 0, len(OFF_EXTRA) - 1
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if OFF_BASE[mid] <= v:
            lo = mid
        else:
            hi = mid - 1
    return lo + 1


def _code_lengths(freqs: list[int]) -> list[int]:
    """Huffman code lengths (leaves win ties), assigned to symbols sorted by (frequency, symbol) as the format needs."""
    n_syms = len(freqs)
    order = sorted((f, s) for s, f in enumerate(freqs) if f)
    n = len(order)
    lens = [0] * n_syms
    if n == 0:
        return lens
    if n == 1:
        sym = order[0][1]
        lens[0] = 1
        if (sym or 1) < n_syms:
            lens[sym or 1] = 1
        return lens
    leaf = [f for f, _s in order]
    internal: list[int] = []
    parent: list[int] = []
    i = b = 0
    last = n - 1
    while len(internal) < last:
        e = len(internal)
        if i + 1 <= last and (b == e or leaf[i + 1] <= internal[b]):
            new = leaf[i] + leaf[i + 1]
            i += 2
        elif b + 2 <= e and (i > last or internal[b + 1] < leaf[i]):
            new = internal[b] + internal[b + 1]
            parent[b] = parent[b + 1] = e
            b += 2
        else:
            new = leaf[i] + internal[b]
            parent[b] = e
            i += 1
            b += 1
        internal.append(new)
        parent.append(0)
    counts = [0] * (MAX_LEN + 2)
    counts[1] = 2
    depth = [0] * len(internal)
    for node in range(len(internal) - 2, -1, -1):
        d = depth[parent[node]] + 1
        depth[node] = d
        ln = d
        if ln >= MAX_LEN:
            ln = MAX_LEN
            while True:
                ln -= 1
                if counts[ln]:
                    break
        counts[ln] -= 1
        counts[ln + 1] += 2
    k = 0
    for ln in range(MAX_LEN, 0, -1):
        for _ in range(counts[ln]):
            if k >= n:
                raise LzmsError("inconsistent Huffman lengths")
            lens[order[k][1]] = ln
            k += 1
    return lens


class _Huff:
    """One adaptive code: decode table, frequency counts, rebuild schedule."""

    __slots__ = ("n", "freq", "every", "left", "bits", "table")

    def __init__(self, n: int, every: int):
        self.n, self.every = n, every
        self.freq = [1] * n
        self.build()

    def build(self) -> None:
        lens = _code_lengths(self.freq)
        top = max(lens) if lens else 0
        self.bits = top
        table = [0] * (1 << top)
        code = 0
        for ln in range(1, top + 1):
            for sym in range(self.n):
                if lens[sym] == ln:
                    span = 1 << (top - ln)
                    start = code << (top - ln)
                    if start + span > len(table):
                        raise LzmsError("over-subscribed Huffman code")
                    table[start:start + span] = [(sym << 4) | ln] * span
                    code += 1
            code <<= 1
        self.table = table
        self.left = self.every

    def rebuild(self) -> None:
        self.build()
        self.freq = [(f >> 1) + 1 for f in self.freq]


class _Reader:
    """The backwards bit stream and the forwards range decoder over one block."""

    def __init__(self, data: bytes):
        if len(data) < 4 or len(data) & 1:
            raise LzmsError("bad LZMS block size")
        self.d = data
        self.begin = 0
        self.nxt = len(data)  # next 16-bit unit read backwards ends here
        self.buf = 0
        self.have = 0
        self.rng = 0xFFFFFFFF
        self.code = (struct.unpack_from("<H", data, 0)[0] << 16) | struct.unpack_from("<H", data, 2)[0]
        self.fwd = 4
        self.zero_loads = 0  # 16-bit units supplied as zeros after the backward stream ran out
        self.overrun = 0  # range decoder renormalisations after the forward stream ran out

    def bits(self, n: int) -> int:
        if n == 0:
            return 0
        while self.have < n:
            if self.nxt > self.begin:
                self.nxt -= 2
                self.buf = (self.buf << 16) | (self.d[self.nxt] | self.d[self.nxt + 1] << 8)
            else:
                self.zero_loads += 1
                if self.zero_loads > 8:
                    raise LzmsError("bit stream exhausted")
                self.buf <<= 16
            self.have += 16
        self.have -= n
        v = self.buf >> self.have
        self.buf &= (1 << self.have) - 1
        return v

    def sym(self, h: _Huff) -> int:
        top = h.bits
        while self.have < top:
            if self.nxt > self.begin:
                self.nxt -= 2
                self.buf = (self.buf << 16) | (self.d[self.nxt] | self.d[self.nxt + 1] << 8)
            else:
                self.zero_loads += 1
                if self.zero_loads > 8:
                    raise LzmsError("bit stream exhausted")
                self.buf <<= 16
            self.have += 16
        e = h.table[self.buf >> (self.have - top)] if top else 0
        ln = e & 15
        if ln == 0:
            raise LzmsError("invalid Huffman code")
        self.have -= ln
        self.buf &= (1 << self.have) - 1
        s = e >> 4
        h.freq[s] += 1
        h.left -= 1
        if h.left == 0:
            h.rebuild()
        return s


class _Ctx:
    """Probability entries of one decision class: zeros among the last 64 bits and those bits."""

    __slots__ = ("zeros", "hist", "mask", "state")

    def __init__(self, n: int):
        self.zeros = [48] * n
        self.hist = [0x55555555] * n
        self.mask = n - 1
        self.state = 0


def _bit(r: _Reader, c: _Ctx) -> int:
    i = c.state
    z = c.zeros[i]
    prob = z if 0 < z < 64 else (1 if z == 0 else 63)
    if r.rng < 0x10000:
        r.rng = (r.rng << 16) & 0xFFFFFFFF
        code = (r.code << 16) & 0xFFFFFFFF
        if r.fwd + 2 <= len(r.d):
            code |= r.d[r.fwd] | r.d[r.fwd + 1] << 8
            r.fwd += 2
        else:
            r.overrun += 1
            if r.overrun > 64:
                raise LzmsError("range coder input exhausted")
        r.code = code
    bound = (r.rng >> 6) * prob
    if r.code < bound:
        r.rng = bound
        bit = 0
    else:
        r.rng -= bound
        r.code -= bound
        bit = 1
    h = c.hist[i]
    c.zeros[i] = z + (h >> 63) - bit
    c.hist[i] = ((h << 1) | bit) & MASK64
    c.state = ((i << 1) & c.mask) | bit
    return bit


def _x86_undo(buf: bytearray) -> None:
    size = len(buf)
    if size <= 17:
        return
    usage = {}
    last_pos = -1023 - 1
    tail = size - 16
    p = 1
    search = _OPCODES.search
    while True:
        m = search(buf, p, tail)
        if m is None:
            break
        p = m.start()
        op = buf[p]
        nbytes = 0
        limit = 1023
        if op >= 0xF0:
            if op & 0x0F:
                if buf[p + 1] == 0x15:
                    nbytes = 2
            elif buf[p + 1] == 0x83 and buf[p + 2] == 0x05:
                nbytes = 3
        elif op <= 0x4C:
            if buf[p + 2] & 7 == 5 and (buf[p + 1] == 0x8D or (buf[p + 1] == 0x8B and not op & 4 and not buf[p + 2] & 0xF0)):
                nbytes = 3
        elif op & 1:
            p += 4
        else:
            nbytes = 1
            limit >>= 1
        if not nbytes:
            p += 1
            continue
        i = p
        p += nbytes
        if i - last_pos <= limit:
            n = struct.unpack_from("<I", buf, p)[0]
            struct.pack_into("<I", buf, p, (n - i) & 0xFFFFFFFF)
        target = (i + struct.unpack_from("<H", buf, p)[0]) & 0xFFFF
        i += nbytes + 3
        if i - usage.get(target, -65536) <= 65535:
            last_pos = i
        usage[target] = i
        p += 4


def decompress(data: bytes, out_len: int) -> bytes:
    """One raw LZMS block of ``len(data)`` bytes that expands to exactly ``out_len`` bytes."""
    if out_len == 0:
        return b""
    r = _Reader(data)
    nslots = _num_offset_slots(out_len)
    lit, lzo, lng = _Huff(256, 1024), _Huff(nslots, 1024), _Huff(54, 512)
    dlo, dpw = _Huff(nslots, 1024), _Huff(8, 512)
    main, match, lz, delta = _Ctx(16), _Ctx(32), _Ctx(64), _Ctx(64)
    lzr, dlr = [_Ctx(64), _Ctx(64)], [_Ctx(64), _Ctx(64)]
    out = bytearray()
    lzq = [1, 2, 3, 4]
    dq = [1, 2, 3, 4]
    prev = 0
    while len(out) < out_len:
        if not _bit(r, main):
            out.append(r.sym(lit))
            prev = 0
            continue
        if not _bit(r, match):
            lzq, off = _lz_offset(r, lz, lzr, lzo, lzq, prev)
            prev = 1
            ln = _length(r, lng)
            if off > len(out) or ln > out_len - len(out):
                raise LzmsError("LZ match out of range")
            if off >= ln:
                out += out[-off:len(out) - off + ln]
            else:
                pat = bytes(out[-off:])
                out += (pat * (ln // off + 1))[:ln]
            continue
        dq, pair = _delta_pair(r, delta, dlr, dlo, dpw, dq, prev)
        prev = 2
        power, raw = pair >> 32, pair & 0xFFFFFFFF
        ln = _length(r, lng)
        span, off = 1 << power, raw << power
        if off + span > len(out) or ln > out_len - len(out):
            raise LzmsError("delta match out of range")
        for _ in range(ln):
            j = len(out)
            out.append((out[j - off] + out[j - span] - out[j - off - span]) & 0xFF)
    _x86_undo(out)
    return bytes(out)


def _length(r: _Reader, h: _Huff) -> int:
    slot = r.sym(h)
    return LEN_BASE[slot] + r.bits(LEN_EXTRA[slot])


def _offset(r: _Reader, h: _Huff) -> int:
    slot = r.sym(h)
    return OFF_BASE[slot] + r.bits(OFF_EXTRA[slot])


def _lz_offset(r, lz, reps, huff, q, prev):
    if not _bit(r, lz):
        off = _offset(r, huff)
        q = [off, q[0], q[1], q[2]]
        return q, off
    p = prev & 1
    k = 0 if not _bit(r, reps[0]) else 1 if not _bit(r, reps[1]) else 2
    off = q[k + p]
    q = list(q)
    q[k + p] = q[k]
    for j in range(k, 0, -1):
        q[j] = q[j - 1]
    q[0] = off
    return q, off


def _delta_pair(r, delta, reps, hoff, hpow, q, prev):
    if not _bit(r, delta):
        power = r.sym(hpow)
        raw = _offset(r, hoff)
        pair = (power << 32) | raw
        return [pair, q[0], q[1], q[2]], pair
    p = prev >> 1
    k = 0 if not _bit(r, reps[0]) else 1 if not _bit(r, reps[1]) else 2
    pair = q[k + p]
    q = list(q)
    q[k + p] = q[k]
    for j in range(k, 0, -1):
        q[j] = q[j - 1]
    q[0] = pair
    return q, pair
