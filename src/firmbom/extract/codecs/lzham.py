"""LZHAM decompressor (Rich Geldreich's LZHAM codec, version 1.x stream format), written in pure Python.

There is no stand-alone format description; the layout below was worked out by reading the public-domain reference
decoder (https://github.com/richgel999/lzham_codec_devel, ``lzhamdecomp/``: ``lzham_lzdecomp.cpp``, ``lzham_symbol_codec.*``,
``lzham_prefix_coding.cpp``, ``lzham_huffman_codes.cpp``) and the code is a fresh implementation.

Stream (one bit stream, most significant bit first inside each byte; the decoder reads zeros past the end):

* blocks, each started by a 2-bit type: 0 sync (2-bit flush type, align to a byte, 16 zero bits, then 0xFFFF), 1 compressed,
  2 raw (24-bit length - 1, 8-bit check = xor of the three length bytes, align, the bytes), 3 end of stream.
  After the end block: align to a byte and a big-endian Adler-32 of the output.
* a compressed block: a 2-bit flush type (1: shorten the Huffman update intervals, 2: reset every model), a binary
  arithmetic coder (4 start bytes; 11-bit probabilities, shift 5; its renormalisation bytes are read from the same bit
  stream, so they may sit at any bit offset) that carries the "is match", "is rep", "is rep0", "rep0 length 1", "is rep1" and
  "is rep2" decisions of a 12-state machine, and six adaptive Huffman models for the rest (literals, delta literals
  that are xored with the byte at the last distance, main match symbols, two rep-length and two large-length tables,
  and the low 4 bits of a distance). A Huffman model keeps symbol counts and rebuilds its canonical code (lengths from
  Moffat-Katajainen, limited to 16 bits) every ``update_cycle`` symbols, a cycle that grows with use. Symbol 0 of the main
  table ends the block (byte aligned), symbol 1 resets the match state.
* the table update rate (1..20, default 8) is a decoder parameter that is not stored in the stream; ``decompress`` takes it.
  Streams that were made with a preset dictionary cannot be read.
"""

from __future__ import annotations

import zlib

from . import CodecError, OutputLimit

MIN_DICT, MAX_DICT = 15, 29
DEFAULT_RATE = 8
MAX_CODE = 16
_SLOTS = (30, 32, 34, 36, 38, 40, 42, 44, 46, 48, 50, 52, 54, 58, 66)
# (max update interval, slow rate) for table update rates 1..20
_RATES = ((4, 32), (5, 33), (6, 34), (7, 35), (8, 36), (16, 48), (32, 72), (64, 64), (98, 80), (128, 96), (192, 112),
          (256, 128), (512, 160), (1024, 192), (2048, 224), (2048, 256), (2048, 288), (2048, 320), (2048, 352),
          (2048, 384))
_LIT_NEXT = (0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 4, 5)
_HUGE_BASE = (258, 258 + 256, 258 + 256 + 1024, 258 + 256 + 1024 + 4096)
_HUGE_BITS = (8, 10, 12, 16)


def _slot_tables():
    extra, base, j, acc = [], [], 0, 0
    for i in range(0, 128, 2):
        extra += [j, j]
        if i != 0 and j < 25:
            j += 1
    for e in extra:
        base.append(acc)
        acc += 1 << e
    return extra, base


_EXTRA, _BASE = _slot_tables()


def _min_redundancy(a: list[int]) -> None:
    """Moffat-Katajainen in-place code lengths; ``a`` holds the frequencies sorted ascending and receives lengths."""
    n = len(a)
    if n == 0:
        return
    if n == 1:
        a[0] = 0
        return
    a[0] += a[1]
    root, leaf = 0, 2
    for nxt in range(1, n - 1):
        if leaf >= n or a[root] < a[leaf]:
            a[nxt] = a[root]
            a[root] = nxt
            root += 1
        else:
            a[nxt] = a[leaf]
            leaf += 1
        if leaf >= n or (root < nxt and a[root] < a[leaf]):
            a[nxt] += a[root]
            a[root] = nxt
            root += 1
        else:
            a[nxt] += a[leaf]
            leaf += 1
    a[n - 2] = 0
    for nxt in range(n - 3, -1, -1):
        a[nxt] = a[a[nxt]] + 1
    avbl, used, dpth, root, nxt = 1, 0, 0, n - 2, n - 1
    while avbl > 0:
        while root >= 0 and a[root] == dpth:
            used += 1
            root -= 1
        while avbl > used:
            a[nxt] = dpth
            nxt -= 1
            avbl -= 1
        avbl = 2 * used
        dpth += 1
        used = 0


def _limit_sizes(sizes: list[int], limit: int) -> None:
    top = 34
    cnt = [0] * (top + 1)
    for c in sizes:
        cnt[min(c, top)] += 1
    if not any(cnt[limit + 1:]):
        return
    nxt, ofs = [0] * (top + 1), 0
    for i in range(1, top + 1):
        nxt[i] = ofs
        ofs += cnt[i]
    if ofs < 2 or ofs > 1024:
        return
    if ofs > 1 << limit:
        raise CodecError("lzham: too many symbols to limit code lengths")
    for i in range(limit + 1, top + 1):
        cnt[limit] += cnt[i]
    total = sum(cnt[i] << (limit - i) for i in range(limit, 0, -1))
    if total == 1 << limit:
        return
    while total != 1 << limit:
        cnt[limit] -= 1
        i = limit - 1
        while i:
            if cnt[i]:
                cnt[i] -= 1
                cnt[i + 1] += 2
                break
            i -= 1
        if not i:
            raise CodecError("lzham: cannot limit code lengths")
        total -= 1
    new = []
    for i in range(1, limit + 1):
        new += [i] * cnt[i]
    for k, c in enumerate(sizes):
        if c:
            sizes[k] = new[nxt[c]]
            nxt[c] += 1


class _Model:
    """Quasi-adaptive Huffman model (the decoder side of ``quasi_adaptive_huffman_data_model``)."""

    def __init__(self, nsyms: int, interval: int, slow: int) -> None:
        self.n = nsyms
        self.slow = slow
        self.max_cycle = min((max(24, nsyms) + 6) * interval, 32767)
        self.reset()

    def reset(self) -> None:
        self.freq = [1] * self.n
        self.cycle = self.n
        self.total = 0
        self.until = 0
        self._update(min(self.max_cycle, 16), True)

    def reset_rate(self) -> None:
        self.total += self.cycle - self.until
        if self.total > self.n:
            self._rescale()
        self.until = self.cycle = min(8, self.cycle)

    def _rescale(self) -> None:
        self.freq = [(f + 1) >> 1 for f in self.freq]
        self.total = sum(self.freq)

    def _update(self, force: int = -1, ones: bool = False) -> None:
        self.total += self.cycle
        while self.total >= 32768:
            self._rescale()
        n = self.n
        if ones:
            base = n.bit_length() - 1
            left = min((n - (1 << base)) * 2, n)
            sizes = [base + 1] * left + [base] * (n - left)
        else:
            order = sorted(range(n), key=self.freq.__getitem__)
            x = [self.freq[i] for i in order]
            _min_redundancy(x)
            sizes = [0] * n
            for k, i in enumerate(order):
                sizes[i] = x[k]
            if max(sizes) > MAX_CODE:
                _limit_sizes(sizes, MAX_CODE)
        if force >= 0:
            self.until = self.cycle = force
        else:
            self.cycle = min((31 + self.cycle * max(32, self.slow)) >> 5, self.max_cycle)
            self.until = self.cycle
        self._tables(sizes)

    def _tables(self, sizes: list[int]) -> None:
        maxlen = max(sizes)
        count = [0] * (MAX_CODE + 2)
        for c in sizes:
            count[c] += 1
        count[0] = 0
        first, offset, code, off = [0] * (MAX_CODE + 2), [0] * (MAX_CODE + 2), 0, 0
        for ln in range(1, MAX_CODE + 1):
            first[ln], offset[ln] = code, off
            code = (code + count[ln]) << 1
            off += count[ln]
        if code != 1 << (MAX_CODE + 1) and off > 1:
            raise CodecError("lzham: incomplete Huffman code")
        order = sorted((s for s in range(self.n) if sizes[s]), key=lambda s: (sizes[s], s))
        tb = min(maxlen, 11)
        lookup = [0] * (1 << tb)
        nxt = first[:]
        for s in order:
            ln = sizes[s]
            c = nxt[ln]
            nxt[ln] += 1
            if ln <= tb:
                lo = c << (tb - ln)
                lookup[lo:lo + (1 << (tb - ln))] = [(s << 5) | ln] * (1 << (tb - ln))
        self.lookup, self.tb, self.order = lookup, tb, order
        self.first, self.count, self.offset, self.maxlen = first, count, offset, maxlen


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data, self.n, self.pos = data, len(data), 0
        self.buf, self.cnt = 0, 0

    def fill(self, need: int) -> None:
        while self.cnt < need:
            b = self.data[self.pos] if self.pos < self.n else 0
            self.pos += 1
            self.buf = (self.buf << 8) | b
            self.cnt += 8

    def bits(self, k: int) -> int:
        if k == 0:
            return 0
        if self.cnt < k:
            self.fill(k)
        self.cnt -= k
        v = self.buf >> self.cnt
        self.buf &= (1 << self.cnt) - 1
        return v

    def align(self) -> None:
        self.cnt -= self.cnt & 7
        self.buf &= (1 << self.cnt) - 1

    def overrun(self) -> bool:
        return self.pos * 8 - self.cnt > self.n * 8

    def sym(self, m: _Model) -> int:
        if self.cnt < 16:
            self.fill(16)
        peek = self.buf >> (self.cnt - 16) if self.cnt >= 16 else 0
        v = m.lookup[peek >> (16 - m.tb)]
        if v:
            s, ln = v >> 5, v & 31
        else:
            for ln in range(m.tb + 1, m.maxlen + 1):
                d = (peek >> (16 - ln)) - m.first[ln]
                if 0 <= d < m.count[ln]:
                    s = m.order[m.offset[ln] + d]
                    break
            else:
                raise CodecError("lzham: invalid Huffman code")
        self.cnt -= ln
        self.buf &= (1 << self.cnt) - 1
        m.freq[s] += 1
        m.until -= 1
        if m.until == 0:
            m._update()
        return s


class _Bit:
    __slots__ = ("p",)

    def __init__(self) -> None:
        self.p = 1024


def _bits_models(n: int) -> list[_Bit]:
    return [_Bit() for _ in range(n)]


class _Decoder:
    def __init__(self, data: bytes, dict_log2: int, max_out: int, rate: int) -> None:
        if not MIN_DICT <= dict_log2 <= MAX_DICT:
            raise CodecError("lzham: dictionary size out of range")
        if not 1 <= rate <= len(_RATES):
            raise CodecError("lzham: table update rate out of range")
        self.rd = _Reader(data)
        self.dict = 1 << dict_log2
        self.max_out = max_out
        iv, slow = _RATES[rate - 1]
        slots = _SLOTS[dict_log2 - MIN_DICT]
        self.rate_args = (iv, slow)
        self.nmain = 2 + (slots - 1) * 8
        self.out = bytearray()
        self.make_models()
        self.hist = [1, 1, 1, 1]
        self.state = 0

    def make_models(self) -> None:
        iv, slow = self.rate_args
        self.lit = _Model(256, iv, slow)
        self.delta = _Model(256, iv, slow)
        self.main = _Model(self.nmain, iv, slow)
        self.rep_len = [_Model(257, iv, slow) for _ in range(2)]
        self.big_len = [_Model(250, iv, slow) for _ in range(2)]
        self.lsb = _Model(16, iv, slow)
        self.models = [self.lit, self.delta, self.main, *self.rep_len, *self.big_len, self.lsb]
        self.bm = {k: _bits_models(12) for k in ("match", "rep", "rep0", "len1", "rep1", "rep2")}

    def reset_all(self) -> None:
        for m in self.models:
            m.reset()
        self.bm = {k: _bits_models(12) for k in self.bm}

    def run(self) -> int:
        rd = self.rd
        while True:
            if rd.overrun():
                raise CodecError("lzham: stream is truncated")
            kind = rd.bits(2)
            if kind == 0:
                flush = rd.bits(2)
                if flush == 1:
                    for m in self.models:
                        m.reset_rate()
                elif flush == 2:
                    self.reset_all()
                rd.align()
                if rd.bits(16) != 0 or rd.bits(16) != 0xFFFF:
                    raise CodecError("lzham: bad sync block")
            elif kind == 1:
                self.comp_block()
            elif kind == 2:
                self.raw_block()
            else:
                break
        rd.align()
        want = rd.bits(32)
        if rd.overrun():
            raise CodecError("lzham: stream is truncated")
        if zlib.adler32(self.out) != want:
            raise CodecError("lzham: Adler-32 mismatch")
        return rd.pos - (rd.cnt >> 3)

    def raw_block(self) -> None:
        rd = self.rd
        n = rd.bits(24)
        chk = rd.bits(8)
        if chk != (n & 255) ^ ((n >> 8) & 255) ^ (n >> 16):
            raise CodecError("lzham: bad raw block length check")
        n += 1
        rd.align()
        if len(self.out) + n > self.max_out:
            raise OutputLimit(f"output would pass {self.max_out} bytes")
        start = rd.pos - (rd.cnt >> 3)
        if start + n > rd.n:
            raise CodecError("lzham: raw block is truncated")
        self.out += rd.data[start:start + n]
        rd.pos, rd.buf, rd.cnt = start + n, 0, 0

    def comp_block(self) -> None:
        rd = self.rd
        value = 0
        for _ in range(4):
            value = (value << 8) | rd.bits(8)
        length = 0xFFFFFFFF
        flush = rd.bits(2)
        if flush == 1:
            for m in self.models:
                m.reset_rate()
        elif flush == 2:
            self.reset_all()
        self.hist = [1, 1, 1, 1]
        self.state = 0
        value, length = self.symbols(value, length)
        rd.align()

    def arith(self, model: _Bit, value: int, length: int):
        rd = self.rd
        while length < 0x1000000:
            value = ((value << 8) | rd.bits(8)) & 0xFFFFFFFF
            length = (length << 8) & 0xFFFFFFFF
        p = model.p
        x = p * (length >> 11)
        if value < x:
            model.p = p + ((2048 - p) >> 5)
            return 0, value, x
        model.p = p - (p >> 5)
        return 1, value - x, length - x

    def huge_len(self) -> int:
        rd = self.rd
        i = 0
        while i < 3 and rd.bits(1):
            i += 1
        return _HUGE_BASE[i] + rd.bits(_HUGE_BITS[i])

    def symbols(self, value: int, length: int):
        rd, out, bm, hist = self.rd, self.out, self.bm, self.hist
        arith, limit = self.arith, self.max_out
        state = 0
        while True:
            bit, value, length = arith(bm["match"][state], value, length)
            if len(out) > limit:
                raise OutputLimit(f"output would pass {limit} bytes")
            if rd.overrun():
                raise CodecError("lzham: stream is truncated")
            if not bit:
                if state < 7:
                    out.append(rd.sym(self.lit))
                else:
                    pos = len(out)
                    if hist[0] > pos:
                        raise CodecError("lzham: distance before the start of the data")
                    out.append(rd.sym(self.delta) ^ out[pos - hist[0]])
                state = _LIT_NEXT[state]
                continue
            mlen = 1
            bit, value, length = arith(bm["rep"][state], value, length)
            if bit:
                bit, value, length = arith(bm["rep0"][state], value, length)
                if bit:
                    bit, value, length = arith(bm["len1"][state], value, length)
                    if bit:
                        state = 9 if state < 7 else 11
                    else:
                        mlen = self.rep_length(state)
                        state = 8 if state < 7 else 11
                else:
                    mlen = self.rep_length(state)
                    bit, value, length = arith(bm["rep1"][state], value, length)
                    if bit:
                        hist[0], hist[1] = hist[1], hist[0]
                    else:
                        bit, value, length = arith(bm["rep2"][state], value, length)
                        if bit:
                            hist[0], hist[1], hist[2] = hist[2], hist[0], hist[1]
                        else:
                            hist[0], hist[1], hist[2], hist[3] = hist[3], hist[0], hist[1], hist[2]
                    state = 8 if state < 7 else 11
            else:
                sym = rd.sym(self.main)
                if sym == 0:
                    self.state = state
                    return value, length
                if sym == 1:
                    hist[:] = [1, 1, 1, 1]
                    state = 0
                    continue
                sym -= 2
                mlen = (sym & 7) + 2
                slot = (sym >> 3) + 1
                if mlen == 9:
                    mlen += rd.sym(self.big_len[state >= 7])
                    if mlen == 258:
                        mlen = self.huge_len()
                nb = _EXTRA[slot]
                if nb < 3:
                    extra = rd.bits(nb)
                else:
                    extra = 0
                    if nb > 4:
                        extra = rd.bits(nb - 4) << 4
                    extra += rd.sym(self.lsb)
                hist[3], hist[2], hist[1], hist[0] = hist[2], hist[1], hist[0], _BASE[slot] + extra
                state = 7 if state < 7 else 10
            self.copy(hist[0], mlen)

    def rep_length(self, state: int) -> int:
        mlen = self.rd.sym(self.rep_len[state >= 7]) + 2
        if mlen == 258:
            mlen = self.huge_len()
        return mlen

    def copy(self, dist: int, mlen: int) -> None:
        out = self.out
        n = len(out)
        if dist > n or dist > self.dict:
            raise CodecError("lzham: match distance outside the decoded data")
        if n + mlen > self.max_out:
            raise OutputLimit(f"output would pass {self.max_out} bytes")
        if dist >= mlen:
            out += out[n - dist:n - dist + mlen]
        else:
            chunk = bytes(out[n - dist:])
            reps, rem = divmod(mlen, dist)
            out += chunk * reps + chunk[:rem]


def decompress_ex(data: bytes, dict_log2: int, max_out: int, rate: int = DEFAULT_RATE) -> tuple[bytes, int]:
    """Decode a raw LZHAM stream; returns ``(output, bytes consumed)``. The trailing Adler-32 must match."""
    if not data:
        raise CodecError("lzham: empty stream")
    d = _Decoder(data, dict_log2, max_out, rate)
    used = d.run()
    return bytes(d.out), used


def decompress(data: bytes, max_out: int, dict_log2: int = 26, rate: int = DEFAULT_RATE) -> bytes:
    return decompress_ex(data, dict_log2, max_out, rate)[0]


def zlib_header(data: bytes) -> int | None:
    """Dictionary size (log2) from the 2-byte zlib-style header ``lzham_z_deflate`` writes, or None."""
    if len(data) < 2 or data[0] & 15 != 14 or ((data[0] << 8) | data[1]) % 31:
        return None
    d = (data[0] >> 4) + MIN_DICT
    return d if d <= MAX_DICT and not data[1] & 32 else None


def decompress_zlib_ex(data: bytes, max_out: int, rate: int = DEFAULT_RATE) -> tuple[bytes, int]:
    """Decode a stream written with ``LZHAM_COMP_FLAG_WRITE_ZLIB_STREAM`` (2-byte header, then the raw stream)."""
    d = zlib_header(data)
    if d is None:
        raise CodecError("lzham: not a zlib-style LZHAM header")
    out, used = decompress_ex(data[2:], d, max_out, rate)
    return out, used + 2
