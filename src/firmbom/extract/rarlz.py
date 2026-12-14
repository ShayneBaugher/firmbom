"""RAR decompression in pure Python: RAR 2.0, RAR 2.9/3.x and RAR5 (LZSS + Huffman) with the standard filters.

Written from the published RAR5 technote and from the structure of the decoders (canonical Huffman tables, the
length/distance slot tables, the end-of-block and table-reload codes); no compressor is implemented.

* RAR 2.0 (``unp_ver`` 20/26): the LZ coder and its multimedia (audio) mode.
* RAR 2.9/3.x (``unp_ver`` 29/36): the LZ coder, the filters E8, E8E9, DELTA, RGB, AUDIO and ITANIUM. The filters
  are RarVM programs in the stream; only programs whose code matches one of the standard fingerprints (length and
  CRC32 of the code) are run, as native code. A different program raises ``RarUnsupported``. PPMd blocks raise
  ``RarUnsupported`` too.
* RAR5 (``unp_ver`` 50): the LZ coder, the filters DELTA, E8, E8E9 and ARM.

Everything is bounded: a decoder never produces more than the caller's ``limit`` bytes and never reads outside
its input; malformed input raises ``RarError``.
"""

from __future__ import annotations

import re
import struct
from itertools import accumulate
from zlib import crc32

from .ppmd7 import Ppmd7, PpmdEnd, PpmdError, PpmdTooBig, PpmdTruncated

MAX_FILTERS = 8192


class RarError(ValueError):
    pass


class RarUnsupported(RarError):
    pass


class RarTruncated(RarError):
    pass


# --------------------------------------------------------------------------------------------- huffman
def build_table(lengths) -> tuple[list[int], int]:
    """Canonical Huffman decode table: ``(table, bits)``; ``table[next bits] = symbol | length << 9`` (0: invalid)."""
    count = [0] * 17
    maxb = 0
    for n in lengths:
        count[n] += 1
        if n > maxb:
            maxb = n
    count[0] = 0
    if maxb == 0:
        return [0, 0], 1
    nxt = [0] * 17
    code = 0
    for b in range(1, maxb + 1):
        code = (code + count[b - 1]) << 1
        nxt[b] = code
        if code + count[b] > (1 << b):
            raise RarError("over-subscribed Huffman code")
    table = [0] * (1 << maxb)
    for sym, n in enumerate(lengths):
        if n:
            c = nxt[n]
            nxt[n] = c + 1
            sh = maxb - n
            table[c << sh:(c + 1) << sh] = [sym | (n << 9)] * (1 << sh)
    return table, maxb


class BitReader:
    """MSB-first bit reader over 32-bit words; the slow-path reader (the decode loops inline their own)."""

    __slots__ = ("words", "wi", "acc", "nb", "total")

    def __init__(self, data, start: int = 0, end: int | None = None):
        chunk = bytes(data[start:end])
        n = len(chunk)
        self.total = n * 8
        chunk += b"\0" * ((-n) % 4 + 12)
        self.words = struct.unpack(">%dI" % (len(chunk) // 4), chunk)
        self.wi = 0
        self.acc = 0
        self.nb = 0

    def fill(self) -> None:
        if self.wi >= len(self.words):
            raise RarTruncated("compressed data ends early")
        self.acc = ((self.acc & ((1 << self.nb) - 1)) << 32) | self.words[self.wi]
        self.wi += 1
        self.nb += 32

    def bits(self, n: int) -> int:
        if n == 0:
            return 0
        while self.nb < n:
            self.fill()
        self.nb -= n
        return (self.acc >> self.nb) & ((1 << n) - 1)

    def decode(self, tab) -> int:
        table, b = tab
        if self.nb < 16:
            self.fill()
        e = table[(self.acc >> (self.nb - b)) & ((1 << b) - 1)]
        if not e:
            raise RarError("invalid Huffman code")
        self.nb -= e >> 9
        return e & 511

    def pos(self) -> int:
        return self.wi * 32 - self.nb

    def align(self) -> None:
        self.nb -= self.nb & 7

    def seek_byte(self, bp: int) -> None:
        self.wi = bp >> 2
        self.acc = 0
        self.nb = 0
        r = (bp & 3) * 8
        if r:
            self.fill()
            self.nb -= r

    def overrun(self) -> bool:
        return self.pos() > self.total


# slot tables shared by RAR 2.0 and 3.x
LDEC = [0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224]
LBITS = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5]
DBITS = [0, 0, 0, 0] + [b for b in range(1, 16) for _ in (0, 1)] + [16] * 14 + [18] * 12
DDEC: list[int] = []
_d = 0
for _b in DBITS:
    DDEC.append(_d)
    _d += 1 << _b
del _d, _b
SDDEC = [0, 4, 8, 16, 32, 64, 128, 192]
SDBITS = [2, 2, 3, 4, 5, 6, 6, 6]
assert len(DBITS) == 60 and DDEC[48] == 1 << 20 and DDEC[59] + (1 << 18) == 1 << 22


def _check_tick(tick, out, nxt):
    tick()
    return len(out) + (1 << 16)


# ---------------------------------------------------------------------------------------- RAR 2.9 / 3.x
NC29, DC29, LDC29, RC29, BC29 = 299, 60, 17, 28, 20
VM_GLOBAL = 0x3C000
# (code length, crc32 of the code) of the RarVM programs RAR itself emits
STD_FILTERS = {
    (53, 0xAD576887): "E8", (57, 0x3CD7E57E): "E8E9", (120, 0x3769893F): "ITANIUM", (29, 0x0E06077D): "DELTA",
    (149, 0x1C2C5DC8): "RGB", (216, 0xBC85E701): "AUDIO", (40, 0x46B9C560): "UPCASE",
}
_E8 = re.compile(b"\xe8")
_E8E9 = re.compile(b"[\xe8\xe9]")


def _vm_read_data(br: BitReader) -> int:
    d = br.bits(16)
    top = d & 0xC000
    if top == 0:
        br.nb += 10  # un-read: only 6 of the 16 bits belong to this value
        return (d >> 10) & 0xF
    if top == 0x4000:
        if d & 0x3C00 == 0:
            br.nb += 2
            return 0xFFFFFF00 | ((d >> 2) & 0xFF)
        br.nb += 6
        return (d >> 6) & 0xFF
    if top == 0x8000:
        br.nb += 14
        return br.bits(16)
    br.nb += 14
    hi = br.bits(16)
    return (hi << 16) | br.bits(16)


def _e8(buf: bytearray, file_off: int, e9: bool, mod: bool) -> None:
    size = len(buf)
    if size < 4:
        return
    rx = _E8E9 if e9 else _E8
    i = 0
    lim = size - 4
    search = rx.search
    while i < lim:
        m = search(buf, i, lim)
        if m is None:
            break
        i = m.start()
        offset = i + 1 + file_off
        if mod:
            offset %= 0x1000000
        addr = int.from_bytes(buf[i + 1:i + 5], "little")
        if addr & 0x80000000:
            if ((addr + offset) & 0x80000000) == 0:
                buf[i + 1:i + 5] = ((addr + 0x1000000) & 0xFFFFFFFF).to_bytes(4, "little")
        elif ((addr - 0x1000000) & 0x80000000) != 0:
            buf[i + 1:i + 5] = ((addr - offset) & 0xFFFFFFFF).to_bytes(4, "little")
        i += 5


def _delta(chunk: bytes, channels: int) -> bytes:
    n = len(chunk)
    res = bytearray(n)
    if channels <= 0:
        return bytes(chunk)
    pos = 0
    for c in range(channels):
        cnt = len(range(c, n, channels))
        seg = chunk[pos:pos + cnt]
        pos += cnt
        res[c::channels] = bytes((-x) & 255 for x in accumulate(seg))
    return bytes(res)


def _itanium(buf: bytearray, file_off: int) -> None:
    size = len(buf)
    if size < 21:
        return
    masks = (4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0)
    off = file_off >> 4
    cur = 0
    while cur < size - 21:
        b = (buf[cur] & 0x1F) - 0x10
        if b >= 0:
            cm = masks[b]
            if cm:
                for i in range(3):
                    if cm & (1 << i):
                        start = i * 41 + 5
                        bp = start + 37
                        a = bp >> 3
                        field = int.from_bytes(buf[cur + a:cur + a + 4], "little")
                        if ((field >> (bp & 7)) & 0xF) == 5:
                            bp = start + 13
                            a = bp >> 3
                            sh = bp & 7
                            word = int.from_bytes(buf[cur + a:cur + a + 4], "little")
                            offset = (word >> sh) & 0xFFFFF
                            offset = (offset - off) & 0xFFFFF
                            word = (word & ~(0xFFFFF << sh) & 0xFFFFFFFF) | (offset << sh)
                            buf[cur + a:cur + a + 4] = word.to_bytes(4, "little")
        cur += 16
        off += 1


def _rgb(chunk: bytes, width_reg: int, pos_r: int) -> bytes:
    n = len(chunk)
    width = width_reg - 3
    if pos_r > 2 or width < 0:
        return chunk
    dest = bytearray(n)
    sp = 0
    for ch in range(3):
        prev = 0
        for i in range(ch, n, 3):
            if i >= width + 3:
                up = dest[i - width]
                ul = dest[i - width - 3]
                pred = prev + up - ul
                pa, pb, pc = abs(pred - prev), abs(pred - up), abs(pred - ul)
                pred = prev if (pa <= pb and pa <= pc) else (up if pb <= pc else ul)
            else:
                pred = prev
            prev = (pred - chunk[sp]) & 255
            sp += 1
            dest[i] = prev
    for i in range(pos_r, n - 2, 3):
        g = dest[i + 1]
        dest[i] = (dest[i] + g) & 255
        dest[i + 2] = (dest[i + 2] + g) & 255
    return bytes(dest)


def _audio(chunk: bytes, channels: int) -> bytes:
    n = len(chunk)
    dest = bytearray(n)
    sp = 0
    for ch in range(channels):
        prev_byte = prev_delta = 0
        d1 = d2 = d3 = 0
        k1 = k2 = k3 = 0
        dif = [0] * 7
        count = 0
        for i in range(ch, n, channels):
            d3 = d2
            d2 = prev_delta - d1
            d1 = prev_delta
            pred = (8 * prev_byte + k1 * d1 + k2 * d2 + k3 * d3) >> 3 & 0xFF
            cur = chunk[sp]
            sp += 1
            pred = (pred - cur) & 0xFF
            dest[i] = pred
            prev_delta = ((pred - prev_byte + 128) & 255) - 128
            prev_byte = pred
            d = (cur - 256 if cur > 127 else cur) << 3
            dif[0] += abs(d)
            dif[1] += abs(d - d1)
            dif[2] += abs(d + d1)
            dif[3] += abs(d - d2)
            dif[4] += abs(d + d2)
            dif[5] += abs(d - d3)
            dif[6] += abs(d + d3)
            if (count & 0x1F) == 0:
                mn, nm = dif[0], 0
                dif[0] = 0
                for j in range(1, 7):
                    if dif[j] < mn:
                        mn, nm = dif[j], j
                    dif[j] = 0
                if nm == 1:
                    k1 -= k1 >= -16
                elif nm == 2:
                    k1 += k1 < 16
                elif nm == 3:
                    k2 -= k2 >= -16
                elif nm == 4:
                    k2 += k2 < 16
                elif nm == 5:
                    k3 -= k3 >= -16
                elif nm == 6:
                    k3 += k3 < 16
            count += 1
    return bytes(dest)


def run_std_filter(kind: str, chunk: bytes, regs: list[int], file_off: int) -> bytes:
    """Apply a standard RAR3 VM filter to ``chunk``; the result has the chunk's length."""
    n = len(chunk)
    if kind in ("E8", "E8E9"):
        if n >= VM_GLOBAL or n < 4:
            return chunk
        buf = bytearray(chunk)
        _e8(buf, file_off, kind == "E8E9", False)
        return bytes(buf)
    if kind == "ITANIUM":
        if n >= VM_GLOBAL or n < 21:
            return chunk
        buf = bytearray(chunk)
        _itanium(buf, file_off)
        return bytes(buf)
    if n >= VM_GLOBAL // 2:
        return chunk
    if kind == "DELTA":
        return _delta(chunk, regs[0])
    if kind == "RGB":
        return _rgb(chunk, regs[0], regs[1])
    if kind == "AUDIO":
        return _audio(chunk, regs[0])
    raise RarUnsupported(f"RAR VM filter {kind} is not implemented")


class Rar3:
    """RAR 2.9/3.x decoder (``unp_ver`` 29/36). One instance per solid chain."""

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self.win = bytearray()
        self.old_table = [0] * (NC29 + DC29 + LDC29 + RC29)
        self.od = [0, 0, 0, 0]
        self.last_len = 0
        self.prev_low = 0
        self.low_rep = 0
        self.tables_ok = False
        self.filters: list[dict] = []
        self.old_flen: list[int] = []
        self.last_filter = 0
        self.tabs = None
        self.pending: list[tuple[int, int, str, list[int]]] = []
        self.ppm = None
        self.ppm_mode = False
        self.ppm_esc = 2
        self.data = b""

    # -- PPMd text-mode block header: flags byte, [memory MB], [escape char], then the range coder
    def _ppm_header(self, bp: int) -> None:
        d = self.data
        try:
            b = d[bp]
            p = bp + 1
            mb = 0
            if b & 0x20:
                mb = d[p]
                p += 1
            if b & 0x40:
                self.ppm_esc = d[p]
                p += 1
        except IndexError:
            raise RarTruncated("compressed data ends inside the PPMd header") from None
        if b & 0x20:
            order = (b & 0x1F) + 1
            if order > 16:
                order = 16 + (order - 16) * 3
            if order == 1:
                raise RarError("bad PPMd order")
            try:
                self.ppm = Ppmd7(order, (mb + 1) << 20, rar=True)
            except PpmdTooBig as e:
                self.ppm = None
                raise RarUnsupported(str(e)) from None
            except PpmdError as e:
                raise RarError(str(e)) from None
        elif self.ppm is None:
            raise RarError("PPMd block continues a model that was never started")
        try:
            self.ppm.init_rc(d, p)
        except PpmdError as e:
            raise RarError(str(e)) from None
        self.ppm_mode = True

    # -- tables
    def _read_tables(self, br: BitReader) -> None:
        br.align()
        self.prev_low = 0
        self.low_rep = 0
        bp = br.pos() >> 3
        if br.bits(1):
            self._ppm_header(bp)
            self.tables_ok = True
            return
        self.ppm_mode = False
        if not br.bits(1):
            self.old_table = [0] * len(self.old_table)
        bl = [0] * BC29
        i = 0
        while i < BC29:
            ln = br.bits(4)
            if ln == 15:
                zc = br.bits(4)
                if zc == 0:
                    bl[i] = 15
                else:
                    zc += 2
                    while zc > 0 and i < BC29:
                        bl[i] = 0
                        i += 1
                        zc -= 1
                    i -= 1
            else:
                bl[i] = ln
            i += 1
        bd = build_table(bl)
        size = NC29 + DC29 + LDC29 + RC29
        tab = [0] * size
        old = self.old_table
        i = 0
        while i < size:
            num = br.decode(bd)
            if num < 16:
                tab[i] = (num + old[i]) & 15
                i += 1
            elif num < 18:
                if i == 0:
                    raise RarError("bad RAR table: repeat at start")
                n = br.bits(3) + 3 if num == 16 else br.bits(7) + 11
                while n > 0 and i < size:
                    tab[i] = tab[i - 1]
                    i += 1
                    n -= 1
            else:
                n = br.bits(3) + 3 if num == 18 else br.bits(7) + 11
                while n > 0 and i < size:
                    tab[i] = 0
                    i += 1
                    n -= 1
        if br.overrun():
            raise RarTruncated("compressed data ends inside the tables")
        a, b, c = NC29, NC29 + DC29, NC29 + DC29 + LDC29
        self.tabs = (build_table(tab[:a]), build_table(tab[a:b]), build_table(tab[b:c]), build_table(tab[c:]))
        self.old_table = tab
        self.tables_ok = True

    # -- filters
    def _read_vm(self, br: BitReader, cur_pos: int) -> None:
        first = br.bits(8)
        ln = (first & 7) + 1
        if ln == 7:
            ln = br.bits(8) + 7
        elif ln == 8:
            ln = br.bits(16)
        code = bytes(br.bits(8) for _ in range(ln))
        self._add_vm(first, code, cur_pos)

    def _add_vm(self, first: int, code: bytes, cur_pos: int) -> None:
        inp = BitReader(code)
        if first & 0x80:
            fp = _vm_read_data(inp)
            if fp == 0:
                self.filters.clear()
                self.old_flen.clear()
            else:
                fp -= 1
        else:
            fp = self.last_filter
        if fp > len(self.filters) or fp > len(self.old_flen):
            raise RarError("bad RAR filter number")
        self.last_filter = fp
        new = fp == len(self.filters)
        if new:
            if len(self.filters) >= MAX_FILTERS:
                raise RarError("too many RAR filters")
            self.filters.append({"kind": None, "count": 0})
            self.old_flen.append(0)
        else:
            self.filters[fp]["count"] += 1
        bstart = _vm_read_data(inp)
        if first & 0x40:
            bstart += 258
        if first & 0x20:
            blen = _vm_read_data(inp)
        else:
            blen = self.old_flen[fp]
        self.old_flen[fp] = blen
        regs = [0, 0, 0, VM_GLOBAL, blen, self.filters[fp]["count"], 0]
        if first & 0x10:
            mask = inp.bits(7)
            for i in range(7):
                if mask & (1 << i):
                    regs[i] = _vm_read_data(inp)
        if new:
            sz = _vm_read_data(inp)
            if sz >= 0x10000 or sz == 0:
                raise RarError("bad RAR VM program size")
            prog = bytes(inp.bits(8) for _ in range(sz))
            x = 0
            for b in prog[1:]:
                x ^= b
            if x != prog[0]:
                raise RarError("RAR VM program checksum mismatch")
            self.filters[fp]["kind"] = STD_FILTERS.get((sz, crc32(prog) & 0xFFFFFFFF))
        kind = self.filters[fp]["kind"]
        if kind is None:
            raise RarUnsupported("RAR VM filter program is not one of the standard filters")
        if blen > 0x400000:
            raise RarError("RAR filter block too large")
        self.pending.append((cur_pos + bstart, blen, kind, regs))

    # -- decode
    def unpack(self, data, unp_size: int, solid: bool, limit: int, tick=lambda: None, keep: int = 1 << 22) -> bytes:
        if not solid:
            self.reset()
        elif len(self.win) > keep * 4:
            del self.win[:len(self.win) - keep]
        self.pending = []
        out = self.win
        start = len(out)
        target = start + unp_size
        if unp_size > limit:
            raise RarError("declared size exceeds the output budget")
        br = BitReader(data)
        self.data = data
        try:
            if not self.tables_ok or not solid:
                self._read_tables(br)
            while True:
                r = self._run_ppm(br, out, target, tick) if self.ppm_mode else self._run(br, out, target, tick)
                if r != "switch":
                    break
        except RarTruncated:
            if len(out) < target:
                raise
        if len(out) < target:
            raise RarError("RAR data ended before the declared size")
        res = bytearray(out[start:target])
        for st, ln, kind, regs in self.pending:
            rel = st - start
            if rel < 0 or rel + ln > len(res):
                continue
            regs[6] = rel
            res[rel:rel + ln] = run_std_filter(kind, bytes(res[rel:rel + ln]), regs, rel)
        del out[target:]
        return bytes(res)

    def _run(self, br: BitReader, out: bytearray, target: int, tick) -> None:
        words = br.words
        nwords = len(words)
        wi, acc, nb = br.wi, br.acc, br.nb
        od = self.od
        last_len = self.last_len
        prev_low = self.prev_low
        low_rep = self.low_rep
        append = out.append
        tick_at = len(out) + (1 << 16)
        limit_len = target + (1 << 20)
        ldec, lbits, ddec, dbits, sddec, sdbits = LDEC, LBITS, DDEC, DBITS, SDDEC, SDBITS
        try:
            while True:
                (ldt, ldb), (ddt, ddb), (lt, lb), (rdt, rdb) = self.tabs
                ldm, ddm, lm, rdm = (1 << ldb) - 1, (1 << ddb) - 1, (1 << lb) - 1, (1 << rdb) - 1
                while True:
                    if nb < 32:
                        if wi >= nwords:
                            raise RarTruncated("compressed data ends early")
                        acc = ((acc & ((1 << nb) - 1)) << 32) | words[wi]
                        wi += 1
                        nb += 32
                    e = ldt[(acc >> (nb - ldb)) & ldm]
                    if not e:
                        raise RarError("invalid Huffman code")
                    nb -= e >> 9
                    sym = e & 511
                    if sym < 256:
                        append(sym)
                        continue
                    if sym >= 271:
                        sym -= 271
                        length = ldec[sym] + 3
                        b = lbits[sym]
                        if b:
                            nb -= b
                            length += (acc >> nb) & ((1 << b) - 1)
                        if nb < 32:
                            if wi >= nwords:
                                raise RarTruncated("compressed data ends early")
                            acc = ((acc & ((1 << nb) - 1)) << 32) | words[wi]
                            wi += 1
                            nb += 32
                        e = ddt[(acc >> (nb - ddb)) & ddm]
                        if not e:
                            raise RarError("invalid Huffman code")
                        nb -= e >> 9
                        dn = e & 511
                        dist = ddec[dn] + 1
                        b = dbits[dn]
                        if b:
                            if dn > 9:
                                if b > 4:
                                    nb -= b - 4
                                    dist += ((acc >> nb) & ((1 << (b - 4)) - 1)) << 4
                                if low_rep:
                                    low_rep -= 1
                                    dist += prev_low
                                else:
                                    if nb < 32:
                                        if wi >= nwords:
                                            raise RarTruncated("compressed data ends early")
                                        acc = ((acc & ((1 << nb) - 1)) << 32) | words[wi]
                                        wi += 1
                                        nb += 32
                                    e = lt[(acc >> (nb - lb)) & lm]
                                    if not e:
                                        raise RarError("invalid Huffman code")
                                    nb -= e >> 9
                                    low = e & 511
                                    if low == 16:
                                        low_rep = 15
                                        dist += prev_low
                                    else:
                                        dist += low
                                        prev_low = low
                            else:
                                nb -= b
                                dist += (acc >> nb) & ((1 << b) - 1)
                        if dist >= 0x2000:
                            length += 1
                            if dist >= 0x40000:
                                length += 1
                        od.insert(0, dist)
                        od.pop()
                        last_len = length
                    elif sym == 256:
                        if nb < 32:
                            if wi >= nwords:
                                raise RarTruncated("compressed data ends early")
                            acc = ((acc & ((1 << nb) - 1)) << 32) | words[wi]
                            wi += 1
                            nb += 32
                        nb -= 1
                        if (acc >> nb) & 1:  # a new block with new tables, same file
                            br.wi, br.acc, br.nb = wi, acc, nb
                            self._read_tables(br)
                            wi, acc, nb = br.wi, br.acc, br.nb
                            prev_low = low_rep = 0
                            if self.ppm_mode:
                                return "switch"
                            break
                        nb -= 1
                        self.tables_ok = not ((acc >> nb) & 1)
                        return
                    elif sym == 257:
                        br.wi, br.acc, br.nb = wi, acc, nb
                        self._read_vm(br, len(out))
                        wi, acc, nb = br.wi, br.acc, br.nb
                        continue
                    elif sym == 258:
                        if not last_len:
                            continue
                        dist = od[0]
                        length = last_len
                    elif sym < 263:
                        dn = sym - 259
                        dist = od.pop(dn)
                        od.insert(0, dist)
                        if nb < 32:
                            if wi >= nwords:
                                raise RarTruncated("compressed data ends early")
                            acc = ((acc & ((1 << nb) - 1)) << 32) | words[wi]
                            wi += 1
                            nb += 32
                        e = rdt[(acc >> (nb - rdb)) & rdm]
                        if not e:
                            raise RarError("invalid Huffman code")
                        nb -= e >> 9
                        ln = e & 511
                        length = ldec[ln] + 2
                        b = lbits[ln]
                        if b:
                            nb -= b
                            length += (acc >> nb) & ((1 << b) - 1)
                        last_len = length
                    else:
                        sym -= 263
                        dist = sddec[sym] + 1
                        b = sdbits[sym]
                        nb -= b
                        dist += (acc >> nb) & ((1 << b) - 1)
                        od.insert(0, dist)
                        od.pop()
                        last_len = length = 2
                    # copy
                    n = len(out)
                    if dist < 1 or dist > n:
                        raise RarError("RAR match distance before the start of the data")
                    s = n - dist
                    if dist >= length:
                        out += out[s:s + length]
                    else:
                        out += (out[s:] * (length // dist + 1))[:length]
                    if n >= tick_at:
                        tick()
                        tick_at = n + (1 << 16)
                        if n > limit_len:
                            raise RarError("RAR output exceeds the declared size")
        finally:
            br.wi, br.acc, br.nb = wi, acc, nb
            self.last_len = last_len
            self.prev_low = prev_low
            self.low_rep = low_rep


    def _run_ppm(self, br: BitReader, out: bytearray, target: int, tick) -> str | None:
        """Decode a PPMd (text mode) block. Returns "switch" after a new block header was read (the block type
        may have changed), None at the end of the file data."""
        ppm = self.ppm
        esc = self.ppm_esc
        one = bytearray()

        def ch() -> int:
            one.clear()
            try:
                ppm.run(one, 1, -1)
            except PpmdEnd:
                return -1
            return one[0]

        try:
            while len(out) < target:
                n = min(target - len(out), 1 << 16)
                try:
                    hit = ppm.run(out, n, esc)
                except PpmdEnd:
                    self.tables_ok = False
                    return None
                tick()
                if not hit:
                    continue
                nxt = ch()
                if nxt == 0:  # a new block header follows
                    br.seek_byte(ppm.pos)
                    self._read_tables(br)
                    return "switch"
                if nxt == 2 or nxt == -1:  # end of the file data
                    self.tables_ok = False
                    return None
                if nxt == 3:  # a filter program
                    first = ch()
                    if first < 0:
                        break
                    ln = (first & 7) + 1
                    if ln == 7:
                        ln = ch() + 7
                    elif ln == 8:
                        b1, b2 = ch(), ch()
                        ln = b1 * 256 + b2
                    code = bytes(ch() & 255 for _ in range(ln))
                    self._add_vm(first, code, len(out))
                elif nxt == 4:  # an LZ match carried inside the PPM stream
                    dist = 0
                    length = 0
                    for i in range(4):
                        c = ch()
                        if c < 0:
                            raise RarError("PPMd data ends inside a match")
                        if i == 3:
                            length = c
                        else:
                            dist = (dist << 8) + c
                    self._copy(out, dist + 2, length + 32)
                elif nxt == 5:  # run of the previous byte
                    ln = ch()
                    if ln < 0:
                        raise RarError("PPMd data ends inside a run")
                    self._copy(out, 1, ln + 4)
                else:
                    out.append(esc)
        except PpmdTruncated as e:
            raise RarTruncated(str(e)) from None
        except PpmdError as e:
            raise RarError(str(e)) from None
        return None

    @staticmethod
    def _copy(out: bytearray, dist: int, length: int) -> None:
        n = len(out)
        if dist < 1 or dist > n:
            raise RarError("RAR match distance before the start of the data")
        s = n - dist
        if dist >= length:
            out += out[s:s + length]
        else:
            out += (out[s:] * (length // dist + 1))[:length]


# ------------------------------------------------------------------------------------------ RAR 2.0
NC20, DC20, RC20, BC20, MC20 = 298, 48, 28, 19, 257


class Rar2:
    """RAR 2.0 decoder (``unp_ver`` 20/26), including the multimedia (audio) mode."""

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self.win = bytearray()
        self.old_table = [0] * (MC20 * 4)
        self.od = [0, 0, 0, 0]
        self.odp = 0
        self.last_len = 0
        self.last_dist = 0
        self.tables_ok = False
        self.audio = False
        self.channels = 1
        self.cur_ch = 0
        self.tabs = None
        self.av = [self._av() for _ in range(4)]
        self.chan_delta = 0

    @staticmethod
    def _av() -> dict:
        return {"k": [0] * 5, "d": [0] * 4, "last_delta": 0, "dif": [0] * 11, "last_char": 0, "count": 0}

    def _read_tables(self, br: BitReader) -> None:
        bf = br.bits(2)
        self.audio = bool(bf & 2)
        if not bf & 1:
            self.old_table = [0] * len(self.old_table)
        if self.audio:
            self.channels = br.bits(2) + 1
            if self.cur_ch >= self.channels:
                self.cur_ch = 0
            size = MC20 * self.channels
        else:
            size = NC20 + DC20 + RC20
        bl = [br.bits(4) for _ in range(BC20)]
        bd = build_table(bl)
        tab = [0] * size
        old = self.old_table
        i = 0
        while i < size:
            num = br.decode(bd)
            if num < 16:
                tab[i] = (num + old[i]) & 15
                i += 1
            elif num == 16:
                if i == 0:
                    raise RarError("bad RAR table: repeat at start")
                n = br.bits(2) + 3
                while n > 0 and i < size:
                    tab[i] = tab[i - 1]
                    i += 1
                    n -= 1
            else:
                n = br.bits(3) + 3 if num == 17 else br.bits(7) + 11
                while n > 0 and i < size:
                    tab[i] = 0
                    i += 1
                    n -= 1
        if br.overrun():
            raise RarTruncated("compressed data ends inside the tables")
        if self.audio:
            self.tabs = [build_table(tab[c * MC20:(c + 1) * MC20]) for c in range(self.channels)]
        else:
            a, b = NC20, NC20 + DC20
            self.tabs = (build_table(tab[:a]), build_table(tab[a:b]), build_table(tab[b:]))
        self.old_table = tab[:] + [0] * (len(self.old_table) - len(tab)) if len(tab) < len(self.old_table) else tab
        self.tables_ok = True

    def _audio_byte(self, delta: int) -> int:
        v = self.av[self.cur_ch]
        v["count"] += 1
        d = v["d"]
        d[3] = d[2]
        d[2] = d[1]
        d[1] = v["last_delta"] - d[0]
        d[0] = v["last_delta"]
        k = v["k"]
        pch = 8 * v["last_char"] + k[0] * d[0] + k[1] * d[1] + k[2] * d[2] + k[3] * d[3] + k[4] * self.chan_delta
        pch = (pch >> 3) & 0xFF
        ch = (pch - delta) & 0xFF
        dd = (delta - 256 if delta > 127 else delta) << 3
        dif = v["dif"]
        cd = self.chan_delta
        dif[0] += abs(dd)
        dif[1] += abs(dd - d[0])
        dif[2] += abs(dd + d[0])
        dif[3] += abs(dd - d[1])
        dif[4] += abs(dd + d[1])
        dif[5] += abs(dd - d[2])
        dif[6] += abs(dd + d[2])
        dif[7] += abs(dd - d[3])
        dif[8] += abs(dd + d[3])
        dif[9] += abs(dd - cd)
        dif[10] += abs(dd + cd)
        diff = ((ch - v["last_char"] + 128) & 255) - 128
        self.chan_delta = v["last_delta"] = diff
        v["last_char"] = ch
        if (v["count"] & 0x1F) == 0:
            mn, nm = dif[0], 0
            dif[0] = 0
            for j in range(1, 11):
                if dif[j] < mn:
                    mn, nm = dif[j], j
                dif[j] = 0
            if nm:
                idx = (nm - 1) // 2
                if nm & 1:
                    if k[idx] >= -16:
                        k[idx] -= 1
                elif k[idx] < 16:
                    k[idx] += 1
        return ch

    def unpack(self, data, unp_size: int, solid: bool, limit: int, tick=lambda: None, keep: int = 1 << 22) -> bytes:
        if not solid:
            self.reset()
        elif len(self.win) > keep * 4:
            del self.win[:len(self.win) - keep]
        if unp_size > limit:
            raise RarError("declared size exceeds the output budget")
        out = self.win
        start = len(out)
        target = start + unp_size
        br = BitReader(data)
        od = self.od
        try:
            if not solid or not self.tables_ok:
                self._read_tables(br)
            n_iter = 0
            while len(out) < target:
                n_iter += 1
                if not n_iter & 0xFFFF:
                    tick()
                if self.audio:
                    num = br.decode(self.tabs[self.cur_ch])
                    if num == 256:
                        self._read_tables(br)
                        continue
                    out.append(self._audio_byte(num))
                    self.cur_ch += 1
                    if self.cur_ch == self.channels:
                        self.cur_ch = 0
                    continue
                num = br.decode(self.tabs[0])
                if num < 256:
                    out.append(num)
                    continue
                if num > 269:
                    num -= 270
                    length = LDEC[num] + 3
                    length += br.bits(LBITS[num])
                    dn = br.decode(self.tabs[1])
                    dist = DDEC[dn] + 1 + br.bits(DBITS[dn])
                    if dist >= 0x2000:
                        length += 1
                        if dist >= 0x40000:
                            length += 1
                elif num == 269:
                    self._read_tables(br)
                    continue
                elif num == 256:
                    dist, length = self.last_dist, self.last_len
                elif num < 261:
                    dist = od[(self.odp - (num - 256)) & 3]
                    ln = br.decode(self.tabs[2])
                    length = LDEC[ln] + 2 + br.bits(LBITS[ln])
                    if dist >= 0x101:
                        length += 1
                        if dist >= 0x2000:
                            length += 1
                            if dist >= 0x40000:
                                length += 1
                else:
                    sd = num - 261
                    dist = SDDEC[sd] + 1 + br.bits(SDBITS[sd])
                    length = 2
                od[self.odp & 3] = dist
                self.odp = (self.odp + 1) & 3
                self.last_dist, self.last_len = dist, length
                n = len(out)
                if dist < 1 or dist > n:
                    raise RarError("RAR match distance before the start of the data")
                length = min(length, target - n)
                s = n - dist
                if dist >= length:
                    out += out[s:s + length]
                else:
                    out += (out[s:] * (length // dist + 1))[:length]
        except RarTruncated:
            if len(out) < target:
                raise
        res = bytes(out[start:target])
        del out[target:]
        return res


# ----------------------------------------------------------------------------------------------- RAR5
NC50, DC50, DCX50, LDC50, RC50, BC50 = 306, 64, 80, 16, 44, 20


class Rar5:
    """RAR5 decoder (``unp_ver`` 50). One instance per solid chain."""

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self.win = bytearray()
        self.od = [0, 0, 0, 0]
        self.last_len = 0
        self.tabs = None

    def _read_tables(self, br: BitReader, ext: bool) -> None:
        bl = [0] * BC50
        i = 0
        while i < BC50:
            ln = br.bits(4)
            if ln == 15:
                zc = br.bits(4)
                if zc == 0:
                    bl[i] = 15
                else:
                    zc += 2
                    while zc > 0 and i < BC50:
                        bl[i] = 0
                        i += 1
                        zc -= 1
                    i -= 1
            else:
                bl[i] = ln
            i += 1
        bd = build_table(bl)
        dc = DCX50 if ext else DC50
        size = NC50 + dc + LDC50 + RC50
        tab = [0] * size
        i = 0
        while i < size:
            num = br.decode(bd)
            if num < 16:
                tab[i] = num
                i += 1
                continue
            if num < 18:
                if i == 0:
                    raise RarError("bad RAR5 table: repeat at start")
                n = br.bits(3) + 3 if num == 16 else br.bits(7) + 11
                v = tab[i - 1]
            else:
                n = br.bits(3) + 3 if num == 18 else br.bits(7) + 11
                v = 0
            while n > 0 and i < size:
                tab[i] = v
                i += 1
                n -= 1
        if br.overrun():
            raise RarTruncated("compressed data ends inside the tables")
        a, b, c = NC50, NC50 + dc, NC50 + dc + LDC50
        self.tabs = (build_table(tab[:a]), build_table(tab[a:b]), build_table(tab[b:c]), build_table(tab[c:]))

    @staticmethod
    def _filter_data(br: BitReader) -> int:
        n = br.bits(2) + 1
        v = 0
        for i in range(n):
            v += br.bits(8) << (8 * i)
        return v

    def unpack(self, data, unp_size: int | None, solid: bool, limit: int, tick=lambda: None, ext: bool = False,
               keep: int = 1 << 22) -> bytes:
        if not solid:
            self.reset()
        elif len(self.win) > keep * 4:
            del self.win[:len(self.win) - keep]
        out = self.win
        start = len(out)
        target = start + (limit if unp_size is None else unp_size)
        if unp_size is not None and unp_size > limit:
            raise RarError("declared size exceeds the output budget")
        pending: list[tuple[int, int, int, int]] = []
        pos = 0
        n = len(data)
        done = False
        have_tables = self.tabs is not None and solid
        while not done:
            if pos + 2 > n:
                raise RarTruncated("RAR5 data ends before the last block")
            flags = data[pos]
            bc = ((flags >> 3) & 3) + 1
            if bc == 4:
                raise RarError("bad RAR5 block header")
            if pos + 2 + bc > n:
                raise RarTruncated("RAR5 data ends inside a block header")
            size = int.from_bytes(data[pos + 2:pos + 2 + bc], "little")
            chk = 0x5A ^ flags ^ (size & 255) ^ ((size >> 8) & 255) ^ ((size >> 16) & 255)
            if chk != data[pos + 1] or size == 0:
                raise RarError("RAR5 block header checksum mismatch")
            bstart = pos + 2 + bc
            if bstart + size > n:
                size_avail = n - bstart
                if size_avail <= 0:
                    raise RarTruncated("RAR5 block runs past the data")
                size = size_avail
                short = True
            else:
                short = False
            bitlen = (size - 1) * 8 + (flags & 7) + 1
            br = BitReader(data, bstart, bstart + size)
            if flags & 0x80:
                self._read_tables(br, ext)
                have_tables = True
            elif not have_tables:
                raise RarError("RAR5 block without Huffman tables")
            try:
                self._run(br, out, start, target, bitlen, pending, tick, ext)
            except RarTruncated:
                if short or len(out) < target:
                    raise
            done = bool(flags & 0x40)
            pos = bstart + size
            if len(out) > target + (1 << 20):
                raise RarError("RAR5 output exceeds the declared size")
        if unp_size is None:
            target = len(out)
        if len(out) < target:
            raise RarError("RAR5 data ended before the declared size")
        res = bytearray(out[start:target])
        for st, ln, ftype, ch in pending:
            rel = st - start
            if rel < 0 or rel + ln > len(res):
                continue
            res[rel:rel + ln] = self._filter(ftype, bytes(res[rel:rel + ln]), ch, rel)
        del out[target:]
        return bytes(res)

    @staticmethod
    def _filter(ftype: int, chunk: bytes, channels: int, file_off: int) -> bytes:
        if ftype == 0:
            return _delta(chunk, channels)
        if ftype in (1, 2):
            if len(chunk) < 4:
                return chunk
            buf = bytearray(chunk)
            _e8(buf, file_off, ftype == 2, True)
            return bytes(buf)
        if ftype == 3:
            n = len(chunk)
            if n < 4:
                return chunk
            buf = bytearray(chunk)
            for cur in range(0, n - 3, 4):
                if buf[cur + 3] == 0xEB:
                    off = buf[cur] + buf[cur + 1] * 256 + buf[cur + 2] * 65536
                    off = (off - (file_off + cur) // 4) & 0xFFFFFF
                    buf[cur:cur + 3] = off.to_bytes(3, "little")
            return bytes(buf)
        raise RarUnsupported(f"RAR5 filter type {ftype} is not implemented")

    def _run(self, br: BitReader, out: bytearray, start: int, target: int, bitlen: int, pending: list, tick,
             ext: bool) -> None:
        words = br.words
        nwords = len(words)
        wi, acc, nb = br.wi, br.acc, br.nb
        od = self.od
        last_len = self.last_len
        append = out.append
        tick_at = len(out) + (1 << 16)
        (ldt, ldb), (ddt, ddb), (lt, lb), (rdt, rdb) = self.tabs
        ldm, ddm, lm, rdm = (1 << ldb) - 1, (1 << ddb) - 1, (1 << lb) - 1, (1 << rdb) - 1
        limit_len = target + (1 << 20)
        try:
            while True:
                if nb < 32:
                    if wi >= nwords:
                        raise RarTruncated("compressed data ends early")
                    acc = ((acc & ((1 << nb) - 1)) << 32) | words[wi]
                    wi += 1
                    nb += 32
                if (wi << 5) - nb >= bitlen:
                    return
                e = ldt[(acc >> (nb - ldb)) & ldm]
                if not e:
                    raise RarError("invalid Huffman code")
                nb -= e >> 9
                sym = e & 511
                if sym < 256:
                    append(sym)
                    continue
                if sym >= 262:
                    sym -= 262
                    if sym < 8:
                        length = sym + 2
                    else:
                        b = (sym >> 2) - 1
                        nb -= b
                        length = (((4 | (sym & 3)) << b) + 2) + ((acc >> nb) & ((1 << b) - 1))
                    if nb < 32:
                        if wi >= nwords:
                            raise RarTruncated("compressed data ends early")
                        acc = ((acc & ((1 << nb) - 1)) << 32) | words[wi]
                        wi += 1
                        nb += 32
                    e = ddt[(acc >> (nb - ddb)) & ddm]
                    if not e:
                        raise RarError("invalid Huffman code")
                    nb -= e >> 9
                    ds = e & 511
                    if ds < 4:
                        dist = ds + 1
                    else:
                        db = (ds >> 1) - 1
                        dist = ((2 | (ds & 1)) << db) + 1
                        if db >= 4:
                            if db > 4:
                                hb = db - 4
                                if nb < 32:
                                    if wi >= nwords:
                                        raise RarTruncated("compressed data ends early")
                                    acc = ((acc & ((1 << nb) - 1)) << 32) | words[wi]
                                    wi += 1
                                    nb += 32
                                if hb > 24:  # huge distances (RAR 7 large dictionaries): read in two parts
                                    br.wi, br.acc, br.nb = wi, acc, nb
                                    v = br.bits(hb - 16) << 16
                                    v |= br.bits(16)
                                    wi, acc, nb = br.wi, br.acc, br.nb
                                    dist += v << 4
                                else:
                                    if nb < hb:
                                        raise RarError("internal bit reader state")
                                    nb -= hb
                                    dist += ((acc >> nb) & ((1 << hb) - 1)) << 4
                            if nb < 32:
                                if wi >= nwords:
                                    raise RarTruncated("compressed data ends early")
                                acc = ((acc & ((1 << nb) - 1)) << 32) | words[wi]
                                wi += 1
                                nb += 32
                            e = lt[(acc >> (nb - lb)) & lm]
                            if not e:
                                raise RarError("invalid Huffman code")
                            nb -= e >> 9
                            dist += e & 511
                        else:
                            nb -= db
                            dist += (acc >> nb) & ((1 << db) - 1)
                    if dist > 0x100:
                        length += 1
                        if dist > 0x2000:
                            length += 1
                            if dist > 0x40000:
                                length += 1
                    od.insert(0, dist)
                    od.pop()
                    last_len = length
                elif sym == 256:
                    br.wi, br.acc, br.nb = wi, acc, nb
                    bs = self._filter_data(br)
                    bl = self._filter_data(br)
                    ftype = br.bits(3)
                    ch = br.bits(5) + 1 if ftype == 0 else 0
                    wi, acc, nb = br.wi, br.acc, br.nb
                    if bl > 0x400000 or len(pending) >= MAX_FILTERS:
                        raise RarError("RAR5 filter block too large")
                    pending.append((len(out) + bs, bl, ftype, ch))
                    continue
                elif sym == 257:
                    if not last_len:
                        continue
                    dist = od[0]
                    length = last_len
                else:
                    dn = sym - 258
                    dist = od.pop(dn)
                    od.insert(0, dist)
                    if nb < 32:
                        if wi >= nwords:
                            raise RarTruncated("compressed data ends early")
                        acc = ((acc & ((1 << nb) - 1)) << 32) | words[wi]
                        wi += 1
                        nb += 32
                    e = rdt[(acc >> (nb - rdb)) & rdm]
                    if not e:
                        raise RarError("invalid Huffman code")
                    nb -= e >> 9
                    sym = e & 511
                    if sym < 8:
                        length = sym + 2
                    else:
                        b = (sym >> 2) - 1
                        nb -= b
                        length = (((4 | (sym & 3)) << b) + 2) + ((acc >> nb) & ((1 << b) - 1))
                    last_len = length
                n = len(out)
                if dist < 1 or dist > n - 0:
                    raise RarError("RAR5 match distance before the start of the data")
                s = n - dist
                if dist >= length:
                    out += out[s:s + length]
                else:
                    out += (out[s:] * (length // dist + 1))[:length]
                if n >= tick_at:
                    tick()
                    tick_at = n + (1 << 16)
                    if n > limit_len:
                        raise RarError("RAR5 output exceeds the declared size")
        finally:
            br.wi, br.acc, br.nb = wi, acc, nb
            self.last_len = last_len

