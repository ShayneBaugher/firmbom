"""PPMd variant H (PPMd7) in pure Python: the model shared by 7z (coder 03 04 01) and RAR 3.x text mode.

The model follows the published PPMd var.H algorithm (Dmitry Shkarin) in the layout used by 7-Zip's Ppmd7.c and
by libarchive's archive_ppmd7.c: contexts (12 bytes) and states (6 bytes) live in one bytearray, allocated by the
same unit sub-allocator, so that the point at which the model runs out of memory and restarts is the one the
compressor saw. Two range decoders drive it: the 7z one (``rar=False``) and RAR's carry-less one (``rar=True``).

Bounded: the model memory is capped (``MAX_MODEL_MEMORY``) and refused above it, output is produced only up to the
count the caller asks for, and malformed input raises ``PpmdError`` / ``PpmdTruncated`` / ``PpmdEnd``.
"""

from __future__ import annotations

import re
import sys
from bisect import bisect_right
from itertools import accumulate, compress

MAX_MODEL_MEMORY = 64 << 20
MIN_MEMORY = 1 << 11

UNIT = 12
MAX_FREQ = 124
M32 = 0xFFFFFFFF
TOP = 1 << 24
BOT = 1 << 15
BIN_SCALE = 1 << 14
NUM_INDEXES = 38


class PpmdError(ValueError):
    pass


class PpmdTruncated(PpmdError):
    pass


class PpmdEnd(PpmdError):
    """The model reached its end-of-data code (the decoder escaped out of the order-0 context)."""


class PpmdTooBig(PpmdError):
    pass


# ----------------------------------------------------------------------------------------------- tables
def _tables():
    i2u, u2i = [], []
    k = 0
    for i in range(NUM_INDEXES):
        step = 4 if i >= 12 else (i >> 2) + 1
        for _ in range(step):
            u2i.append(i)
            k += 1
        i2u.append(k)
    ns2bs = [0, 2] + [4] * 9 + [6] * (256 - 11)
    ns2i = [0, 1, 2]
    m, k = 3, 1
    for _ in range(3, 256):
        ns2i.append(m)
        k -= 1
        if k == 0:
            m += 1
            k = m - 2
    hb2 = [0] * 0x40 + [8] * 0xC0
    return i2u, u2i, ns2bs, ns2i, hb2


I2U, U2I, NS2BS, NS2I, HB2FLAG = _tables()
assert len(U2I) == 128 and I2U[-1] == 128
INIT_BIN_ESC = (0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051)
EXP_ESCAPE = (25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2)
_BIN_INIT = [0] * 8192
for _i in range(128):
    for _k in range(8):
        _v = BIN_SCALE - INIT_BIN_ESC[_k] // (_i + 2)
        for _m in range(0, 64, 8):
            _BIN_INIT[_i * 64 + _k + _m] = _v
ONES = b"\x01" * 256
_STATES_INIT = bytes(b for i in range(256) for b in (i, 1, 0, 0, 0, 0))
_SEE_SUMM = [(5 * (i // 16) + 10) << 3 for i in range(400)] + [0]
_SEE_SHIFT = [3] * 400 + [7]
_SEE_COUNT = [4] * 400 + [64]


class Ppmd7:
    def __init__(self, order: int, mem_size: int, rar: bool = False, cap: int = MAX_MODEL_MEMORY) -> None:
        if sys.byteorder != "little":
            raise PpmdError("big-endian hosts are not supported")
        if not 2 <= order <= 64:
            raise PpmdError("PPMd order out of range")
        if mem_size < MIN_MEMORY or mem_size > 0xFFFFFFFF - 12 * 3:
            raise PpmdError("PPMd memory size out of range")
        if mem_size > cap:
            raise PpmdTooBig(f"PPMd model memory {mem_size >> 20} MiB exceeds the {cap >> 20} MiB limit")
        self.rar = rar
        self.max_order = order
        self.size = mem_size
        self.align = 4 - (mem_size & 3)
        self.mem = bytearray(self.align + mem_size + UNIT)
        self.h = memoryview(self.mem).cast("H")
        self.w = memoryview(self.mem).cast("I")
        self.buf = b""
        self.buflen = 0
        self.pos = 0
        self.x = 0
        self.low = 0
        self.rng = M32
        self.hbf = 0
        self.ie = 0
        self.free = [0] * NUM_INDEXES
        self.binsumm = [0] * len(_BIN_INIT)
        self.see_summ = [0] * len(_SEE_SUMM)
        self.see_shift = [0] * len(_SEE_SHIFT)
        self.see_count = [0] * len(_SEE_COUNT)
        self.restart()

    # -- range decoder
    def init_rc(self, buf: bytes, pos: int = 0) -> None:
        """Start decoding ``buf`` at ``pos`` (the 7z coder starts with a zero byte, RAR's does not)."""
        self.buflen = len(buf)
        self.buf = bytes(buf) + b"\0" * 24
        if self.rar:
            if pos + 4 > self.buflen:
                raise PpmdTruncated("PPMd stream is too short")
            code = int.from_bytes(self.buf[pos:pos + 4], "big")
            self.pos = pos + 4
        else:
            if pos + 5 > self.buflen:
                raise PpmdTruncated("PPMd stream is too short")
            if self.buf[pos] != 0:
                raise PpmdError("bad PPMd range-coder start")
            code = int.from_bytes(self.buf[pos + 1:pos + 5], "big")
            if code == M32:
                raise PpmdError("bad PPMd range-coder start")
            self.pos = pos + 5
        self.x = code
        self.low = 0
        self.rng = M32

    # -- sub-allocator
    def restart(self) -> None:
        m, h, w = self.mem, self.h, self.w
        self.free[:] = [0] * NUM_INDEXES
        self.text = self.align
        hi = self.align + self.size
        self.lo = self.us = hi - self.size // 8 // UNIT * 7 * UNIT
        self.glue = 0
        self.of = self.max_order
        self.rl = self.irl = -(self.max_order if self.max_order < 12 else 12) - 1
        self.ps = 0
        hi -= UNIT
        self.hi = hi
        mc = self.mc = self.xc = hi
        h[mc >> 1] = 256
        h[(mc >> 1) + 1] = 257
        w[(mc >> 2) + 1] = self.lo
        w[(mc >> 2) + 2] = 0
        self.fs = self.lo
        m[self.lo:self.lo + 1536] = _STATES_INIT
        self.lo += 256 // 2 * UNIT
        # in place: the decode loop holds references to these lists
        self.binsumm[:] = _BIN_INIT
        self.see_summ[:] = _SEE_SUMM
        self.see_shift[:] = _SEE_SHIFT
        self.see_count[:] = _SEE_COUNT

    def _insert(self, node: int, indx: int) -> None:
        self.w[node >> 2] = self.free[indx]
        self.free[indx] = node

    def _remove(self, indx: int) -> int:
        node = self.free[indx]
        self.free[indx] = self.w[node >> 2]
        return node

    def _split(self, ptr: int, old: int, new: int) -> None:
        nu = I2U[old] - I2U[new]
        ptr += I2U[new] * UNIT
        i = U2I[nu - 1]
        if I2U[i] != nu:
            i -= 1
            k = I2U[i]
            self._insert(ptr + k * UNIT, nu - k - 1)
        self._insert(ptr, i)

    def _glue(self) -> None:
        h, w = self.h, self.w
        free = self.free
        head = self.align + self.size
        n = head
        self.glue = 255
        for i in range(NUM_INDEXES):
            nu = I2U[i]
            nxt = free[i]
            free[i] = 0
            while nxt:
                node = nxt
                w[(node >> 2) + 1] = n  # Next
                w[(n >> 2) + 2] = node  # Prev of the previous head
                n = node
                nxt = w[node >> 2]
                h[node >> 1] = 0  # Stamp
                h[(node >> 1) + 1] = nu
        h[head >> 1] = 1
        w[(head >> 2) + 1] = n
        w[(n >> 2) + 2] = head
        if self.lo != self.hi:
            h[self.lo >> 1] = 1
        while n != head:
            node = n
            nu = h[(node >> 1) + 1]
            while True:
                node2 = node + nu * UNIT
                nu += h[(node2 >> 1) + 1]
                if h[node2 >> 1] != 0 or nu >= 0x10000:
                    break
                prev2, next2 = w[(node2 >> 2) + 2], w[(node2 >> 2) + 1]
                w[(prev2 >> 2) + 1] = next2
                w[(next2 >> 2) + 2] = prev2
                h[(node >> 1) + 1] = nu
            n = w[(node >> 2) + 1]
        n = w[(head >> 2) + 1]
        while n != head:
            node = n
            nxt = w[(node >> 2) + 1]
            nu = h[(node >> 1) + 1]
            while nu > 128:
                self._insert(node, NUM_INDEXES - 1)
                nu -= 128
                node += 128 * UNIT
            i = U2I[nu - 1]
            if I2U[i] != nu:
                i -= 1
                k = I2U[i]
                self._insert(node + k * UNIT, nu - k - 1)
            self._insert(node, i)
            n = nxt

    def _alloc_rare(self, indx: int) -> int:
        if self.glue == 0:
            self._glue()
            if self.free[indx]:
                return self._remove(indx)
        i = indx
        free = self.free
        while True:
            i += 1
            if i == NUM_INDEXES:
                nb = I2U[indx] * UNIT
                self.glue -= 1
                if self.us - self.text > nb:
                    self.us -= nb
                    return self.us
                return 0
            if free[i]:
                break
        ret = self._remove(i)
        self._split(ret, i, indx)
        return ret

    def _alloc_units(self, indx: int) -> int:
        if self.free[indx]:
            return self._remove(indx)
        nb = I2U[indx] * UNIT
        if nb <= self.hi - self.lo:
            r = self.lo
            self.lo += nb
            return r
        return self._alloc_rare(indx)

    def _shrink(self, old: int, old_nu: int, new_nu: int) -> int:
        i0, i1 = U2I[old_nu - 1], U2I[new_nu - 1]
        if i0 == i1:
            return old
        if self.free[i1]:
            ptr = self._remove(i1)
            self.mem[ptr:ptr + new_nu * UNIT] = self.mem[old:old + new_nu * UNIT]
            self._insert(old, i0)
            return ptr
        self._split(old, i0, i1)
        return old

    # -- model
    def _create_successors(self, skip: bool) -> int:
        m, h, w = self.mem, self.h, self.w
        c = self.mc
        fs = self.fs
        up_branch = h[(fs + 2) >> 1] | (h[(fs + 4) >> 1] << 16)
        fsym = m[fs]
        ps = [] if skip else [fs]
        while True:
            suf = w[(c >> 2) + 2]
            if not suf:
                break
            c = suf
            if h[c >> 1] != 1:
                s = w[(c >> 2) + 1]
                while m[s] != fsym:
                    s += 6
            else:
                s = c + 2
            successor = h[(s + 2) >> 1] | (h[(s + 4) >> 1] << 16)
            if successor != up_branch:
                c = successor
                if not ps:
                    return c
                break
            ps.append(s)
        up_sym = m[up_branch]
        up_succ = up_branch + 1
        if h[c >> 1] == 1:
            up_freq = m[c + 3]
        else:
            s = w[(c >> 2) + 1]
            while m[s] != up_sym:
                s += 6
            cf = m[s + 1] - 1
            s0 = h[(c >> 1) + 1] - h[c >> 1] - cf
            if 2 * cf <= s0:
                up_freq = 1 + (5 * cf > s0)
            else:
                up_freq = 1 + (2 * cf + 3 * s0 - 1) // (2 * s0)
            up_freq &= 0xFF
        lo16, hi16 = up_succ & 0xFFFF, up_succ >> 16
        while ps:
            if self.hi != self.lo:
                self.hi -= UNIT
                c1 = self.hi
            elif self.free[0]:
                c1 = self._remove(0)
            else:
                c1 = self._alloc_rare(0)
                if not c1:
                    return 0
            h[c1 >> 1] = 1
            m[c1 + 2] = up_sym
            m[c1 + 3] = up_freq
            h[(c1 + 4) >> 1] = lo16
            h[(c1 + 6) >> 1] = hi16
            w[(c1 >> 2) + 2] = c
            s = ps.pop()
            h[(s + 2) >> 1] = c1 & 0xFFFF
            h[(s + 4) >> 1] = c1 >> 16
            c = c1
        return c

    def _update_model(self) -> None:
        m, h, w = self.mem, self.h, self.w
        fs = self.fs
        fsym, ffreq = m[fs], m[fs + 1]
        fsucc = h[(fs + 2) >> 1] | (h[(fs + 4) >> 1] << 16)
        mc = self.mc
        msuf = w[(mc >> 2) + 2]
        if ffreq < MAX_FREQ // 4 and msuf:
            c = msuf
            if h[c >> 1] == 1:
                s = c + 2
                if m[s + 1] < 32:
                    m[s + 1] += 1
            else:
                s = w[(c >> 2) + 1]
                if m[s] != fsym:
                    s += 6
                    while m[s] != fsym:
                        s += 6
                    if m[s + 1] >= m[s - 5]:
                        a = m[s - 6:s]
                        m[s - 6:s] = m[s:s + 6]
                        m[s:s + 6] = a
                        s -= 6
                if m[s + 1] < MAX_FREQ - 9:
                    m[s + 1] += 2
                    h[(c >> 1) + 1] += 2
        if self.of == 0:
            c = self._create_successors(True)
            self.mc = self.xc = c
            if not c:
                self.restart()
                return
            h[(fs + 2) >> 1] = c & 0xFFFF
            h[(fs + 4) >> 1] = c >> 16
            return
        m[self.text] = fsym
        self.text += 1
        successor = self.text
        if self.text >= self.us:
            self.restart()
            return
        if fsucc:
            if fsucc <= successor:
                cs = self._create_successors(False)
                if not cs:
                    self.restart()
                    return
                fsucc = cs
            self.of -= 1
            if self.of == 0:
                successor = fsucc
                if self.xc != mc:
                    self.text -= 1
        else:
            h[(fs + 2) >> 1] = successor & 0xFFFF
            h[(fs + 4) >> 1] = successor >> 16
            fsucc = mc
        ns = h[mc >> 1]
        s0 = h[(mc >> 1) + 1] - ns - (ffreq - 1)
        c = self.xc
        ie = self.ie
        slo, shi = successor & 0xFFFF, successor >> 16
        while c != mc:
            c2 = c >> 1
            c4 = c >> 2
            ns1 = h[c2]
            if ns1 != 1:
                if not ns1 & 1:
                    old_nu = ns1 >> 1
                    i = U2I[old_nu - 1]
                    if i != U2I[old_nu]:
                        ptr = self._alloc_units(i + 1)
                        if not ptr:
                            self.restart()
                            return
                        old = w[c4 + 1]
                        m[ptr:ptr + old_nu * UNIT] = m[old:old + old_nu * UNIT]
                        self._insert(old, i)
                        w[c4 + 1] = ptr
                sf = h[c2 + 1]
                sf = (sf + (2 * ns1 < ns) + 2 * ((4 * ns1 <= ns) & (sf <= 8 * ns1))) & 0xFFFF
            else:
                s = self._alloc_units(0)
                if not s:
                    self.restart()
                    return
                m[s:s + 6] = m[c + 2:c + 8]
                w[c4 + 1] = s
                f = m[s + 1]
                f = f << 1 if f < MAX_FREQ // 4 - 1 else MAX_FREQ - 4
                m[s + 1] = f
                sf = f + ie + (ns > 3)
            cf = 2 * ffreq * (sf + 6)
            sfx = s0 + sf
            if cf < 6 * sfx:
                cf = 1 + (cf > sfx) + (cf >= 4 * sfx)
                sf += 3
            else:
                cf = 4 + (cf >= 9 * sfx) + (cf >= 12 * sfx) + (cf >= 15 * sfx)
                sf += cf
            h[c2 + 1] = sf & 0xFFFF
            s = w[c4 + 1] + ns1 * 6
            h[(s + 2) >> 1] = slo
            h[(s + 4) >> 1] = shi
            m[s] = fsym
            m[s + 1] = cf
            h[c2] = ns1 + 1
            c = w[c4 + 2]
        self.xc = self.mc = fsucc

    def _rescale(self) -> None:
        m, h, w = self.mem, self.h, self.w
        mc = self.mc
        stats = w[(mc >> 2) + 1]
        s = self.fs
        if s != stats:
            tmp = m[s:s + 6]
            m[stats + 6:s + 6] = m[stats:s]
            m[stats:stats + 6] = tmp
            s = stats
        esc = h[(mc >> 1) + 1] - m[s + 1]
        adder = 1 if self.of else 0
        f = (((m[s + 1] + 4) & 0xFF) + adder) >> 1
        m[s + 1] = f
        sumf = f
        i = h[mc >> 1] - 1
        while i:
            s += 6
            esc -= m[s + 1]
            f = (m[s + 1] + adder) >> 1
            m[s + 1] = f
            sumf += f
            if f > m[s - 5]:
                tmp = m[s:s + 6]
                s1 = s
                while True:
                    m[s1:s1 + 6] = m[s1 - 6:s1]
                    s1 -= 6
                    if s1 == stats or f <= m[s1 - 5]:
                        break
                m[s1:s1 + 6] = tmp
            i -= 1
        if m[s + 1] == 0:
            numstats = h[mc >> 1]
            i = 0
            while True:
                i += 1
                s -= 6
                if m[s + 1] != 0:
                    break
            esc += i
            newn = numstats - i
            h[mc >> 1] = newn
            if newn == 1:
                tmp = m[stats:stats + 6]
                f = tmp[1]
                while True:
                    f -= f >> 1
                    esc >>= 1
                    if esc <= 1:
                        break
                self._insert(stats, U2I[((numstats + 1) >> 1) - 1])
                fs = self.fs = mc + 2
                m[fs] = tmp[0]
                m[fs + 1] = f
                m[fs + 2:fs + 6] = tmp[2:6]
                return
            n0, n1 = (numstats + 1) >> 1, (newn + 1) >> 1
            if n0 != n1:
                w[(mc >> 2) + 1] = self._shrink(stats, n0, n1)
        h[(mc >> 1) + 1] = (sumf + esc - (esc >> 1)) & 0xFFFF
        self.fs = w[(mc >> 2) + 1]

    # -- decoding
    def run(self, out: bytearray, n: int, esc: int = -1) -> bool:
        """Decode up to ``n`` symbols, appending them to ``out``. Returns True when it stopped because the symbol
        ``esc`` was decoded (the escape is not appended), False when ``n`` symbols were produced."""
        try:
            return self._run(out, n, esc)
        except IndexError as e:
            raise PpmdTruncated("PPMd data ends early") from e
        except ZeroDivisionError as e:
            raise PpmdError("corrupt PPMd data") from e


_RUN_SRC = r'''
def _run(self, out, n, esc):
    m = self.mem
    h = self.h
    w = self.w
    buf = self.buf
    pos = self.pos
    x = self.x
    low = self.low
    rng = self.rng
    rar = self.rar
    binsumm = self.binsumm
    see_summ = self.see_summ
    see_shift = self.see_shift
    see_count = self.see_count
    HB2 = HB2FLAG
    _acc = accumulate
    _cmp = compress
    _bis = bisect_right
    irl = self.irl
    mc = self.mc
    xc = self.xc
    fs = self.fs
    of = self.of
    rl = self.rl
    ps = self.ps
    hbf = self.hbf
    ie = self.ie
    text = self.text
    append = out.append
    cnt = 0
    hit = False
    while cnt < n:
        ns = h[mc >> 1]
        escaped = False
        if ns != 1:
            s = w[(mc >> 2) + 1]
            summ = h[(mc >> 1) + 1]
            #@THRESH summ
            hi = m[s + 1]
            if count < hi:
                #@DECODE 0 hi
                fs = s
                sym = m[s]
                ps = 1 if 2 * hi > summ else 0
                rl += ps
                h[(mc >> 1) + 1] = (summ + 4) & 0xFFFF
                f = hi + 4
                m[s + 1] = f
                if f > 124:
                    #@SAVE
                    self._rescale()
                    #@LOAD
                #@NEXTCTX
            else:
                ps = 0
                found = False
                for _ in range(ns - 1):
                    s += 6
                    hi += m[s + 1]
                    if hi > count:
                        found = True
                        break
                if found:
                    f0 = m[s + 1]
                    #@DECODE hi-f0 f0
                    fs = s
                    sym = m[s]
                    f = f0 + 4
                    m[s + 1] = f
                    h[(mc >> 1) + 1] = (summ + 4) & 0xFFFF
                    if f > m[s - 5]:
                        a = m[s - 6:s]
                        m[s - 6:s] = m[s:s + 6]
                        m[s:s + 6] = a
                        s -= 6
                        fs = s
                        if f > 124:
                            #@SAVE
                            self._rescale()
                            #@LOAD
                    #@NEXTCTX
                else:
                    if count >= summ:
                        raise PpmdError("corrupt PPMd data")
                    hbf = HB2[m[fs]]
                    #@DECODE hi summ-hi
                    avail = bytearray(ONES)
                    st = w[(mc >> 2) + 1]
                    for b in m[st:st + 6 * ns:6]:
                        avail[b] = 0
                    nm = ns
                    escaped = True
        else:
            f1 = m[mc + 3]
            sym1 = m[mc + 2]
            hbf = HB2[m[fs]]
            idx = ((f1 - 1) << 6) + ps + NS2BS[h[w[(mc >> 2) + 2] >> 1] - 1] + hbf + 2 * HB2[sym1] + ((rl >> 26) & 32)
            prob = binsumm[idx]
            #@BIN prob
            if bit == 0:
                binsumm[idx] = prob + 128 - ((prob + 32) >> 7)
                fs = mc + 2
                sym = sym1
                if f1 < 128:
                    m[fs + 1] = f1 + 1
                ps = 1
                rl += 1
                #@NEXTCTX
            else:
                prob -= (prob + 32) >> 7
                binsumm[idx] = prob
                ie = EXP_ESCAPE[prob >> 10]
                avail = bytearray(ONES)
                avail[sym1] = 0
                ps = 0
                nm = 1
                escaped = True
        if escaped:
            while True:
                while True:
                    of += 1
                    suf = w[(mc >> 2) + 2]
                    if not suf:
                        raise PpmdEnd("PPMd end of data")
                    mc = suf
                    cn = h[mc >> 1]
                    if cn != nm:
                        break
                st = w[(mc >> 2) + 1]
                syms = m[st:st + 6 * cn:6]
                freqs = m[st + 1:st + 6 * cn:6]
                sel = syms.translate(avail)
                cum = list(_acc(_cmp(freqs, sel)))
                hicnt = cum[-1] if cum else 0
                nonm = cn - nm
                if cn != 256:
                    si = (NS2I[nonm - 1] << 4) + (nonm < ((h[w[(mc >> 2) + 2] >> 1] - cn) & 4294967295)) \
                        + 2 * (h[(mc >> 1) + 1] < 11 * cn) + 4 * (nm > nonm) + hbf
                    r = see_summ[si] >> see_shift[si]
                    see_summ[si] = (see_summ[si] - r) & 0xFFFF
                    escf = r if r else 1
                else:
                    si = 400
                    escf = 1
                fsum = escf + hicnt
                #@THRESH fsum
                if count < hicnt:
                    j = _bis(cum, count)
                    k = list(_cmp(range(cn), sel))[j]
                    f = freqs[k]
                    #@DECODE cum[j]-f f
                    sh = see_shift[si]
                    if sh < 7:
                        c2 = see_count[si] - 1
                        if c2 == 0:
                            see_summ[si] = (see_summ[si] << 1) & 0xFFFF
                            c2 = (3 << sh) & 0xFF
                            see_shift[si] = sh + 1
                        see_count[si] = c2
                    s = st + 6 * k
                    fs = s
                    sym = syms[k]
                    h[(mc >> 1) + 1] = (h[(mc >> 1) + 1] + 4) & 0xFFFF
                    f = f + 4
                    m[s + 1] = f
                    if f > 124:
                        #@SAVE
                        self._rescale()
                        #@LOAD
                    rl = irl
                    #@SAVE
                    self._update_model()
                    #@LOAD
                    break
                if count >= fsum:
                    raise PpmdError("corrupt PPMd data")
                #@DECODE hicnt fsum-hicnt
                see_summ[si] = (see_summ[si] + fsum) & 0xFFFF
                for b in _cmp(syms, sel):
                    avail[b] = 0
                nm = cn
        if sym == esc:
            hit = True
            break
        append(sym)
        cnt += 1
    #@SAVE
    self.pos = pos
    self.x = x
    self.low = low
    self.rng = rng
    if pos > self.buflen:
        raise PpmdTruncated("PPMd data ends early")
    return hit
'''

_NORM = '''
if rar:
    while True:
        if (low ^ ((low + rng) & 4294967295)) >= 16777216:
            if rng >= 32768:
                break
            rng = (-low) & 32767
        x = ((x << 8) | buf[pos]) & 4294967295
        pos += 1
        rng = (rng << 8) & 4294967295
        low = (low << 8) & 4294967295
elif rng < 16777216:
    x = ((x << 8) | buf[pos]) & 4294967295
    pos += 1
    rng <<= 8
    if rng < 16777216:
        x = ((x << 8) | buf[pos]) & 4294967295
        pos += 1
        rng <<= 8
'''

_MACROS = {
    "THRESH": lambda a: ["rng //= (%s)" % a[0], "count = x // rng"],
    "DECODE": lambda a: ["t = (%s) * rng" % a[0], "x = (x - t) & 4294967295", "if rar:",
                         "    low = (low + t) & 4294967295", "rng *= (%s)" % a[1], "#@NORM"],
    "BIN": lambda a: [
        "if rar:",
        "    rng >>= 14",
        "    count = x // rng",
        "    if count < %s:" % a[0],
        "        bit = 0",
        "        rng *= %s" % a[0],
        "    else:",
        "        bit = 1",
        "        t = %s * rng" % a[0],
        "        x = (x - t) & 4294967295",
        "        low = (low + t) & 4294967295",
        "        rng *= 16384 - %s" % a[0],
        "else:",
        "    t = (rng >> 14) * %s" % a[0],
        "    if x < t:",
        "        bit = 0",
        "        rng = t",
        "    else:",
        "        bit = 1",
        "        x -= t",
        "        rng -= t",
        "#@NORM"],
    "NORM": lambda a: _NORM.strip("\n").split("\n"),
    "SAVE": lambda a: ["self.mc = mc; self.xc = xc; self.fs = fs; self.of = of; self.rl = rl; self.ps = ps; "
                       "self.hbf = hbf; self.ie = ie"],
    "LOAD": lambda a: ["mc = self.mc; xc = self.xc; fs = self.fs; of = self.of; rl = self.rl; ps = self.ps; "
                       "hbf = self.hbf; ie = self.ie; text = self.text"],
    "NEXTCTX": lambda a: [
        "sc = h[(fs + 2) >> 1] | (h[(fs + 4) >> 1] << 16)",
        "if of == 0 and sc > text:",
        "    mc = xc = sc",
        "else:",
        "    #@SAVE",
        "    self._update_model()",
        "    #@LOAD"],
}
_MACRO_RE = re.compile(r"^(\s*)#@(\w+)(.*)$")


def _expand(src: str) -> str:
    changed = True
    while changed:
        changed = False
        out = []
        for line in src.split("\n"):
            mt = _MACRO_RE.match(line)
            if mt:
                changed = True
                ind, name, rest = mt.groups()
                out.extend(ind + ln for ln in _MACROS[name](rest.split()))
            else:
                out.append(line)
        src = "\n".join(out)
    return src


exec(compile(_expand(_RUN_SRC), "<ppmd7-run>", "exec"), globals())
Ppmd7._run = _run  # type: ignore[name-defined]  # noqa: F821
del _run  # type: ignore[name-defined]  # noqa: F821


# ------------------------------------------------------------------------------------------------- 7z
def decode_7z(data, size: int, order: int, mem_size: int, tick=None, cap: int = MAX_MODEL_MEMORY) -> bytes:
    """Decode a 7z PPMd stream (coder 03 04 01) of ``size`` output bytes."""
    p = Ppmd7(order, mem_size, rar=False, cap=cap)
    p.init_rc(data, 0)
    out = bytearray()
    step = 1 << 16
    while len(out) < size:
        p.run(out, min(step, size - len(out)))
        if tick is not None:
            tick()
    return bytes(out)
