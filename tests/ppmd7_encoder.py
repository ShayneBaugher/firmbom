"""A PPMd var.H *encoder* with the 7z range coder, for tests only.

It drives the same model object the decoder uses (``firmbom.extract.ppmd7.Ppmd7``), mirroring 7-Zip's
Ppmd7Enc.c. It exists so that streams can be produced with tiny model memory (forcing model restarts, block gluing
and unit shrinking, which real fixtures never reach) and with any order. A round trip proves the model is
deterministic and that its rare paths (restart, glue, rescale) never corrupt memory; the decoder itself is checked
against real 7z and RAR data (libarchive fixtures).
"""

from __future__ import annotations

from firmbom.extract.ppmd7 import EXP_ESCAPE, HB2FLAG, NS2BS, NS2I, Ppmd7


class Encoder:
    def __init__(self, order: int, mem: int) -> None:
        self.p = Ppmd7(order, mem, rar=False)
        self.low = 0
        self.rng = 0xFFFFFFFF
        self.cache = 0
        self.csize = 1
        self.out = bytearray()

    # -- 7z range encoder
    def _shift_low(self) -> None:
        low = self.low
        if (low & 0xFFFFFFFF) < 0xFF000000 or (low >> 32) != 0:
            temp = self.cache
            while True:
                self.out.append((temp + (low >> 32)) & 0xFF)
                temp = 0xFF
                self.csize -= 1
                if self.csize == 0:
                    break
            self.cache = (low >> 24) & 0xFF
        self.csize += 1
        self.low = (low & 0x00FFFFFF) << 8

    def _norm(self) -> None:
        while self.rng < (1 << 24):
            self.rng = (self.rng << 8) & 0xFFFFFFFF
            self._shift_low()

    def _enc(self, start: int, size: int, total: int) -> None:
        self.rng //= total
        self.low += start * self.rng
        self.rng *= size
        self._norm()

    def _bit(self, size0: int, total: int, bit: int) -> None:
        bound = (self.rng // total) * size0
        if bit == 0:
            self.rng = bound
        else:
            self.low += bound
            self.rng -= bound
        self._norm()

    def finish(self) -> bytes:
        for _ in range(5):
            self._shift_low()
        return bytes(self.out)

    # -- model updates (the decoder inlines these)
    def _next_context(self) -> None:
        p = self.p
        fs = p.fs
        sc = p.h[(fs + 2) >> 1] | (p.h[(fs + 4) >> 1] << 16)
        if p.of == 0 and sc > p.text:
            p.mc = p.xc = sc
        else:
            p._update_model()

    def _bump(self, s: int, summ_add: int = 4) -> None:
        p = self.p
        m, h = p.mem, p.h
        h[(p.mc >> 1) + 1] = (h[(p.mc >> 1) + 1] + summ_add) & 0xFFFF
        m[s + 1] += 4
        if m[s + 1] > 124:
            p.fs = s
            p._rescale()

    def encode(self, sym: int) -> None:
        p = self.p
        m, h, w = p.mem, p.h, p.w
        mc = p.mc
        ns = h[mc >> 1]
        if ns != 1:
            s = w[(mc >> 2) + 1]
            summ = h[(mc >> 1) + 1]
            if m[s] == sym:
                f = m[s + 1]
                self._enc(0, f, summ)
                p.fs = s
                p.ps = 1 if 2 * f > summ else 0
                p.rl += p.ps
                self._bump(s)
                self._next_context()
                return
            p.ps = 0
            hi = m[s + 1]
            for _ in range(ns - 1):
                s += 6
                if m[s] == sym:
                    f = m[s + 1]
                    self._enc(hi, f, summ)
                    p.fs = s
                    m[s + 1] = f + 4
                    h[(mc >> 1) + 1] = (summ + 4) & 0xFFFF
                    if m[s + 1] > m[s - 5]:
                        a = m[s - 6:s]
                        m[s - 6:s] = m[s:s + 6]
                        m[s:s + 6] = a
                        s -= 6
                        p.fs = s
                        if m[s + 1] > 124:
                            p._rescale()
                    self._next_context()
                    return
                hi += m[s + 1]
            p.hbf = HB2FLAG[m[p.fs]]
            self._enc(hi, summ - hi, summ)
            st = w[(mc >> 2) + 1]
            masked = {m[st + 6 * k] for k in range(ns)}
            nm = ns
        else:
            f1, sym1 = m[mc + 3], m[mc + 2]
            p.hbf = HB2FLAG[m[p.fs]]
            idx = ((f1 - 1) << 6) + p.ps + NS2BS[h[w[(mc >> 2) + 2] >> 1] - 1] + p.hbf + 2 * HB2FLAG[sym1] \
                + ((p.rl >> 26) & 32)
            prob = p.binsumm[idx]
            if sym1 == sym:
                self._bit(prob, 1 << 14, 0)
                p.binsumm[idx] = prob + 128 - ((prob + 32) >> 7)
                p.fs = mc + 2
                if f1 < 128:
                    m[p.fs + 1] = f1 + 1
                p.ps = 1
                p.rl += 1
                self._next_context()
                return
            self._bit(prob, 1 << 14, 1)
            prob -= (prob + 32) >> 7
            p.binsumm[idx] = prob
            p.ie = EXP_ESCAPE[prob >> 10]
            masked = {sym1}
            p.ps = 0
            nm = 1
        while True:
            while True:
                p.of += 1
                suf = w[(p.mc >> 2) + 2]
                if not suf:
                    raise AssertionError("symbol not encodable")
                p.mc = suf
                cn = h[p.mc >> 1]
                if cn != nm:
                    break
            mc = p.mc
            st = w[(mc >> 2) + 1]
            states = [st + 6 * k for k in range(cn)]
            unm = [s for s in states if m[s] not in masked]
            hicnt = sum(m[s + 1] for s in unm)
            nonm = cn - nm
            if cn != 256:
                si = (NS2I[nonm - 1] << 4) + (nonm < ((h[w[(mc >> 2) + 2] >> 1] - cn) & 0xFFFFFFFF)) \
                    + 2 * (h[(mc >> 1) + 1] < 11 * cn) + 4 * (nm > nonm) + p.hbf
                r = p.see_summ[si] >> p.see_shift[si]
                p.see_summ[si] = (p.see_summ[si] - r) & 0xFFFF
                escf = r if r else 1
            else:
                si = 400
                escf = 1
            fsum = escf + hicnt
            hit = next((s for s in unm if m[s] == sym), None)
            if hit is not None:
                acc = 0
                for s in unm:
                    if s == hit:
                        break
                    acc += m[s + 1]
                self._enc(acc, m[hit + 1], fsum)
                sh = p.see_shift[si]
                if sh < 7:
                    c2 = p.see_count[si] - 1
                    if c2 == 0:
                        p.see_summ[si] = (p.see_summ[si] << 1) & 0xFFFF
                        c2 = (3 << sh) & 0xFF
                        p.see_shift[si] = sh + 1
                    p.see_count[si] = c2
                p.fs = hit
                h[(mc >> 1) + 1] = (h[(mc >> 1) + 1] + 4) & 0xFFFF
                m[hit + 1] += 4
                if m[hit + 1] > 124:
                    p._rescale()
                p.rl = p.irl
                p._update_model()
                return
            self._enc(hicnt, fsum - hicnt, fsum)
            p.see_summ[si] = (p.see_summ[si] + fsum) & 0xFFFF
            masked |= {m[s] for s in unm}
            nm = cn
