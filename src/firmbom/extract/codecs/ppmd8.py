"""PPMd variant I (PPMd8) decoder in pure Python: the model behind zip compression method 98.

Layout and algorithm: Dmitry Shkarin's PPMd var.I (2002) as written down in the public-domain sources of 7-Zip's
``Ppmd8.c`` / ``Ppmd8Dec.c`` (https://www.7-zip.org/sdk.html); this is an independent port, not a translation of any
GPL code. Contexts (12 bytes) and states (6 bytes) live in one bytearray, allocated by the same unit sub-allocator as
the reference, so the model restarts or cuts off at the byte the compressor did. The two restore methods that 7-Zip
and WinZip write are supported: 0 restart and 1 cut-off; method 2 (freeze) is refused (``PpmdUnsupported``).

Stream: a zip method-98 member starts with a 16-bit little-endian word (order - 1 in bits 0-3, memory MB - 1 in bits
4-11, restore method in bits 12-15) followed by the carry-less range coder's bytes (4-byte code, big endian).

Bounded: model memory is capped (``MAX_MODEL_MEMORY``), output is produced only up to the count asked for, and any
inconsistency raises ``PpmdError`` (never anything else).
"""

from __future__ import annotations

import sys
from bisect import bisect_right
from itertools import accumulate, compress, islice

MAX_MODEL_MEMORY = 64 << 20
MAX_FREQ = 124
UNIT = 12
M32 = 0xFFFFFFFF
TOP = 1 << 24
BOT = 1 << 15
BIN_SCALE = 1 << 14
EMPTY = 0xFFFFFFFF
NUM_INDEXES = 38
DUMMY = 24 * 32  # index of the dummy SEE context


class PpmdError(ValueError):
    pass


class PpmdUnsupported(PpmdError):
    pass


class PpmdTooBig(PpmdError):
    pass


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
    ns2i = list(range(5))
    m, k = 5, 1
    for _ in range(5, 260):
        ns2i.append(m)
        k -= 1
        if k == 0:
            m += 1
            k = m - 4
    return i2u, u2i, ns2bs, ns2i


I2U, U2I, NS2BS, NS2I = _tables()
EXP_ESCAPE = (25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2)
INIT_BIN_ESC = (0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051)


def _initial_tables():
    binsumm = [0] * (25 * 64)
    i = 0
    for m in range(25):
        while NS2I[i] == m:
            i += 1
        for k in range(8):
            val = BIN_SCALE - INIT_BIN_ESC[k] // (i + 1)
            for r in range(0, 64, 8):
                binsumm[m * 64 + k + r] = val
    summ = [0] * (DUMMY + 1)
    i = 0
    for m in range(24):
        while NS2I[i + 3] == m + 3:
            i += 1
        for k in range(32):
            summ[m * 32 + k] = (2 * i + 5) << 3
    return binsumm, summ


_BIN_INIT, _SEE_SUMM_INIT = _initial_tables()
_SEE_SHIFT_INIT = [3] * DUMMY + [7]
_SEE_COUNT_INIT = [7] * DUMMY + [64]
_STATES_INIT = bytes(b for i in range(256) for b in (i, 1, 0, 0, 0, 0))


class Ppmd8:
    def __init__(self, order: int, mem_size: int, restore: int, cap: int = MAX_MODEL_MEMORY) -> None:
        if sys.byteorder != "little":
            raise PpmdError("big-endian hosts are not supported")
        if not 2 <= order <= 16:
            raise PpmdError("PPMd order out of range")
        if restore not in (0, 1):
            raise PpmdUnsupported(f"PPMd restore method {restore} is not supported")
        if mem_size < (1 << 11) or mem_size > 0xFFFFFFFF - 36:
            raise PpmdError("PPMd memory size out of range")
        if mem_size > cap:
            raise PpmdTooBig(f"PPMd model memory {mem_size >> 20} MiB exceeds the {cap >> 20} MiB limit")
        self.max_order = order
        self.restore = restore
        self.size = mem_size
        self.align = (4 - mem_size) & 3
        self.mem = bytearray(self.align + mem_size + UNIT)
        self.m = self.mem
        self.h = memoryview(self.mem).cast("H")
        self.w = memoryview(self.mem).cast("I")
        self.free = [0] * NUM_INDEXES
        self.stamps = [0] * NUM_INDEXES
        self.binsumm = list(_BIN_INIT)
        self.see_summ = list(_SEE_SUMM_INIT)
        self.see_shift = list(_SEE_SHIFT_INIT)
        self.see_count = list(_SEE_COUNT_INIT)
        self.buf = b""
        self.pos = 0
        self.low = self.rng = self.code = 0
        self.init_esc = 0
        self.glue_count = 0
        self.restart_model()

    # ------------------------------------------------------------------------------ small accessors
    def succ(self, s: int) -> int:
        h = self.h
        return h[(s + 2) >> 1] | (h[(s + 4) >> 1] << 16)

    def set_succ(self, s: int, v: int) -> None:
        h = self.h
        h[(s + 2) >> 1] = v & 0xFFFF
        h[(s + 4) >> 1] = (v >> 16) & 0xFFFF

    def stats(self, c: int) -> int:
        return self.w[(c + 4) >> 2]

    def suffix(self, c: int) -> int:
        return self.w[(c + 8) >> 2]

    def summ_freq(self, c: int) -> int:
        return self.h[(c + 2) >> 1]

    def set_summ(self, c: int, v: int) -> None:
        self.h[(c + 2) >> 1] = v & 0xFFFF

    def find_state(self, c: int, sym: int) -> int:
        """Address of the state of context ``c`` (more than one symbol) that holds ``sym``."""
        st = self.w[(c + 4) >> 2]
        try:
            return st + 6 * self.m[st:st + 6 * (self.m[c] + 1):6].index(sym)
        except ValueError:
            raise PpmdError("PPMd model is inconsistent") from None

    def copy_units(self, dst: int, src: int, nu: int) -> None:
        n = nu * UNIT
        self.m[dst:dst + n] = self.m[src:src + n]

    def copy_state(self, dst: int, src: int) -> None:
        self.m[dst:dst + 6] = self.m[src:src + 6]

    def swap_states(self, a: int, b: int) -> None:
        m = self.m
        t = m[a:a + 6]
        m[a:a + 6] = m[b:b + 6]
        m[b:b + 6] = t

    def to_one_state(self, c: int, stats: int, freq: int) -> None:
        """Turn context ``c`` into a binary context holding the first state of ``stats``."""
        m = self.m
        m[c + 2] = m[stats]
        m[c + 3] = freq & 0xFF
        m[c + 4:c + 8] = m[stats + 2:stats + 6]

    # --------------------------------------------------------------------------------- sub-allocator
    def insert_node(self, node: int, indx: int) -> None:
        w = self.w
        q = node >> 2
        w[q] = EMPTY
        w[q + 1] = self.free[indx]
        w[q + 2] = I2U[indx]
        self.free[indx] = node
        self.stamps[indx] += 1

    def remove_node(self, indx: int) -> int:
        node = self.free[indx]
        self.free[indx] = self.w[(node >> 2) + 1]
        self.stamps[indx] -= 1
        return node

    def split_block(self, ptr: int, old: int, new: int) -> None:
        nu = I2U[old] - I2U[new]
        ptr += I2U[new] * UNIT
        i = U2I[nu - 1]
        if I2U[i] != nu:
            i -= 1
            k = I2U[i]
            self.insert_node(ptr + k * UNIT, nu - k - 1)
        self.insert_node(ptr, i)

    def glue_free_blocks(self) -> None:
        w, free = self.w, self.free
        self.glue_count = 1 << 13
        self.stamps = [0] * NUM_INDEXES
        if self.lo != self.hi:
            w[self.lo >> 2] = 0
        head = 0
        prev = -1  # -1: the list head, else the node whose Next field is the link to set
        for i in range(NUM_INDEXES):
            nxt = free[i]
            free[i] = 0
            while nxt:
                node = nxt
                q = node >> 2
                nu = w[q + 2]
                if prev < 0:
                    head = node
                else:
                    w[(prev >> 2) + 1] = node
                nxt = w[q + 1]
                if nu:
                    prev = node
                    while True:
                        n2 = (node + nu * UNIT) >> 2
                        if w[n2] != EMPTY:
                            break
                        nu += w[n2 + 2]
                        w[n2 + 2] = 0
                        w[q + 2] = nu
        if prev < 0:
            head = 0
        else:
            w[(prev >> 2) + 1] = 0
        n = head
        while n:
            node = n
            q = node >> 2
            nu = w[q + 2]
            n = w[q + 1]
            if nu == 0:
                continue
            while nu > 128:
                self.insert_node(node, NUM_INDEXES - 1)
                nu -= 128
                node += 128 * UNIT
            i = U2I[nu - 1]
            if I2U[i] != nu:
                i -= 1
                k = I2U[i]
                self.insert_node(node + k * UNIT, nu - k - 1)
            self.insert_node(node, i)

    def alloc_units_rare(self, indx: int) -> int | None:
        if self.glue_count == 0:
            self.glue_free_blocks()
            if self.free[indx]:
                return self.remove_node(indx)
        i = indx
        while True:
            i += 1
            if i == NUM_INDEXES:
                nbytes = I2U[indx] * UNIT
                us = self.us
                self.glue_count -= 1
                if us - self.text > nbytes:
                    self.us = us - nbytes
                    return self.us
                return None
            if self.free[i]:
                break
        block = self.remove_node(i)
        self.split_block(block, i, indx)
        return block

    def alloc_units(self, indx: int) -> int | None:
        if self.free[indx]:
            return self.remove_node(indx)
        nbytes = I2U[indx] * UNIT
        lo = self.lo
        if self.hi - lo >= nbytes:
            self.lo = lo + nbytes
            return lo
        return self.alloc_units_rare(indx)

    def shrink_units(self, old: int, old_nu: int, new_nu: int) -> int:
        i0, i1 = U2I[old_nu - 1], U2I[new_nu - 1]
        if i0 == i1:
            return old
        if self.free[i1]:
            ptr = self.remove_node(i1)
            self.copy_units(ptr, old, new_nu)
            self.insert_node(old, i0)
            return ptr
        self.split_block(old, i0, i1)
        return old

    def free_units(self, ptr: int, nu: int) -> None:
        self.insert_node(ptr, U2I[nu - 1])

    def special_free_unit(self, ptr: int) -> None:
        if ptr != self.us:
            self.insert_node(ptr, 0)
        else:
            self.us += UNIT

    def expand_text_area(self) -> None:
        w, free = self.w, self.free
        count = [0] * NUM_INDEXES
        if self.lo != self.hi:
            w[self.lo >> 2] = 0
        node = self.us
        while w[node >> 2] == EMPTY:
            nu = w[(node >> 2) + 2]
            w[node >> 2] = 0
            count[U2I[nu - 1]] += 1
            node += nu * UNIT
        self.us = node
        for i in range(NUM_INDEXES):
            cnt = count[i]
            if not cnt:
                continue
            prev = -1
            n = free[i]
            self.stamps[i] -= cnt
            while True:
                node = n
                n = w[(node >> 2) + 1]
                if w[node >> 2] != 0:
                    prev = node
                    continue
                if prev < 0:
                    free[i] = n
                else:
                    w[(prev >> 2) + 1] = n
                cnt -= 1
                if cnt == 0:
                    break

    # ------------------------------------------------------------------------------------ the model
    def restart_model(self) -> None:
        m, h, w = self.m, self.h, self.w
        self.free = [0] * NUM_INDEXES
        self.stamps = [0] * NUM_INDEXES
        self.text = self.align
        hi = self.text + self.size
        self.lo = self.us = hi - self.size // 8 // UNIT * 7 * UNIT
        self.glue_count = 0
        self.order_fall = self.max_order
        self.run_len = self.init_rl = -(min(self.max_order, 12)) - 1
        self.prev_success = 0
        hi -= UNIT
        self.hi = hi
        s = self.lo
        self.lo += 128 * UNIT
        self.min_ctx = self.max_ctx = hi
        self.found = s
        m[hi] = 255
        m[hi + 1] = 0
        h[(hi + 2) >> 1] = 257
        w[(hi + 4) >> 2] = s
        w[(hi + 8) >> 2] = 0
        m[s:s + 1536] = _STATES_INIT
        self.binsumm[:] = _BIN_INIT
        self.see_summ[:] = _SEE_SUMM_INIT
        self.see_shift[:] = _SEE_SHIFT_INIT
        self.see_count[:] = _SEE_COUNT_INIT

    def refresh(self, ctx: int, old_nu: int, scale: int) -> None:
        m = self.m
        i = m[ctx]
        s = self.shrink_units(self.stats(ctx), old_nu, (i + 2) >> 1)
        self.w[(ctx + 4) >> 2] = s
        scale |= 1 if self.summ_freq(ctx) >= (1 << 15) else 0
        flags = m[s] >= 0x40
        freq = m[s + 1]
        esc = (self.summ_freq(ctx) - freq) & M32
        freq = (freq + scale) >> scale
        total = freq
        m[s + 1] = freq & 0xFF
        for _ in range(i):
            s += 6
            freq = m[s + 1]
            esc = (esc - freq) & M32
            freq = (freq + scale) >> scale
            total += freq
            m[s + 1] = freq & 0xFF
            flags = flags or m[s] >= 0x40
        self.set_summ(ctx, total + ((esc + scale) >> scale))
        m[ctx + 1] = ((m[ctx + 1] & (16 + 4 * scale)) + (8 if flags else 0)) & 0xFF

    def cut_off(self, ctx: int, order: int) -> int:
        m = self.m
        ns = m[ctx]
        if ns == 0:
            s = ctx + 2
            successor = self.succ(s)
            if successor >= self.us:
                successor = self.cut_off(successor, order + 1) if order < self.max_order else 0
                self.set_succ(s, successor)
                if successor or order <= 9:
                    return ctx
            self.special_free_unit(ctx)
            return 0
        nu = (ns + 2) >> 1
        indx = U2I[nu - 1]
        stats = self.stats(ctx)
        if 0 <= stats - self.us <= (1 << 14) and stats <= self.free[indx]:
            ptr = self.remove_node(indx)
            self.w[(ctx + 4) >> 2] = ptr
            self.copy_units(ptr, stats, nu)
            if stats != self.us:
                self.insert_node(stats, indx)
            else:
                self.us += I2U[indx] * UNIT
            stats = ptr
        n = ns
        s = stats + ns * 6
        while True:
            successor = self.succ(s)
            if successor < self.us:
                s2 = stats + n * 6
                n -= 1
                if order:
                    if s != s2:
                        self.copy_state(s, s2)
                else:
                    self.swap_states(s, s2)
                    self.set_succ(s2, 0)
            elif order < self.max_order:
                self.set_succ(s, self.cut_off(successor, order + 1))
            else:
                self.set_succ(s, 0)
            s -= 6
            if s < stats:
                break
        if n != m[ctx] and order:
            if n < 0:
                self.free_units(stats, nu)
                self.special_free_unit(ctx)
                return 0
            m[ctx] = n
            if n == 0:
                m[ctx + 1] = ((m[ctx + 1] & 16) + (8 if m[stats] >= 0x40 else 0)) & 0xFF
                self.to_one_state(ctx, stats, (m[stats + 1] + 11) >> 3)
                self.free_units(stats, nu)
            else:
                self.refresh(ctx, nu, 1 if self.summ_freq(ctx) > 16 * n else 0)
        return ctx

    def used_memory(self) -> int:
        v = sum(self.stamps[i] * I2U[i] for i in range(NUM_INDEXES))
        return (self.size - (self.hi - self.lo) - (self.us - self.text) - v * UNIT) & M32

    def restore_model(self, ctx_error: int) -> None:
        m = self.m
        self.text = self.align
        c = self.max_ctx
        while c != ctx_error:
            m[c] = (m[c] - 1) & 0xFF
            if m[c] == 0:
                s = self.stats(c)
                m[c + 1] = ((m[c + 1] & 16) + (8 if m[s] >= 0x40 else 0)) & 0xFF
                self.to_one_state(c, s, (m[s + 1] + 11) >> 3)
                self.special_free_unit(s)
            else:
                self.refresh(c, (m[c] + 3) >> 1, 0)
            c = self.suffix(c)
        while c != self.min_ctx:
            if m[c] == 0:
                m[c + 3] = (m[c + 3] + 1) >> 1
            else:
                sf = (self.summ_freq(c) + 4) & 0xFFFF
                self.set_summ(c, sf)
                if sf > 128 + 4 * m[c]:
                    self.refresh(c, (m[c] + 2) >> 1, 1)
            c = self.suffix(c)
        if self.restore == 0 or self.used_memory() < (self.size >> 1):
            self.restart_model()
        else:
            while self.suffix(self.max_ctx):
                self.max_ctx = self.suffix(self.max_ctx)
            while True:
                self.cut_off(self.max_ctx, 0)
                self.expand_text_area()
                if self.used_memory() <= 3 * (self.size >> 2):
                    break
            self.glue_count = 0
            self.order_fall = self.max_order
        self.min_ctx = self.max_ctx

    def create_successors(self, skip: bool, s1: int | None, c: int) -> int | None:
        m = self.m
        found = self.found
        up_branch = self.succ(found)
        ps = [] if skip else [found]
        while self.suffix(c):
            c = self.suffix(c)
            if s1 is not None:
                s, s1 = s1, None
            elif m[c] != 0:
                s = self.find_state(c, m[found])
                if m[s + 1] < MAX_FREQ - 9:
                    m[s + 1] += 1
                    self.set_summ(c, self.summ_freq(c) + 1)
            else:
                s = c + 2
                if m[self.suffix(c)] == 0 and m[s + 1] < 24:
                    m[s + 1] += 1
            successor = self.succ(s)
            if successor != up_branch:
                c = successor
                if not ps:
                    return c
                break
            ps.append(s)
        new_sym = m[up_branch]
        up_branch += 1
        flags = (16 if m[found] >= 0x40 else 0) + (8 if new_sym >= 0x40 else 0)
        if m[c] == 0:
            new_freq = m[c + 3]
        else:
            s = self.find_state(c, new_sym)
            cf = m[s + 1] - 1
            s0 = self.summ_freq(c) - m[c] - cf
            new_freq = (1 + (1 if 5 * cf > s0 else 0)) if 2 * cf <= s0 else 1 + (cf + 2 * s0 - 3) // s0
        w = self.w
        while True:
            if self.hi != self.lo:
                self.hi -= UNIT
                c1 = self.hi
            elif self.free[0]:
                c1 = self.remove_node(0)
            else:
                c1 = self.alloc_units_rare(0)
                if c1 is None:
                    return None
            m[c1 + 1] = flags
            m[c1] = 0
            m[c1 + 2] = new_sym
            m[c1 + 3] = new_freq & 0xFF
            w[(c1 + 4) >> 2] = up_branch
            w[(c1 + 8) >> 2] = c
            self.set_succ(ps.pop(), c1)
            c = c1
            if not ps:
                return c

    def reduce_order(self, s1: int | None, c: int) -> int | None:
        m = self.m
        found = self.found
        c1 = c
        up_branch = self.text
        self.set_succ(found, up_branch)
        self.order_fall += 1
        s = 0
        while True:
            if s1 is not None:
                c = self.suffix(c)
                s, s1 = s1, None
            else:
                if not self.suffix(c):
                    return c
                c = self.suffix(c)
                if m[c]:
                    s = self.find_state(c, m[found])
                    if m[s + 1] < MAX_FREQ - 9:
                        m[s + 1] += 2
                        self.set_summ(c, self.summ_freq(c) + 2)
                else:
                    s = c + 2
                    if m[s + 1] < 32:
                        m[s + 1] += 1
            if self.succ(s):
                break
            self.set_succ(s, up_branch)
            self.order_fall += 1
        if self.succ(s) <= up_branch:
            self.found = s
            successor = self.create_successors(False, None, c)
            self.set_succ(s, successor or 0)
            self.found = found
        successor = self.succ(s)
        if self.order_fall == 1 and c1 == self.max_ctx:
            self.set_succ(found, successor)
            self.text -= 1
        return successor or None

    def _suffix_update(self) -> int | None:
        """The first step of update_model: bump the found symbol in the suffix context; returns that state."""
        m = self.m
        found = self.found
        if m[found + 1] >= MAX_FREQ // 4 or not self.suffix(self.min_ctx):
            return None
        c = self.suffix(self.min_ctx)
        if m[c] == 0:
            s = c + 2
            if m[s + 1] < 32:
                m[s + 1] += 1
            return s
        s = self.find_state(c, m[found])
        if s != self.stats(c) and m[s + 1] >= m[s - 5]:
            self.swap_states(s, s - 6)
            s -= 6
        if m[s + 1] < MAX_FREQ - 9:
            m[s + 1] += 2
            self.set_summ(c, self.summ_freq(c) + 2)
        return s

    def update_model(self) -> None:
        m = self.m
        found = self.found
        min_succ = self.succ(found)
        f_freq = m[found + 1]
        f_sym = m[found]
        s = self._suffix_update()
        c = self.max_ctx
        if self.order_fall == 0 and min_succ:
            cs = self.create_successors(True, s, self.min_ctx)
            if cs is None:
                self.set_succ(found, 0)
                self.restore_model(c)
                return
            self.set_succ(found, cs)
            self.min_ctx = self.max_ctx = cs
            return
        m[self.text] = f_sym
        self.text += 1
        if self.text >= self.us:
            self.restore_model(c)
            return
        max_succ = self.text
        if not min_succ:
            cs = self.reduce_order(s, self.min_ctx)
            if cs is None:
                self.restore_model(c)
                return
            min_succ = cs
        elif min_succ < self.us:
            cs = self.create_successors(False, s, self.min_ctx)
            if cs is None:
                self.restore_model(c)
                return
            min_succ = cs
        self.order_fall = (self.order_fall - 1) & M32
        if self.order_fall == 0:
            max_succ = min_succ
            self.text -= 1 if self.max_ctx != self.min_ctx else 0
        flag = 8 if f_sym >= 0x40 else 0
        ns = m[self.min_ctx]
        s0 = (self.summ_freq(self.min_ctx) - ns - f_freq) & M32
        w = self.w
        while c != self.min_ctx:
            ns1 = m[c]
            if ns1:
                if ns1 & 1:
                    old_nu = (ns1 + 1) >> 1
                    i = U2I[old_nu - 1]
                    if i != U2I[old_nu]:
                        ptr = self.alloc_units(i + 1)
                        if ptr is None:
                            self.restore_model(c)
                            return
                        old_ptr = self.stats(c)
                        self.copy_units(ptr, old_ptr, old_nu)
                        self.insert_node(old_ptr, i)
                        w[(c + 4) >> 2] = ptr
                total = self.summ_freq(c) + (1 if 3 * ns1 + 1 < ns else 0)
            else:
                st = self.alloc_units(0)
                if st is None:
                    self.restore_model(c)
                    return
                freq = m[c + 3]
                m[st] = m[c + 2]
                m[st + 2:st + 6] = m[c + 4:c + 8]
                w[(c + 4) >> 2] = st
                freq = freq << 1 if freq < MAX_FREQ // 4 - 1 else MAX_FREQ - 4
                m[st + 1] = freq
                total = freq + self.init_esc + (1 if ns > 2 else 0)
            st = self.stats(c) + (ns1 + 1) * 6
            cf = (2 * (total + 6) * f_freq) & M32
            sf = (s0 + total) & M32
            m[st] = f_sym
            m[c] = ns1 + 1
            self.set_succ(st, max_succ)
            m[c + 1] |= flag
            if cf < (6 * sf) & M32:
                cf = 1 + (cf > sf) + (cf >= 4 * sf)
                total += 4
            else:
                cf = 4 + (cf > 9 * sf) + (cf > 12 * sf) + (cf > 15 * sf)
                total += cf
            self.set_summ(c, total)
            m[st + 1] = cf
            c = self.suffix(c)
        self.max_ctx = self.min_ctx = min_succ

    def rescale(self) -> None:
        m = self.m
        mc = self.min_ctx
        stats = self.stats(mc)
        s = self.found
        if s != stats:
            tmp = bytes(m[s:s + 6])
            m[stats + 6:s + 6] = m[stats:s]
            m[stats:stats + 6] = tmp
            s = stats
        total = m[s + 1]
        esc = (self.summ_freq(mc) - total) & M32
        adder = 1 if self.order_fall != 0 else 0
        total = (total + 4 + adder) >> 1
        i = m[mc]
        m[s + 1] = total & 0xFF
        while i:
            i -= 1
            s += 6
            freq = m[s + 1]
            esc = (esc - freq) & M32
            freq = (freq + adder) >> 1
            total += freq
            m[s + 1] = freq
            if freq > m[s - 5]:
                tmp = bytes(m[s:s + 6])
                s1 = s
                while True:
                    self.copy_state(s1, s1 - 6)
                    s1 -= 6
                    if s1 == stats or freq <= m[s1 - 5]:
                        break
                m[s1:s1 + 6] = tmp
        if m[s + 1] == 0:
            n = 0
            while True:
                n += 1
                s -= 6
                if m[s + 1] != 0:
                    break
            esc += n
            num_stats = m[mc]
            new_stats = num_stats - n
            m[mc] = new_stats
            n0 = (num_stats + 2) >> 1
            if new_stats == 0:
                freq = (2 * m[stats + 1] + esc - 1) // esc
                freq = min(freq, MAX_FREQ // 3)
                m[mc + 1] = ((m[mc + 1] & 16) + (8 if m[stats] >= 0x40 else 0)) & 0xFF
                s = mc + 2
                self.copy_state(s, stats)
                m[s + 1] = freq
                self.found = s
                self.insert_node(stats, U2I[n0 - 1])
                return
            n1 = (new_stats + 2) >> 1
            if n0 != n1:
                self.w[(mc + 4) >> 2] = self.shrink_units(stats, n0, n1)
        self.set_summ(mc, total + esc - (esc >> 1))
        m[mc + 1] |= 4
        self.found = self.stats(mc)

    def make_esc_freq(self, num_masked: int) -> tuple[int, int]:
        m = self.m
        mc = self.min_ctx
        n = m[mc]
        if n == 0xFF:
            return DUMMY, 1
        idx = ((NS2I[n + 2] - 3) * 32 + (1 if self.summ_freq(mc) > 11 * (n + 1) else 0)
               + 2 * (1 if 2 * n < m[self.suffix(mc)] + num_masked else 0) + m[mc + 1])
        summ = self.see_summ[idx]
        r = summ >> self.see_shift[idx]
        self.see_summ[idx] = (summ - r) & 0xFFFF
        return idx, r + (1 if r == 0 else 0)

    def next_context(self) -> None:
        c = self.succ(self.found)
        if self.order_fall == 0 and c >= self.us:
            self.max_ctx = self.min_ctx = c
        else:
            self.update_model()

    def update1(self) -> None:
        m = self.m
        s = self.found
        freq = m[s + 1] + 4
        self.set_summ(self.min_ctx, self.summ_freq(self.min_ctx) + 4)
        m[s + 1] = freq & 0xFF
        if freq > m[s - 5]:
            self.swap_states(s, s - 6)
            self.found = s - 6
            if freq > MAX_FREQ:
                self.rescale()
        self.next_context()

    def update1_0(self) -> None:
        m = self.m
        s = self.found
        mc = self.min_ctx
        freq = m[s + 1]
        summ = self.summ_freq(mc)
        self.prev_success = 1 if 2 * freq >= summ else 0
        self.run_len += self.prev_success
        self.set_summ(mc, summ + 4)
        freq += 4
        m[s + 1] = freq & 0xFF
        if freq > MAX_FREQ:
            self.rescale()
        self.next_context()

    def update2(self) -> None:
        m = self.m
        s = self.found
        freq = m[s + 1] + 4
        self.run_len = self.init_rl
        self.set_summ(self.min_ctx, self.summ_freq(self.min_ctx) + 4)
        m[s + 1] = freq & 0xFF
        if freq > MAX_FREQ:
            self.rescale()
        self.update_model()

    # ---------------------------------------------------------------------------------- range coder
    def init_rc(self, buf: bytes, pos: int = 0) -> None:
        self.buf = bytes(buf)
        if pos + 4 > len(self.buf):
            raise PpmdError("PPMd stream is too short")
        self.code = int.from_bytes(self.buf[pos:pos + 4], "big")
        self.pos = pos + 4
        self.low = 0
        self.rng = M32
        if self.code == M32:
            raise PpmdError("bad PPMd range-coder start")

    def _norm(self) -> None:
        buf, n = self.buf, len(self.buf)
        low, rng, code, pos = self.low, self.rng, self.code, self.pos
        while (low ^ ((low + rng) & M32)) < TOP or (rng < BOT and (rng := (-low) & (BOT - 1)) is not None):
            if pos > n + 8:
                raise PpmdError("PPMd stream ended early")
            code = ((code << 8) | (buf[pos] if pos < n else 0)) & M32
            pos += 1
            rng = (rng << 8) & M32
            low = (low << 8) & M32
        self.low, self.rng, self.code, self.pos = low, rng, code, pos

    def _decode(self, start: int, size: int) -> None:
        start = (start * self.rng) & M32
        self.low = (self.low + start) & M32
        self.code = (self.code - start) & M32
        self.rng = (self.rng * size) & M32

    def _decode_norm(self, start: int, size: int) -> None:
        """``_decode`` followed by ``_norm`` in one call (the common case: most steps shift nothing)."""
        rng = self.rng
        start = (start * rng) & M32
        low = (self.low + start) & M32
        code = (self.code - start) & M32
        rng = (rng * size) & M32
        if (low ^ ((low + rng) & M32)) >= TOP and rng >= BOT:
            self.low, self.code, self.rng = low, code, rng
            return
        self.low, self.code, self.rng = low, code, rng
        self._norm()

    def _threshold(self, total: int) -> int:
        total = min(total, self.rng)
        if total <= 0:
            raise PpmdError("PPMd range error")
        self.rng //= total
        if self.rng == 0:
            raise PpmdError("PPMd range error")
        return self.code // self.rng, total

    # ------------------------------------------------------------------------------------- decoding
    def decode_symbol(self) -> int:
        """The next byte, -1 at the end-of-data code; PpmdError on a data error."""
        m = self.m
        mc = self.min_ctx
        mask = None
        if m[mc] != 0:
            s = self.w[(mc + 4) >> 2]
            count, summ = self._threshold(self.h[(mc + 2) >> 1])
            hi_cnt = count
            count -= m[s + 1]
            if count < 0:
                self._decode_norm(0, m[s + 1])
                self.found = s
                sym = m[s]
                self.update1_0()
                return sym
            self.prev_success = 0
            n = m[mc]
            if n:
                # cumulative frequencies of the states after the first (C-speed prefix sums, bisected)
                cum = list(accumulate(m[s + 7:s + 2 + 6 * n:6], initial=m[s + 1]))
                i = bisect_right(cum, hi_cnt, 1)
                if i <= n:
                    s += 6 * i
                    self._decode_norm(cum[i - 1], cum[i] - cum[i - 1])
                    self.found = s
                    sym = m[s]
                    self.update1()
                    return sym
                hi_cnt = cum[n]
            if hi_cnt >= summ:
                raise PpmdError("PPMd data error")
            self._decode(hi_cnt, summ - hi_cnt)
            base = self.stats(mc)
            mask = bytearray(b"\x01" * 256)
            for sym in m[base:base + 6 * m[mc] + 1:6]:
                mask[sym] = 0
        else:
            sym = self._decode_binary()
            if sym >= 0:
                return sym
            mask = bytearray(b"\x01" * 256)
            mask[m[mc + 2]] = 0
        return self._decode_escaped(mask)

    def _decode_binary(self) -> int:
        m = self.m
        mc = self.min_ctx
        s = mc + 2
        col = (self.prev_success + ((self.run_len >> 26) & 0x20) + NS2BS[m[self.suffix(mc)]] + m[mc + 1])
        idx = NS2I[m[s + 1] - 1] * 64 + col
        pr = self.binsumm[idx]
        size0 = (self.rng >> 14) * pr
        pr = pr - ((pr + (1 << 5)) >> 7)
        if self.code < size0:
            self.binsumm[idx] = pr + (1 << 7)
            self.rng = size0
            self._norm()
            freq = m[s + 1]
            c = self.succ(s)
            sym = m[s]
            self.found = s
            self.prev_success = 1
            self.run_len += 1
            m[s + 1] = freq + (1 if freq < 196 else 0)
            if self.order_fall == 0 and c >= self.us:
                self.max_ctx = self.min_ctx = c
            else:
                self.update_model()
            return sym
        self.binsumm[idx] = pr
        self.init_esc = EXP_ESCAPE[pr >> 10]
        self.low = (self.low + size0) & M32
        self.code = (self.code - size0) & M32
        self.rng = ((self.rng & ~(BIN_SCALE - 1)) - size0) & M32
        self.prev_success = 0
        return -1

    def _decode_escaped(self, mask: bytearray) -> int:
        m = self.m
        while True:
            self._norm()
            mc = self.min_ctx
            num_masked = m[mc]
            while True:
                self.order_fall += 1
                if not self.suffix(mc):
                    return -1
                mc = self.suffix(mc)
                if m[mc] != num_masked:
                    break
            base = self.stats(mc)
            n = m[mc] + 1
            syms = m[base:base + 6 * n:6]
            masked = list(compress(m[base + 1:base + 6 * n:6], map(mask.__getitem__, syms)))  # the unmasked states' frequencies
            hi_cnt = sum(masked)
            self.min_ctx = mc
            see, freq_sum = self.make_esc_freq(num_masked)
            freq_sum += hi_cnt
            count, total = self._threshold(freq_sum)
            if count < hi_cnt:
                cum = list(accumulate(masked))
                j = bisect_right(cum, count)  # index among the unmasked states
                s = base + 6 * next(islice(compress(range(n), map(mask.__getitem__, syms)), j, None))
                self._decode_norm(cum[j] - m[s + 1], m[s + 1])
                if self.see_shift[see] < 7:
                    self.see_count[see] -= 1
                    if self.see_count[see] == 0:
                        self.see_summ[see] = (self.see_summ[see] << 1) & 0xFFFF
                        self.see_count[see] = (3 << self.see_shift[see]) & 0xFF
                        self.see_shift[see] += 1
                self.found = s
                sym = m[s]
                self.update2()
                return sym
            if count >= total:
                raise PpmdError("PPMd data error")
            self._decode(hi_cnt, total - hi_cnt)
            self.see_summ[see] = (self.see_summ[see] + freq_sum) & 0xFFFF
            for sy in syms:
                mask[sy] = 0


def decode_zip(data: bytes, size: int, tick=None, cap: int = MAX_MODEL_MEMORY) -> bytes:
    """Decode a zip method-98 member (the 2-byte parameter word, then the range-coded stream) to ``size`` bytes."""
    if len(data) < 6:
        raise PpmdError("PPMd member is too short")
    word = data[0] | (data[1] << 8)
    order = (word & 0xF) + 1
    mem = (((word >> 4) & 0xFF) + 1) << 20
    restore = word >> 12
    p = Ppmd8(order, mem, restore, cap=cap)
    p.init_rc(data, 2)
    out = bytearray()
    try:
        while len(out) < size:
            sym = p.decode_symbol()
            if sym < 0:
                raise PpmdError("PPMd stream ended before the member's size")
            out.append(sym)
            if tick is not None and not len(out) & 0xFFF:
                tick()
    except (IndexError, ValueError, ZeroDivisionError, OverflowError) as e:
        if isinstance(e, PpmdError):
            raise
        raise PpmdError(f"PPMd model inconsistent: {e}") from e
    return bytes(out)
