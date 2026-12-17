"""ZPAQ level 1 / 2 block decoder: the ZPAQL virtual machine, the nine model components, the arithmetic decoder and the
post-processor (Matt Mahoney's ZPAQ standard, http://mattmahoney.net/dc/zpaq.html; the public-domain reference
implementation ``libzpaq`` at https://github.com/zpaq/zpaq was read for the exact arithmetic).

A block is ``zPQ`` + level (1 or 2) + type 1 + a header (sizes ``hh hm ph pm``, the component list, the ZPAQL context
program ``HCOMP``) followed by segments. Each segment decodes to bytes that go through an optional ``PCOMP`` program
(the first decoded bytes of a block's first segment say whether there is one). ``decode_segment`` decodes one segment
and returns the position after the 4 end bytes. The model state persists across the segments of a block, so one
``Block`` object is used for all of them, in order.

The decoder is pure Python (a few KB/s for modelled blocks, faster for unmodelled LZ77 blocks), so callers bound the
sizes: ``Block(..., max_memory=...)`` refuses models whose arrays would pass the limit, ``decode_segment(..., max_out)``
stops at the output limit, and ``max_steps`` bounds the ZPAQL instructions a hostile program can run.

The state table below is the one in libzpaq (public domain); the squash/stretch/division tables are computed from the
formulas in the specification and match libzpaq's literal tables entry for entry (checked at development time).
"""

from __future__ import annotations

import math
from array import array

from . import CodecError, OutputLimit

TAG = bytes.fromhex("376b5374a03183d38cb228b0d3")
CONS, CM, ICM, MATCH, AVG, MIX2, MIX, ISSE, SSE = range(1, 10)
COMPSIZE = (0, 2, 3, 2, 3, 4, 6, 6, 3, 5)
M32 = 0xFFFFFFFF


class ZpaqError(CodecError):
    """Malformed block, header, program or arithmetic stream."""


class ZpaqLimit(OutputLimit):
    """The block needs more memory, instructions or output than the caller allowed."""


_SNS = bytes.fromhex(
    "01020000030501000406000107090200080b0101080b01010a0c00020d0f03000e1102010e1102011013010210130102"
    "12140003151704001619030116190301181b0202181b02021a1d01031a1d01031c1e00041f2105002023040120230401"
    "222503022225030224270203242702032629010426290104282a00052b2106002c2f05012c2f05012e3104022e310402"
    "30330303303303033235020432350204343701053437010528380006392d07003a2f06013a2f06013c3f05023c3f0502"
    "3e4104033e41040340430304404303044245020542450205344701063447010636480007493b08004a3d07014a3d0701"
    "4c3f06024c3f06024e5105034e5105035053040450530404525503055255030542570206425702064459010744590107"
    "465a00085b3b09005c4d08015c4d08015e4f07025e4f0702605106036051060362650504626505046467040564670405"
    "5269030652690306546b0207546b0207566d0108566d0108466e00096f3b0a00704d0901704d09017261080272610802"
    "74630703746307033e6506043e6506045053050550530505644304066443040666770307667703076879020868790208"
    "567b0109567b0109467c000a7d3b0b007e4d0a017e4d0a0180610902806109023c3f08033c3f08034245030842450308"
    "68830209688302095685010a5685010a4686000b873b0c00884d0b01884d0b018a610a028a610a02688d020a688d020a"
    "568f010b568f010b4690000c913b0d00924d0c01924d0c0194610b0294610b026897020b6897020b5699010c5699010c"
    "469a000d9b3b0e009c4d0d019c4d0d019e610c029e610c0268a1020c68a1020c56a3010d56a3010d46a4000ea53b0f00"
    "a64d0e01a64d0e01a8610d02a8610d0268ab020d68ab020d56ad010e56ad010e46ae000faf3b1000b04d0f01b04d0f01"
    "b2610e02b2610e0268b5020e68b5020e56b7010f56b7010f46b80010b93b1100ba4d1001ba4d10014a610f024a610f02"
    "6859020f6859020f56bb011056bb011046bc0011bd3b1200be4d110156bf011146c00012c13b1300c24d120156c30112"
    "46c40013c13b1400c54d130156c6011346c40014c74d140156c80114c94d150156ca0115cb4d160156cc0116cd4d1701"
    "56ce0117cf4d180156d00118d14d190156d20119d34d1a0156d4011ad54d1b0156d6011bd74d1c0156d8011cd94d1d01"
    "56da011ddb4d1e0156dc011edd4d1f0156de011fdf4d200156e00120e14d210156e20121e34d220156e40122e54d2301"
    "56e60123e74d240156e80124e94d250156ea0125eb4d260156ec0126ed4d270156ee0127ef4d280156f00128f14d2901"
    "56f20129f34d2a0156f4012af54d2b0156f6012bf74d2c0156f8012cf94d2d0156fa012dfb4d2e0156fc012efd4d2f01"
    "56fe012ffd4d300156fe013000000000"
)

_tables: dict = {}


def _init_tables() -> dict:
    if _tables:
        return _tables
    dt2k = [0] + [2048 // i for i in range(1, 256)]
    dt = [(1 << 17) // (i * 2 + 3) * 2 for i in range(1024)]
    squasht = [0] * 1376 + [int(32768.0 / (1 + math.exp((i - 2048) * (-1.0 / 64)))) for i in range(1376, 2720)]
    squasht += [32767] * (4096 - 2720)
    stretch = [0] * 32768
    for i in range(16384, 32768):
        stretch[i] = int(math.log((i + 0.5) / (32767.5 - i)) * 64 + 0.5 + 100000) - 100000
    for i in range(16384):
        stretch[i] = -stretch[32767 - i]
    # cminit(state): initial probability of a bit history, scaled by 2^23
    cminit = [((_SNS[s * 4 + 3] * 2 + 1) << 22) // (_SNS[s * 4 + 2] + _SNS[s * 4 + 3] + 1) for s in range(256)]
    _tables.update(dt2k=dt2k, dt=dt, squash=squasht, stretch=stretch, cminit=cminit,
                   nxt0=bytes(_SNS[s * 4] for s in range(256)), nxt1=bytes(_SNS[s * 4 + 1] for s in range(256)))
    return _tables


class Header:
    """The block header after ``zPQ``: sizes, component list and the ZPAQL context program."""

    def __init__(self, hh: int, hm: int, ph: int, pm: int, comps: list[tuple[int, ...]], hcomp: bytes) -> None:
        self.hh, self.hm, self.ph, self.pm = hh, hm, ph, pm
        self.comps = comps
        self.hcomp = hcomp


def read_header(data: bytes, pos: int) -> tuple[Header, int]:
    """Parse the header at ``pos`` (just after the type byte). Returns the header and the position after it."""
    try:
        hsize = data[pos] | data[pos + 1] << 8
        hh, hm, ph, pm, n = data[pos + 2:pos + 7]
    except (IndexError, ValueError):
        raise ZpaqError("truncated header") from None
    p = pos + 7
    comps = []
    for _ in range(n):
        if p >= len(data):
            raise ZpaqError("truncated component list")
        t = data[p]
        if t < 1 or t > 9:
            raise ZpaqError("invalid component type")
        size = COMPSIZE[t]
        comp = tuple(data[p:p + size])
        if len(comp) < size:
            raise ZpaqError("truncated component list")
        comps.append(comp)
        p += size
    if p >= len(data) or data[p] != 0:
        raise ZpaqError("missing COMP END")
    p += 1
    cend = p - pos  # as libzpaq counts it: the two size bytes are part of the header array
    hlen = hsize + 1 - cend
    if hlen < 0 or p + hlen + 1 > len(data):
        raise ZpaqError("bad header size")
    if data[p + hlen] != 0:
        raise ZpaqError("missing HCOMP END")
    return Header(hh, hm, ph, pm, comps, bytes(data[p:p + hlen])), p + hlen + 1


def memory_needed(h: Header) -> float:
    """Bytes the model needs (libzpaq's ``ZPAQL::memory``), so a caller can refuse before allocating."""
    mem = 2.0 ** (h.hh + 2) + 2.0 ** h.hm + 2.0 ** (h.ph + 2) + 2.0 ** h.pm
    for c in h.comps:
        size = 2.0 ** c[1] if len(c) > 1 else 0.0
        t = c[0]
        if t == CM:
            mem += 4 * size
        elif t == ICM:
            mem += 64 * size + 1024
        elif t == MATCH:
            mem += 4 * size + 2.0 ** c[2]
        elif t == MIX2:
            mem += 2 * size
        elif t == MIX:
            mem += 4 * size * c[3]
        elif t == ISSE:
            mem += 64 * size + 2048
        elif t == SSE:
            mem += 128 * size
    return mem


# ------------------------------------------------------------------------------------------------------ ZPAQL VM
_ARITH = (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13)  # add sub mul div mod and andnot or xor shl shr eq lt gt


def _alu(k: int, a: int, v: int) -> tuple[int, int]:
    """One ZPAQL ALU operation on A with operand ``v``: (new A, new flag or -1 when the flag is unchanged)."""
    if k == 0:
        return (a + v) & M32, -1
    if k == 1:
        return (a - v) & M32, -1
    if k == 2:
        return (a * v) & M32, -1
    if k == 3:
        return (a // v if v else 0), -1
    if k == 4:
        return (a % v if v else 0), -1
    if k == 5:
        return a & v, -1
    if k == 6:
        return a & ~v & M32, -1
    if k == 7:
        return a | v, -1
    if k == 8:
        return a ^ v, -1
    if k == 9:
        return (a << (v & 31)) & M32, -1
    if k == 10:
        return a >> (v & 31), -1
    if k == 11:
        return a, 1 if a == v else 0
    if k == 12:
        return a, 1 if a < v else 0
    return a, 1 if a > v else 0

class Zpaql:
    """The ZPAQL machine: registers A B C D, flag F, 256 registers R, byte array M (2^mbits), word array H (2^hbits)."""

    def __init__(self, code: bytes, hbits: int, mbits: int, emit, max_steps: int, max_memory: float) -> None:
        if hbits > 32 or mbits > 32:
            raise ZpaqError("H or M too big")
        if 4.0 * 2 ** hbits + 2.0 ** mbits > max_memory:
            raise ZpaqLimit("ZPAQL arrays exceed the memory limit")
        self.code = bytes(code)
        self.h = array("I", bytes(4)) * (1 << hbits)
        self.m = bytearray(1 << mbits)
        self.hmask = (1 << hbits) - 1
        self.mmask = (1 << mbits) - 1
        self.r = [0] * 256
        self.a = self.b = self.c = self.d = 0
        self.f = 0
        self.emit = emit
        self.steps = max_steps

    def run(self, inp: int) -> None:  # noqa: C901 - one instruction decoder
        code = self.code
        n = len(code)
        m, h, r = self.m, self.h, self.r
        mm, hm = self.mmask, self.hmask
        a, b, c, d, f = inp & M32, self.b, self.c, self.d, self.f
        emit = self.emit
        steps = self.steps
        pc = 0
        while True:
            if pc < 0 or pc >= n:
                raise ZpaqError("ZPAQL program ran off its end")
            steps -= 1
            if steps < 0:
                raise ZpaqLimit("ZPAQL instruction limit")
            op = code[pc]
            pc += 1
            if op < 64:
                reg = op >> 3
                lo = op & 7
                if reg < 7:
                    if lo == 7:
                        if reg < 4:  # X=R N
                            v = r[code[pc]]
                            pc += 1
                            if reg == 0:
                                a = v
                            elif reg == 1:
                                b = v
                            elif reg == 2:
                                c = v
                            else:
                                d = v
                        else:  # jt, jf, R=A
                            x = code[pc]
                            if reg == 6:
                                r[x] = a
                                pc += 1
                            elif (reg == 4) == bool(f):
                                pc += ((x + 128) & 255) - 127
                            else:
                                pc += 1
                        continue
                    if lo > 4 or op == 0:
                        raise ZpaqError("invalid ZPAQL opcode")
                    if reg == 0:
                        a = (a + 1 & M32, a - 1 & M32, ~a & M32, 0)[lo - 1]
                    elif reg == 1:
                        if lo == 0:
                            a, b = b, a
                        else:
                            b = (b + 1 & M32, b - 1 & M32, ~b & M32, 0)[lo - 1]
                    elif reg == 2:
                        if lo == 0:
                            a, c = c, a
                        else:
                            c = (c + 1 & M32, c - 1 & M32, ~c & M32, 0)[lo - 1]
                    elif reg == 3:
                        if lo == 0:
                            a, d = d, a
                        else:
                            d = (d + 1 & M32, d - 1 & M32, ~d & M32, 0)[lo - 1]
                    elif reg == 4 or reg == 5:
                        i = (b if reg == 4 else c) & mm
                        x = m[i]
                        if lo == 0:  # swap with the low byte of A only
                            m[i] = a & 255
                            a = (a & ~255 & M32) | x
                        else:
                            m[i] = (x + 1 & 255, x - 1 & 255, ~x & 255, 0)[lo - 1]
                    else:  # reg 6: *D
                        i = d & hm
                        x = h[i]
                        if lo == 0:
                            h[i] = a
                            a = x
                        else:
                            h[i] = (x + 1 & M32, x - 1 & M32, ~x & M32, 0)[lo - 1]
                    continue
                # reg 7: 56 halt, 57 out, 59 hash, 60 hashd, 63 jmp
                if op == 56:
                    break
                if op == 57:
                    emit(a & 255)
                elif op == 59:
                    a = (a + m[b & mm] + 512) * 773 & M32
                elif op == 60:
                    i = d & hm
                    h[i] = (h[i] + a + 512) * 773 & M32
                elif op == 63:
                    pc += ((code[pc] + 128) & 255) - 127
                else:
                    raise ZpaqError("invalid ZPAQL opcode")
                continue
            if op < 120 or 128 <= op < 240:  # moves and ALU operations: source operand = op & 7
                s = op & 7
                if s == 0:
                    v = a
                elif s == 1:
                    v = b
                elif s == 2:
                    v = c
                elif s == 3:
                    v = d
                elif s == 4:
                    v = m[b & mm]
                elif s == 5:
                    v = m[c & mm]
                elif s == 6:
                    v = h[d & hm]
                else:
                    v = code[pc]
                    pc += 1
                if op >= 128:
                    a, nf = _alu((op - 128) >> 3, a, v)
                    if nf >= 0:
                        f = nf
                    continue
                dest = (op - 64) >> 3  # A B C D *B *C *D
                if dest == 0:
                    a = v
                elif dest == 1:
                    b = v
                elif dest == 2:
                    c = v
                elif dest == 3:
                    d = v
                elif dest == 4:
                    m[b & mm] = v & 255
                elif dest == 5:
                    m[c & mm] = v & 255
                else:
                    h[d & hm] = v
                continue
            if op == 255:  # long jump, relative to the start of the program
                pc = code[pc] + 256 * code[pc + 1]
                if pc >= n - 1:  # the final byte is the guard
                    raise ZpaqError("long jump out of the program")
                continue
            raise ZpaqError("invalid ZPAQL opcode")
        self.a, self.b, self.c, self.d, self.f = a, b, c, d, f
        self.steps = steps


# -------------------------------------------------------------------------------------------------- the predictor
class _Comp:
    __slots__ = ("limit", "cxt", "a", "b", "c", "cm", "ht", "a16")

    def __init__(self) -> None:
        self.limit = self.cxt = self.a = self.b = self.c = 0
        self.cm = None
        self.ht = None
        self.a16 = None


def _wrap32(x: int) -> int:
    return ((x + 0x80000000) & M32) - 0x80000000


class Predictor:
    def __init__(self, header: Header, zl: Zpaql, max_memory: float) -> None:
        t = _init_tables()
        self.dt2k, self.dt, self.sq, self.st = t["dt2k"], t["dt"], t["squash"], t["stretch"]
        self.nx0, self.nx1 = t["nxt0"], t["nxt1"]
        self.cminit = t["cminit"]
        self.z = zl
        self.cp = header.comps
        n = len(self.cp)
        self.n = n
        self.c8 = 1
        self.hmap4 = 1
        self.p = [0] * 256
        self.h = [0] * 256
        self.comp = [_Comp() for _ in range(n)]
        st, sq = self.st, self.sq
        used = 0.0
        for i, cp in enumerate(self.cp):
            cr = self.comp[i]
            t0 = cp[0]
            if t0 == CONS:
                self.p[i] = (cp[1] - 128) * 4
            elif t0 == CM:
                if cp[1] > 32:
                    raise ZpaqError("CM too big")
                used += 4.0 * 2 ** cp[1]
                self._room(used, max_memory)
                cr.cm = array("I", [0x80000000]) * (1 << cp[1])
                cr.limit = cp[2] * 4
            elif t0 == ICM:
                if cp[1] > 26:
                    raise ZpaqError("ICM too big")
                used += 64.0 * 2 ** cp[1]
                self._room(used, max_memory)
                cr.limit = 1023
                cr.cm = array("I", self.cminit)
                cr.ht = bytearray(64 << cp[1])
            elif t0 == MATCH:
                if cp[1] > 32 or cp[2] > 32:
                    raise ZpaqError("MATCH too big")
                used += 4.0 * 2 ** cp[1] + 2.0 ** cp[2]
                self._room(used, max_memory)
                cr.cm = array("I", bytes(4)) * (1 << cp[1])
                cr.ht = bytearray(1 << cp[2])
                cr.ht[0] = 1
            elif t0 == AVG:
                if cp[1] >= i or cp[2] >= i:
                    raise ZpaqError("AVG input after the component")
            elif t0 == MIX2:
                if cp[1] > 32 or cp[2] >= i or cp[3] >= i:
                    raise ZpaqError("bad MIX2")
                used += 2.0 * 2 ** cp[1]
                self._room(used, max_memory)
                cr.c = 1 << cp[1]
                cr.a16 = array("H", [32768]) * (1 << cp[1])
            elif t0 == MIX:
                if cp[1] > 32 or cp[2] >= i or cp[3] < 1 or cp[3] > i - cp[2]:
                    raise ZpaqError("bad MIX")
                used += 4.0 * 2 ** cp[1] * cp[3]
                self._room(used, max_memory)
                cr.c = 1 << cp[1]
                cr.cm = [65536 // cp[3]] * (cp[3] << cp[1])
            elif t0 == ISSE:
                if cp[1] > 32 or cp[2] >= i:
                    raise ZpaqError("bad ISSE")
                used += 64.0 * 2 ** cp[1]
                self._room(used, max_memory)
                cr.ht = bytearray(64 << cp[1])
                cm = []
                for j in range(256):
                    cm.append(1 << 15)
                    cm.append(max(-(1 << 19), min((1 << 19) - 1, st[self.cminit[j] >> 8] * 1024)))
                cr.cm = cm
            else:  # SSE
                if cp[1] > 32 or cp[2] >= i or cp[3] > cp[4] * 4:
                    raise ZpaqError("bad SSE")
                used += 128.0 * 2 ** cp[1]
                self._room(used, max_memory)
                cr.limit = cp[4] * 4
                row = [(sq[(j & 31) * 64 - 992 + 2048] << 17 | cp[3]) for j in range(32)]
                cr.cm = array("I", row) * (1 << cp[1])

    @staticmethod
    def _room(used: float, limit: float) -> None:
        if used > limit:
            raise ZpaqLimit("model exceeds the memory limit")

    def _find(self, ht: bytearray, sizebits: int, cxt: int) -> int:
        chk = cxt >> sizebits & 255
        size = len(ht)
        h0 = (cxt * 16) & (size - 16)
        if ht[h0] == chk:
            return h0
        h1 = h0 ^ 16
        if ht[h1] == chk:
            return h1
        h2 = h0 ^ 32
        if ht[h2] == chk:
            return h2
        if ht[h0 + 1] <= ht[h1 + 1] and ht[h0 + 1] <= ht[h2 + 1]:
            r = h0
        elif ht[h1 + 1] < ht[h2 + 1]:
            r = h1
        else:
            r = h2
        ht[r:r + 16] = bytes(16)
        ht[r] = chk
        return r

    def predict(self) -> int:  # noqa: C901
        p, hh, c8, hmap4 = self.p, self.h, self.c8, self.hmap4
        st, sq = self.st, self.sq
        comp, cps = self.comp, self.cp
        for i in range(self.n):
            cp = cps[i]
            t = cp[0]
            cr = comp[i]
            if t == CM:
                cr.cxt = (hh[i] ^ hmap4) & M32
                p[i] = st[cr.cm[cr.cxt & (len(cr.cm) - 1)] >> 17]
            elif t == ICM:
                if c8 == 1 or (c8 & 0xF0) == 16:
                    cr.c = self._find(cr.ht, cp[1] + 2, (hh[i] + 16 * c8) & M32)
                cr.cxt = cr.ht[cr.c + (hmap4 & 15)]
                p[i] = st[cr.cm[cr.cxt] >> 8]
            elif t == MATCH:
                if cr.a == 0:
                    p[i] = 0
                else:
                    cr.c = (cr.ht[(cr.limit - cr.b) & (len(cr.ht) - 1)] >> (7 - cr.cxt)) & 1
                    p[i] = st[(self.dt2k[cr.a] * (cr.c * -2 + 1)) & 32767]
            elif t == AVG:
                p[i] = (p[cp[1]] * cp[3] + p[cp[2]] * (256 - cp[3])) >> 8
            elif t == MIX2:
                cr.cxt = (hh[i] + (c8 & cp[5])) & (cr.c - 1)
                w = cr.a16[cr.cxt]
                p[i] = (w * p[cp[2]] + (65536 - w) * p[cp[3]]) >> 16
            elif t == MIX:
                m = cp[3]
                cxt = ((hh[i] + (c8 & cp[5])) & (cr.c - 1)) * m
                cr.cxt = cxt
                cm = cr.cm
                j0 = cp[2]
                s = 0
                for j in range(m):
                    s += (cm[cxt + j] >> 8) * p[j0 + j]
                s >>= 8
                p[i] = -2048 if s < -2048 else 2047 if s > 2047 else s
            elif t == ISSE:
                if c8 == 1 or (c8 & 0xF0) == 16:
                    cr.c = self._find(cr.ht, cp[1] + 2, (hh[i] + 16 * c8) & M32)
                cr.cxt = cr.ht[cr.c + (hmap4 & 15)]
                w0 = cr.cm[cr.cxt * 2]
                w1 = cr.cm[cr.cxt * 2 + 1]
                s = (w0 * p[cp[2]] + w1 * 64) >> 16
                p[i] = -2048 if s < -2048 else 2047 if s > 2047 else s
            elif t == SSE:
                cxt = ((hh[i] + c8) * 32) & M32
                pq = p[cp[2]] + 992
                pq = 0 if pq < 0 else 1983 if pq > 1983 else pq
                wt = pq & 63
                pq >>= 6
                cxt += pq
                cm = cr.cm
                mk = len(cm) - 1
                p[i] = st[((cm[cxt & mk] >> 10) * (64 - wt) + (cm[(cxt + 1) & mk] >> 10) * wt) >> 13]
                cr.cxt = cxt + (wt >> 5)
        return sq[p[self.n - 1] + 2048]

    def _train(self, cr: _Comp, y: int) -> None:
        cm = cr.cm
        i = cr.cxt & (len(cm) - 1)
        pn = cm[i]
        count = pn & 0x3FF
        err = y * 32767 - (pn >> 17)
        cm[i] = (pn + (_wrap32(err * self.dt[count]) & -1024) + (1 if count < cr.limit else 0)) & M32

    def update(self, y: int) -> None:  # noqa: C901
        p, hh, c8, hmap4 = self.p, self.h, self.c8, self.hmap4
        sq = self.sq
        comp, cps = self.comp, self.cp
        for i in range(self.n):
            cp = cps[i]
            t = cp[0]
            cr = comp[i]
            if t == CM or t == SSE:
                self._train(cr, y)
            elif t == ICM:
                k = cr.c + (hmap4 & 15)
                ht = cr.ht
                ht[k] = (self.nx1 if y else self.nx0)[ht[k]]
                cm = cr.cm
                pn = cm[cr.cxt]
                cm[cr.cxt] = (pn + ((y * 32767 - (pn >> 8)) >> 2)) & M32
            elif t == MATCH:
                ht = cr.ht
                hmask = len(ht) - 1
                if cr.c != y:
                    cr.a = 0
                lim = cr.limit
                ht[lim] = (ht[lim] * 2 + y) & 255
                cr.cxt += 1
                if cr.cxt == 8:
                    cr.cxt = 0
                    lim = (lim + 1) & hmask
                    cr.limit = lim
                    cmx = hh[i] & (len(cr.cm) - 1)
                    if cr.a == 0:
                        cr.b = (lim - cr.cm[cmx]) & 0xFFFFFFFFFFFFFFFF
                        if cr.b & hmask:
                            a = 0
                            while a < 255 and ht[(lim - a - 1) & hmask] == ht[(lim - a - cr.b - 1) & hmask]:
                                a += 1
                            cr.a = a
                    elif cr.a < 255:
                        cr.a += 1
                    cr.cm[cmx] = lim
            elif t == MIX2:
                err = ((y * 32767 - sq[p[i] + 2048]) * cp[4]) >> 5
                w = cr.a16[cr.cxt]
                w += (err * (p[cp[2]] - p[cp[3]]) + 4096) >> 13
                cr.a16[cr.cxt] = 0 if w < 0 else 65535 if w > 65535 else w
            elif t == MIX:
                m = cp[3]
                err = ((y * 32767 - sq[p[i] + 2048]) * cp[4]) >> 4
                cm = cr.cm
                j0 = cp[2]
                cxt = cr.cxt
                for j in range(m):
                    w = cm[cxt + j] + ((err * p[j0 + j] + 4096) >> 13)
                    cm[cxt + j] = -(1 << 19) if w < -(1 << 19) else (1 << 19) - 1 if w >= (1 << 19) else w
            elif t == ISSE:
                err = y * 32767 - sq[p[i] + 2048]
                cm = cr.cm
                k = cr.cxt * 2
                w = cm[k] + ((err * p[cp[2]] + 4096) >> 13)
                cm[k] = -(1 << 19) if w < -(1 << 19) else (1 << 19) - 1 if w >= (1 << 19) else w
                w = cm[k + 1] + ((err + 16) >> 5)
                cm[k + 1] = -(1 << 19) if w < -(1 << 19) else (1 << 19) - 1 if w >= (1 << 19) else w
                ht = cr.ht
                kk = cr.c + (hmap4 & 15)
                ht[kk] = (self.nx1 if y else self.nx0)[cr.cxt]
        c8 = c8 + c8 + y
        if c8 >= 256:
            z = self.z
            z.run(c8 - 256)
            self.hmap4 = 1
            self.c8 = 1
            zh, hmask = z.h, z.hmask
            for i in range(self.n):
                hh[i] = zh[i & hmask]
        else:
            self.c8 = c8
            if 16 <= c8 < 32:
                self.hmap4 = (hmap4 & 0xF) << 5 | y << 4 | 1
            else:
                self.hmap4 = (hmap4 & 0x1F0) | (((hmap4 & 0xF) * 2 + y) & 0xF)


# ----------------------------------------------------------------------------------------------- block decoding
class Block:
    """One ZPAQ block: its model, arithmetic decoder and post-processor, used for the block's segments in order."""

    def __init__(self, header: Header, max_memory: float = 256e6, max_steps: int = 400_000_000, check=None) -> None:
        if memory_needed(header) > max_memory:
            raise ZpaqLimit(f"block needs about {memory_needed(header) / 1e6:.0f} MB")
        self.header = header
        self.check = check  # called now and then while decoding (a deadline hook); may raise
        self.modeled = bool(header.comps)
        self.max_memory = max_memory
        self.out: bytearray | None = None
        self.max_out = 0
        self.data = b""
        self.pos = 0
        self.low, self.high, self.curr = 1, M32, 0
        self.pp_state = 0  # 0 start, 1 pass-through, 2..4 loading PCOMP, 5 PCOMP loaded
        self.pp_size = 0
        self.pp_code = bytearray()
        self.pp: Zpaql | None = None
        self.steps = max_steps
        if self.modeled:
            self.hz = Zpaql(header.hcomp + b"\x00", header.hh, header.hm, lambda c: None, max_steps, max_memory)
            self.pred = Predictor(header, self.hz, max_memory)
        else:
            self.hz = None
            self.pred = None
            self.low = self.high = self.curr = 0

    # ------------------------------------------------------------------ output
    def _emit(self, c: int) -> None:
        out = self.out
        if len(out) >= self.max_out:
            raise ZpaqLimit(f"output passes {self.max_out} bytes")
        out.append(c)

    def _get(self) -> int:
        try:
            c = self.data[self.pos]
        except IndexError:
            raise ZpaqError("unexpected end of data") from None
        self.pos += 1
        return c

    def _decode(self, p: int) -> int:
        low, high, curr = self.low, self.high, self.curr
        if curr < low or curr > high:
            raise ZpaqError("archive corrupted")
        mid = low + (((high - low) * p) >> 16)
        if curr <= mid:
            y = 1
            high = mid
        else:
            y = 0
            low = mid + 1
        while (high ^ low) < 0x1000000:
            high = (high << 8 | 255) & M32
            low = (low << 8) & M32
            if low == 0:
                low = 1
            try:
                c = self.data[self.pos]
            except IndexError:
                raise ZpaqError("unexpected end of data") from None
            self.pos += 1
            curr = (curr << 8 | c) & M32
        self.low, self.high, self.curr = low, high, curr
        return y

    def _decompress_byte(self) -> int:
        """One decoded byte, or -1 at the end of the segment."""
        if self.modeled:
            if self.curr == 0:
                for _ in range(4):
                    self.curr = (self.curr << 8 | self._get()) & M32
            if self._decode(0):
                if self.curr != 0:
                    raise ZpaqError("end of segment is not followed by four zero bytes")
                return -1
            pred = self.pred
            c = 1
            while c < 256:
                c += c + self._decode(pred.predict() * 2 + 1)
                pred.update(c & 1)
            return c - 256
        if self.curr == 0:
            for _ in range(4):
                self.curr = (self.curr << 8 | self._get()) & M32
            if self.curr == 0:
                return -1
        self.curr -= 1
        return self._get()

    # ------------------------------------------------------------------ post-processor
    def _pp_write(self, c: int) -> None:
        s = self.pp_state
        if s == 0:
            if c < 0:
                raise ZpaqError("unexpected end of segment")
            if c > 1:
                raise ZpaqError("unknown post-processing type")
            self.pp_state = c + 1
        elif s == 1:
            if c >= 0:
                self._emit(c)
        elif s == 2:
            if c < 0:
                raise ZpaqError("unexpected end of segment")
            self.pp_size = c
            self.pp_state = 3
        elif s == 3:
            if c < 0:
                raise ZpaqError("unexpected end of segment")
            self.pp_size += c * 256
            if self.pp_size < 1:
                raise ZpaqError("empty PCOMP")
            self.pp_state = 4
        elif s == 4:
            if c < 0:
                raise ZpaqError("unexpected end of segment")
            self.pp_code.append(c)
            if len(self.pp_code) == self.pp_size:
                hd = self.header
                self.pp = Zpaql(bytes(self.pp_code) + b"\x00", hd.ph, hd.pm, self._emit, self.steps, self.max_memory)
                self.pp_state = 5
        else:
            self.pp.run(c & M32)

    def decode_segment(self, data: bytes, pos: int, max_out: int, max_steps: int | None = None) -> tuple[bytes, int]:
        """Decode the segment whose compressed data starts at ``pos``. Returns (output, position after the 4 end bytes).
        ``max_steps`` (when given) is the ZPAQL instruction allowance for this segment."""
        if max_steps is not None:
            self.steps = max_steps
            if self.hz is not None:
                self.hz.steps = max_steps
            if self.pp is not None:
                self.pp.steps = max_steps
        self.data = data
        self.pos = pos
        self.out = bytearray()
        self.max_out = max_out
        try:
            while self.pp_state & 3 != 1:  # load the post-processor (the first bytes of a block's first segment)
                self._pp_write(self._decompress_byte())
            n = 0
            while True:
                c = self._decompress_byte()
                self._pp_write(c)
                if c < 0:
                    break
                n += 1
                if self.check is not None and not n & 1023:
                    self.check()
        except CodecError:
            raise
        except (IndexError, ValueError, OverflowError) as e:
            raise ZpaqError(f"corrupt block: {e}") from None
        return bytes(self.out), self.pos


def skip_segment(data: bytes, pos: int, modeled: bool) -> int:
    """Position of the end-of-segment marker (253 or 254) of the segment whose compressed data starts at ``pos``,
    found without decoding (libzpaq's ``Decoder::skip``): a modelled stream ends with four zero bytes (the encoder never
    writes four in a row inside), an unmodelled one is chunks of a 4-byte length and the bytes, ended by length 0."""
    n = len(data)
    if modeled:
        curr = 0
        while curr == 0:  # the first byte of the stream
            if pos >= n:
                raise ZpaqError("segment is not terminated")
            curr = data[pos]
            pos += 1
        while curr:
            if pos >= n:
                raise ZpaqError("segment is not terminated")
            curr = (curr << 8 | data[pos]) & M32
            pos += 1
        while pos < n and data[pos] == 0:
            pos += 1
        if pos >= n:
            raise ZpaqError("segment is not terminated")
        return pos
    while True:
        if pos + 4 > n:
            raise ZpaqError("segment is not terminated")
        size = int.from_bytes(data[pos:pos + 4], "big")
        pos += 4
        if size == 0:
            return pos
        pos += size