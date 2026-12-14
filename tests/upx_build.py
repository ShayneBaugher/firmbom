"""Test-only UPX building blocks: an NRV2B/NRV2D/NRV2E encoder (8, 16 and 32-bit bit words), the call-trick filter
(``ctok``/``cto``), and a packer that wraps an ELF the way UPX 3.9x lays it out (l_info, p_info, blocks, stub,
PackHeader, overlay offset). The layout follows UPX's p_lx_elf.cpp; real UPX output is checked separately against
the upx-testsuite binaries (not committed)."""

from __future__ import annotations

import lzma
import struct
import zlib


class _Bits:
    """The decoder's lazy word-at-a-time bit reader, run backwards: a word's bytes are reserved when its first bit is
    needed, literal and offset bytes go to the stream right after it."""

    def __init__(self, wb: int):
        self.wb = wb
        self.out = bytearray()
        self.slot = -1
        self.left = 0
        self.word = 0

    def _flush(self):
        if self.slot >= 0:
            self.out[self.slot:self.slot + self.wb] = self.word.to_bytes(self.wb, "little")

    def bit(self, b: int) -> None:
        if self.left == 0:
            self._flush()
            self.slot = len(self.out)
            self.out += bytes(self.wb)
            self.left = self.wb * 8
            self.word = 0
        self.left -= 1
        if b:
            self.word |= 1 << self.left

    def byte(self, b: int) -> None:
        self.out.append(b)

    def finish(self) -> bytes:
        self._flush()
        return bytes(self.out)


def _pairs(w: _Bits, v: int) -> None:
    """v >= 2 as '1' + data bits, each data bit followed by a stop bit (0 = more, 1 = last)."""
    bits = bin(v)[3:]
    for i, c in enumerate(bits):
        w.bit(int(c))
        w.bit(1 if i == len(bits) - 1 else 0)


def _de_code(x: int) -> list[tuple[str, int]]:
    """NRV2D/E offset prefix for the value x (>= 2): the decoder's  off=1; loop {off=off*2+d; if s: break;
    off=(off-1)*2+e}  run backwards by search."""
    best = None
    stack = [(1, [], 0)]
    while stack:
        off, bits, depth = stack.pop()
        if depth > 40:
            continue
        for d in (0, 1):
            o2 = off * 2 + d
            for s in (0, 1):
                if s:
                    if o2 == x:
                        cand = bits + [("d", d), ("s", 1)]
                        if best is None or len(cand) < len(best):
                            best = cand
                else:
                    for e in (0, 1):
                        o3 = (o2 - 1) * 2 + e
                        if o3 <= x:
                            stack.append((o3, bits + [("d", d), ("s", 0), ("e", e)], depth + 1))
    assert best is not None
    return best


_DE_CACHE: dict[int, list] = {}


def nrv_compress(kind: str, data: bytes, wb: int = 4, window: int = 0x8000) -> bytes:
    """kind: 'b', 'd' or 'e'; wb: bit-word size in bytes (1, 2, 4)."""
    w = _Bits(wb)
    n = len(data)
    i = 0
    last = 0
    index: dict[bytes, list[int]] = {}
    thr = 0xD00 if kind == "b" else 0x500
    while i < n:
        best_len = best_off = 0
        if i + 3 <= n:
            for j in reversed(index.get(data[i:i + 3], [])[-32:]):
                off = i - j
                if off > window:
                    break
                ln = 0
                while i + ln < n and data[j + ln] == data[i + ln] and ln < 600:
                    ln += 1
                if ln > best_len:
                    best_len, best_off = ln, off
        if best_len >= 3:
            w.bit(0)
            _match(w, kind, best_off, best_len, last, thr)
            last = best_off
            step = best_len
        else:
            w.bit(1)
            w.byte(data[i])
            step = 1
        for k in range(i, min(i + step, n - 2)):
            index.setdefault(data[k:k + 3], []).append(k)
        i += step
    w.bit(0)
    # end marker: offset code whose value is 0xffffffff
    if kind == "b":
        _pairs(w, 0x1000002)
        w.byte(0xFF)
    else:
        for tag, v in _de_prefix(0x1000002):
            w.bit(v)
        w.byte(0xFF)
    return w.finish()


def _de_prefix(x: int):
    if x not in _DE_CACHE:
        _DE_CACHE[x] = _de_code(x)
    return _DE_CACHE[x]


def _match(w: _Bits, kind: str, off: int, ln: int, last: int, thr: int) -> None:
    v = off - 1
    if kind == "b":
        if off == last:
            _pairs(w, 2)
        else:
            _pairs(w, (v >> 8) + 3)
            w.byte(v & 0xFF)
        code = ln - 1 - (off > thr)
        if code <= 3:
            w.bit(code >> 1)
            w.bit(code & 1)
        else:
            w.bit(0)
            w.bit(0)
            _pairs(w, code - 2)
        return
    if kind == "d":
        code = ln - 1 - (off > thr)
        c, b = (code >> 1, code & 1) if code <= 3 else (0, 0)
    else:
        base = ln - (off > thr)
        c = 1 if base in (2, 3) else 0
    if off == last:
        for tag, bit in _de_prefix(2):
            w.bit(bit)
        w.bit(c)
    else:
        x = (v << 1) | (c ^ 1)
        for tag, bit in _de_prefix((x >> 8) + 3):
            w.bit(bit)
        w.byte(x & 0xFF)
    if kind == "d":
        if code <= 3:
            w.bit(b)
        else:
            w.bit(0)
            _pairs(w, code - 2)
    else:
        if c:
            w.bit(base - 2)
        elif base in (4, 5):
            w.bit(1)
            w.bit(base - 4)
        else:
            w.bit(0)
            _pairs(w, base - 4)


# --------------------------------------------------------------------------------------------- filter
def ctok_filter(buf: bytearray, cto: int, jcc: bool = False) -> bool:
    """f_ctok32 for the common case: rewrite in-buffer relative calls (e8/e9) as absolute big-endian with cto on
    top. Returns False when the buffer has a call target whose high byte would clash (the packer would pick
    another cto)."""
    size = len(buf)
    ic = 0
    while ic < size - 5:
        if buf[ic] in (0xE8, 0xE9):
            jc = (int.from_bytes(buf[ic + 1:ic + 5], "little") + ic + 1) & 0xFFFFFFFF
            if jc < size:
                buf[ic + 1:ic + 5] = ((jc + (cto << 24)) & 0xFFFFFFFF).to_bytes(4, "big")
                ic += 5
                continue
            if buf[ic + 1] == cto:
                return False
        ic += 1
    return True


# ------------------------------------------------------------------------------------------------ ELF
def make_elf32(text: bytes, data: bytes, tail: bytes = b"", gap: int = 0) -> bytes:
    """A small static ELF32 LE x86 executable: PT_LOAD r-x covering headers + text, PT_LOAD rw- with data, then an
    optional unmapped tail (like section headers)."""
    ehsize, phsize = 52, 32
    text_off = ehsize + 2 * phsize
    seg1 = bytearray(b"\x00" * text_off + text)
    d_off = len(seg1) + gap
    ph = struct.pack("<IIIIIIII", 1, 0, 0x08048000, 0x08048000, len(seg1), len(seg1), 5, 0x1000)
    ph += struct.pack("<IIIIIIII", 1, d_off, 0x08048000 + d_off + 0x1000, 0x08048000 + d_off + 0x1000, len(data),
                      len(data) + 64, 6, 0x1000)
    eh = b"\x7fELF" + bytes([1, 1, 1, 0]) + bytes(8) + struct.pack("<HHIIIIIHHHHHH", 2, 3, 1, 0x08048000 + text_off,
                                                                    ehsize, 0, 0, ehsize, phsize, 2, 40, 0, 0)
    seg1[:text_off] = eh + ph
    return bytes(seg1) + bytes(gap) + data + tail


def pack_elf32(orig: bytes, method: int = 2, filter_id: int = 0, filter_cto: int = 0, stub_first: bool = False,
               blocksize: int = 4096, bad_adler: bool = False) -> bytes:
    """Wrap ``orig`` (from make_elf32) the way UPX does: headers block, PT_LOAD blocks, the stub, gap blocks,
    end marker, PackHeader, overlay offset."""
    from firmbom.extract import upxlib as U  # noqa: F401 - the format constants live there
    e = "<"
    ehsize, phsize = 52, 32
    nph = struct.unpack_from("<H", orig, 44)[0]
    phs = []
    for j in range(nph):
        t, off, va, pa, fsz, msz, fl, al = struct.unpack_from("<IIIIIIII", orig, ehsize + j * phsize)
        phs.append((t, off, fsz, fl))
    c_all = bytearray()
    u_adler = 1
    c_adler = 1
    n_blocks = [0]

    def comp(buf: bytes, ftid: int, cto: int) -> bytes:
        if method in (2, 3, 4, 5, 6, 7, 8, 9, 10):
            kind = "bde"[(method - 2) // 3]
            wb = {0: 4, 1: 1, 2: 2}[(method - 2) % 3]
            return nrv_compress(kind, buf, wb)
        if method == 14:
            lc, lp, pb = 3, 0, 2
            flt = [{"id": lzma.FILTER_LZMA1, "dict_size": 1 << 16, "lc": lc, "lp": lp, "pb": pb}]
            raw = lzma.compress(buf, format=lzma.FORMAT_RAW, filters=flt)
            return bytes([pb | ((lc + lp) << 3), lc | (lp << 4)]) + raw
        raise AssertionError(method)

    def block(buf: bytes, first_hdr: bool = False) -> bytes:
        nonlocal u_adler, c_adler
        u_adler = zlib.adler32(buf, u_adler)
        ftid, cto = 0, 0
        data = bytearray(buf)
        if filter_id and not first_hdr:
            if ctok_filter(data, filter_cto):
                ftid, cto = filter_id, filter_cto
        cdata = comp(bytes(data), ftid, cto)
        if len(cdata) >= len(buf):
            cdata, ftid, cto, data = bytes(buf), 0, 0, bytearray(buf)
        c_adler = zlib.adler32(cdata, c_adler)
        n_blocks[0] += 1
        return struct.pack(e + "IIBBBB", len(buf), len(cdata), method, ftid, cto, 0) + cdata

    def extent(off: int, size: int, first: bool = False) -> bytes:
        out = bytearray()
        pos = off
        end = off + size
        hdr = True
        while pos < end:
            n = min(blocksize, end - pos)
            if first and hdr:
                n = min(ehsize + nph * phsize, n)
            out += block(orig[pos:pos + n], first and hdr)
            hdr = False
            pos += n
        return bytes(out)

    body = bytearray()
    first = True
    for t, off, fsz, fl in phs:
        if t == 1:
            body += extent(off, fsz, first)
            first = False
    stub = bytes(range(1, 101)) * 3  # the decompression stub stands in as filler
    gaps = bytearray()
    for k, (t, off, fsz, fl) in enumerate(phs):
        if t != 1:
            continue
        hi = off + fsz
        lo = len(orig)
        for j, (t2, off2, _f, _fl) in enumerate(phs):
            if j != k and t2 == 1 and off2 >= hi and off2 - hi < lo - hi:
                lo = off2
        if lo > hi:
            gaps += extent(hi, lo - hi)
    lsize = len(stub)
    end_marker = struct.pack(e + "II", 0, struct.unpack("<I", b"UPX!")[0])
    pad = lambda b: bytes(b) + bytes(-len(b) % 4)  # noqa: E731
    if stub_first:
        stream = pad(body) + stub + bytes(-len(stub) % 4) + bytes(gaps) + end_marker
    else:
        stream = bytes(body) + bytes(gaps) + end_marker
        stream = pad(stream) + stub
    # packed ELF header: two PT_LOADs for the stub; e_entry beyond the file when the stub is at the end
    pehdr_len = ehsize + 2 * phsize
    l_info_off = pehdr_len
    entry = 0x08048000 + (0x40 if stub_first else 0x100000)
    peh = b"\x7fELF" + bytes([1, 1, 1, 0]) + bytes(8) + struct.pack("<HHIIIIIHHHHHH", 2, 3, 1, entry, ehsize, 0, 0,
                                                                    ehsize, phsize, 2, 40, 0, 0)
    pph = struct.pack("<IIIIIIII", 1, 0, 0x08048000, 0x08048000, 0, 0, 5, 0x1000)
    pph += struct.pack("<IIIIIIII", 1, 0, 0x08048000, 0x08048000, 0, 0, 6, 0x1000)
    l_info = struct.pack("<I", 0) + b"UPX!" + struct.pack("<HBB", lsize, 13, 12)
    p_info = struct.pack("<III", 0, len(orig), blocksize)
    packed = bytearray(peh + pph + l_info + p_info + stream)
    ph = bytearray(b"UPX!" + bytes([13, 12, method, 8]) + struct.pack("<IIIII", u_adler ^ (1 if bad_adler else 0),
                                                                       c_adler, len(orig), len(packed), len(orig)) +
                   bytes([filter_id, filter_cto, 0, 0]))
    ph[31] = sum(ph[4:31]) % 251
    packed += ph + struct.pack("<I", l_info_off + 12)
    return bytes(packed)
