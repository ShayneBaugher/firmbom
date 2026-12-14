"""UPX decoding, pure Python and bounded: the ucl NRV2B/NRV2D/NRV2E decompressors, UPX's LZMA block framing, the
call/branch filters, the PackHeader, and the rebuild of a packed Linux ELF (``unpack_elf``).

Everything here follows UPX 3.9x/4.x (``p_lx_elf.cpp``, ``p_unix.cpp``, ``filter/*.h``) and its stubs:

* a packed ELF holds an ``l_info`` (12 bytes: checksum, "UPX!", lsize, version, format), a ``p_info`` (12 bytes:
  progid, original file size, block size) and then blocks, each a ``b_info`` (sz_unc, sz_cpr, method, filter id,
  filter cto, pad: 12 bytes; 8 bytes in the ancient i386 format) and its compressed bytes (stored when
  sz_cpr == sz_unc). The first block is the original ELF header and program headers; the following blocks are
  the bytes of each PT_LOAD and of the gaps between them, written back at their file offsets. A zero-size
  b_info carrying "UPX!" ends the stream. The ``PackHeader`` (32 bytes, ending in a checksum byte) and the 4-byte
  ``overlay_offset`` close the file.
* the bit stream of the NRV methods is read in 8, 16 or 32 bit little-endian words, most significant bit first,
  a word being fetched when its first bit is needed (the ELF stubs of big-endian targets read the same words).
* both Adler-32 sums of the PackHeader (of the compressed blocks, and of the unfiltered output) are verified: a
  file is only reported unpacked when they match.

Every loop is bounded by the input length or the output limit.
"""

from __future__ import annotations

import lzma
import re
import struct
import zlib

UPX_MAGIC = b"UPX!"
M_NRV2B_LE32, M_NRV2B_8, M_NRV2B_LE16 = 2, 3, 4
M_NRV2D_LE32, M_NRV2D_8, M_NRV2D_LE16 = 5, 6, 7
M_NRV2E_LE32, M_NRV2E_8, M_NRV2E_LE16 = 8, 9, 10
M_LZMA, M_DEFLATE = 14, 15
METHOD_NAMES = {2: "NRV2B-LE32", 3: "NRV2B-8", 4: "NRV2B-LE16", 5: "NRV2D-LE32", 6: "NRV2D-8", 7: "NRV2D-LE16",
                8: "NRV2E-LE32", 9: "NRV2E-8", 10: "NRV2E-LE16", 11: "CL1B-LE32", 12: "CL1B-8", 13: "CL1B-LE16",
                14: "LZMA", 15: "deflate"}
HARD_OUT_CAP = 128 << 20  # no unpacked executable is credible beyond this


class UpxError(Exception):
    """The packed data is damaged or inconsistent."""


class UpxUnsupported(UpxError):
    """A method, filter or layout this decoder does not implement (reported, not guessed)."""


class _Trunc(Exception):
    pass


class _Over(Exception):
    pass


# --------------------------------------------------------------------------------------------- NRV (ucl)
# The three decoders share their bit reader, which is expanded inline (a function call per bit would make a
# megabyte of output take many seconds). ``@BIT v`` lines are replaced by the code that sets ``v`` to the next bit.
_NRV_COMMON_HEAD = """
def {name}(src, limit):
    n = len(src)
    ip = 0
    bb = 0
    bc = 0
    out = bytearray()
    last = 1
    fb = int.from_bytes
    try:
        while True:
            while True:
                @BIT b
                if not b:
                    break
                out.append(src[ip])
                ip += 1
            off = 1
"""

_NRV2B_BODY = """
            while True:
                @BIT b
                off = off * 2 + b
                @BIT b
                if b:
                    break
            if off == 2:
                off = last
            else:
                off = (off - 3) * 256 + src[ip]
                ip += 1
                if off == 0xFFFFFFFF:
                    break
                off += 1
                last = off
            @BIT b1
            @BIT b2
            ln = b1 * 2 + b2
            if ln == 0:
                ln = 1
                while True:
                    @BIT b
                    ln = ln * 2 + b
                    @BIT b
                    if b:
                        break
                ln += 2
            ln += 1 + (off > 0xD00)
"""

# D and E share the offset coding; they differ in how the length is coded after it
_NRV2DE_OFF = """
            while True:
                @BIT b
                off = off * 2 + b
                @BIT b
                if b:
                    break
                @BIT b
                off = (off - 1) * 2 + b
            if off == 2:
                off = last
                @BIT c
            else:
                off = (off - 3) * 256 + src[ip]
                ip += 1
                if off == 0xFFFFFFFF:
                    break
                c = (off & 1) ^ 1
                off = (off >> 1) + 1
                last = off
"""

_NRV2D_LEN = """
            @BIT b
            ln = c * 2 + b
            if ln == 0:
                ln = 1
                while True:
                    @BIT b
                    ln = ln * 2 + b
                    @BIT b
                    if b:
                        break
                ln += 2
            ln += 1 + (off > 0x500)
"""

_NRV2E_LEN = """
            if c:
                @BIT b
                ln = b + 2
            else:
                @BIT b
                if b:
                    @BIT b
                    ln = 4 + b
                else:
                    ln = 1
                    while True:
                        @BIT b
                        ln = ln * 2 + b
                        @BIT b
                        if b:
                            break
                    ln += 4
            ln += off > 0x500
"""

_NRV_TAIL = """
            s = len(out) - off
            if s < 0:
                raise _Bad
            if len(out) + ln > limit:
                raise _Over
            if off >= ln:
                out += out[s:s + ln]
            else:
                out += (out[s:] * (ln // off + 1))[:ln]
    except (IndexError, _Trunc):
        raise _Trunc from None
    return bytes(out), ip
"""


class _Bad(Exception):
    pass


def _expand(tpl: str, wb: int) -> str:
    out = []
    for ln in tpl.split("\n"):
        s = ln.lstrip()
        if s.startswith("@BIT "):
            ind = ln[:len(ln) - len(s)]
            v = s[5:].strip()
            out += [f"{ind}if not bc:",
                    f"{ind}    if ip + {wb} > n:",
                    f"{ind}        raise _Trunc",
                    f"{ind}    bb = fb(src[ip:ip + {wb}], 'little')",
                    f"{ind}    ip += {wb}",
                    f"{ind}    bc = {wb * 8}",
                    f"{ind}bc -= 1",
                    f"{ind}{v} = (bb >> bc) & 1"]
        else:
            out.append(ln)
    return "\n".join(out)


def _build(kind: str, wb: int):
    name = f"nrv2{kind}_{wb * 8}"
    if kind == "b":
        body = _NRV2B_BODY
    elif kind == "d":
        body = _NRV2DE_OFF + _NRV2D_LEN
    else:
        body = _NRV2DE_OFF + _NRV2E_LEN
    src = _NRV_COMMON_HEAD.format(name=name) + body + _NRV_TAIL
    ns = {"_Trunc": _Trunc, "_Over": _Over, "_Bad": _Bad}
    exec(compile(_expand(src, wb), f"<upx {name}>", "exec"), ns)  # noqa: S102 - fixed templates, no input
    return ns[name]


_NRV = {}
for _k, (_b, _d, _e) in {1: (M_NRV2B_8, M_NRV2D_8, M_NRV2E_8), 2: (M_NRV2B_LE16, M_NRV2D_LE16, M_NRV2E_LE16),
                         4: (M_NRV2B_LE32, M_NRV2D_LE32, M_NRV2E_LE32)}.items():
    _NRV[_b] = _build("b", _k)
    _NRV[_d] = _build("d", _k)
    _NRV[_e] = _build("e", _k)
del _k, _b, _d, _e


def nrv_decompress(method: int, src: bytes, usize: int) -> bytes:
    """Decode one NRV block to exactly ``usize`` bytes."""
    fn = _NRV[method]
    try:
        out, _ = fn(src, usize)
    except _Trunc:
        raise UpxError("compressed block is truncated") from None
    except _Over:
        raise UpxError("block decodes past its stated size") from None
    except _Bad:
        raise UpxError("match offset points before the output") from None
    if len(out) != usize:
        raise UpxError(f"block decodes to {len(out)} bytes, {usize} stated")
    return out


def lzma_decompress(src: bytes, usize: int) -> bytes:
    """UPX's LZMA block: 2 property bytes (pb | (lc+lp)<<3, lc | lp<<4), then a raw LZMA stream without header."""
    if len(src) < 3:
        raise UpxError("LZMA block too short")
    pb, lp, lc = src[0] & 7, src[1] >> 4, src[1] & 15
    if pb >= 5 or lp >= 5 or lc >= 9 or (src[0] >> 3) != lc + lp:
        raise UpxError("bad LZMA properties")
    if lc + lp > 4:
        raise UpxUnsupported(f"LZMA literal bits lc={lc} lp={lp} exceed what the lzma module decodes")
    dict_size = max(1 << 12, 1 << max(0, (usize - 1).bit_length()))
    flt = [{"id": lzma.FILTER_LZMA1, "dict_size": min(dict_size, 1 << 28), "lc": lc, "lp": lp, "pb": pb}]
    try:
        d = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=flt)
        out = d.decompress(src[2:], max_length=usize)
    except (lzma.LZMAError, ValueError) as e:
        raise UpxError(f"LZMA block damaged: {e}") from None
    if len(out) != usize:
        raise UpxError(f"LZMA block decodes to {len(out)} bytes, {usize} stated")
    return out


def decompress_block(method: int, src: bytes, usize: int) -> bytes:
    if method in _NRV:
        return nrv_decompress(method, src, usize)
    if method == M_LZMA:
        return lzma_decompress(src, usize)
    if method == M_DEFLATE:
        try:
            d = zlib.decompressobj(-15)
            out = d.decompress(src, usize)
        except zlib.error as e:
            raise UpxError(f"deflate block damaged: {e}") from None
        if len(out) != usize:
            raise UpxError("deflate block has the wrong length")
        return out
    raise UpxUnsupported(f"compression method {METHOD_NAMES.get(method, method)}")


# ------------------------------------------------------------------------------------------------- filters
# id -> (min buffer length, max buffer length or 0): UPX leaves a buffer outside these untouched
_FILTER_LIMITS = {}
for _i in list(range(0x01, 0x0F)):
    _FILTER_LIMITS[_i] = (4, 0)
for _i in list(range(0x11, 0x1F)):
    _FILTER_LIMITS[_i] = (6, 0)
for _i in (0x24, 0x25, 0x26, 0x36, 0x46, 0x49):
    _FILTER_LIMITS[_i] = (6, 0x00FFFFFF)
_FILTER_LIMITS[0x50] = (8, 0x01FFFFFF)
_FILTER_LIMITS[0x51] = (8, 0x01FFFFFF)
_FILTER_LIMITS[0x52] = (8, 0x03FFFFFF)
_FILTER_LIMITS[0xD0] = (8, 0)

_CALL_E8 = re.compile(rb"\xe8")
_CALL_E9 = re.compile(rb"\xe9")
_CALL_E8E9 = re.compile(rb"[\xe8\xe9]")
_CALL_E8E9_JCC = re.compile(rb"[\xe8\xe9]|(?<=\x0f)[\x80-\x8f]")


def _cto_unfilter(buf: bytearray, cto: int, addvalue: int, pat: re.Pattern, jcc: bool) -> None:
    """u_cto32_* / u_ctoj32_* / u_ctok32_*: a marked call (first operand byte == cto) holds the absolute target
    big-endian with cto on top; turn it back into the relative little-endian displacement."""
    size5 = len(buf) - 5
    ctop = cto << 24
    pos = 0
    lastcall = 0
    search = pat.search
    while pos < size5:
        m = search(buf, pos, size5)
        if m is None:
            return
        ic = m.start()
        if jcc and 0x80 <= buf[ic] <= 0x8F and ic == lastcall:  # a Jcc right behind a call is not a branch of its own
            pos = ic + 1
            continue
        if buf[ic + 1] == cto:
            jc = int.from_bytes(buf[ic + 1:ic + 5], "big")
            buf[ic + 1:ic + 5] = ((jc - ic - 1 - addvalue - ctop) & 0xFFFFFFFF).to_bytes(4, "little")
            ic += 4
            lastcall = ic + 1
        pos = ic + 1


def _ct32_unfilter(buf: bytearray, pat: re.Pattern, get: str, put: str, addvalue: int) -> None:
    """u_ct32_*: operand = 0 - position - addvalue + operand, endianness per variant."""
    b_end = len(buf) - 5
    pos = 0
    while pos < b_end:
        m = pat.search(buf, pos, b_end)
        if m is None:
            return
        a = m.start() + 1
        v = int.from_bytes(buf[a:a + 4], get)
        buf[a:a + 4] = ((v - a - addvalue) & 0xFFFFFFFF).to_bytes(4, put)
        pos = a + 4


def unfilter(fid: int, buf: bytearray, cto: int, addvalue: int = 0) -> None:
    """Undo UPX filter ``fid`` in place. Unsupported ids raise UpxUnsupported."""
    if fid == 0:
        return
    lim = _FILTER_LIMITS.get(fid)
    if lim is None:
        raise UpxUnsupported(f"filter {fid:#04x}")
    n = len(buf)
    if n < lim[0] or (lim[1] and n > lim[1]):
        return
    if fid in (0x24, 0x25, 0x26, 0x36, 0x46, 0x49):
        pat = {0x24: _CALL_E8, 0x25: _CALL_E9}.get(fid, _CALL_E8E9)
        jcc = fid == 0x49
        _cto_unfilter(buf, cto, addvalue, _CALL_E8E9_JCC if jcc else pat, jcc)
    elif 0x11 <= fid <= 0x19:
        pat = (_CALL_E8, _CALL_E9, _CALL_E8E9)[(fid - 0x11) % 3]
        kind = (fid - 0x11) // 3  # 0 plain, 1 bswap le->be, 2 bswap be->le
        get, put = (("little", "little"), ("big", "little"), ("little", "big"))[kind]
        _ct32_unfilter(buf, pat, get, put, addvalue)
    elif fid in (0x50, 0x51, 0x52):
        for a in range(0, n - 4, 4):
            if fid == 0x50:
                if buf[a + 3] & 0x0F == 0x0B:
                    v = (int.from_bytes(buf[a:a + 3], "little") - a // 4 - addvalue) & 0xFFFFFF
                    buf[a:a + 3] = v.to_bytes(3, "little")
            elif fid == 0x51:
                if buf[a] & 0x0F == 0x0B:
                    v = (int.from_bytes(buf[a + 1:a + 4], "big") - a // 4 - addvalue) & 0xFFFFFF
                    buf[a + 1:a + 4] = v.to_bytes(3, "big")
            elif buf[a + 3] & 0x7C == 0x14:
                w = int.from_bytes(buf[a:a + 4], "little")
                v = ((w & 0x03FFFFFF) - a // 4) & 0x03FFFFFF
                buf[a:a + 4] = ((w & 0xFC000000) | v).to_bytes(4, "little")
    elif fid == 0xD0:
        size4 = min(n - 4, 0x400000)
        for ic in range(0, size4 + 1, 4):
            word = int.from_bytes(buf[ic:ic + 4], "big")
            if word >> 26 == 18 and ((word >> 22) & 0xF) == cto:
                jc = word & 0x003FFFFC
                buf[ic:ic + 4] = ((word & 0xFC000003) | ((jc - ic - addvalue) & 0x03FFFFFC)).to_bytes(4, "big")
    else:
        raise UpxUnsupported(f"filter {fid:#04x}")


# --------------------------------------------------------------------------------------------- pack header
class PackHeader:
    __slots__ = ("offset", "version", "format", "method", "level", "u_adler", "c_adler", "u_len", "c_len",
                 "u_file_size", "filter", "filter_cto", "n_mru", "size", "big_endian")

    def __repr__(self) -> str:
        return "PackHeader(" + ", ".join(f"{k}={getattr(self, k, None)}" for k in self.__slots__) + ")"


def parse_packheader(buf: bytes, at: int, strict: bool = True) -> PackHeader | None:
    """The 32-byte (or older, shorter) PackHeader at ``buf[at:]``, validated by its checksum; None if it is not one."""
    if buf[at:at + 4] != UPX_MAGIC or at + 8 > len(buf):
        return None
    version, fmt = buf[at + 4], buf[at + 5]
    if version <= 3:
        size = 24
    elif version <= 9:
        size = 20 if fmt in (1, 2) else 25 if fmt in (3, 4) else 28
    else:
        size = 22 if fmt in (1, 2) else 27 if fmt in (3, 4) else 32
    if at + size > len(buf):
        return None
    p = buf[at:at + size]
    h = PackHeader()
    h.offset, h.version, h.format, h.method, h.level, h.size = at, version, fmt, p[6], p[7] & 15, size
    h.n_mru = 0
    h.filter_cto = 0
    h.big_endian = fmt >= 128
    if strict and version > 9 and p[size - 1] != sum(p[4:size - 1]) % 251:
        return None
    if fmt >= 128 and size == 32:
        u_len, c_len, u_adler, c_adler, u_file = struct.unpack_from(">IIIII", p, 8)
        off_filter = 28
    elif fmt in (1, 2):  # dos com/sys
        u_adler, c_adler = struct.unpack_from("<II", p, 8)
        u_len, c_len = struct.unpack_from("<HH", p, 16)
        u_file, off_filter = u_len, 20
    elif fmt in (3, 4):  # dos exe
        u_adler, c_adler = struct.unpack_from("<II", p, 8)
        u_len = int.from_bytes(p[16:19], "little")
        c_len = int.from_bytes(p[19:22], "little")
        u_file = int.from_bytes(p[22:25], "little")
        off_filter = 25
    elif size >= 32:
        u_adler, c_adler, u_len, c_len, u_file = struct.unpack_from("<IIIII", p, 8)
        off_filter = 28
    else:
        return None
    h.u_adler, h.c_adler, h.u_len, h.c_len, h.u_file_size = u_adler, c_adler, u_len, c_len, u_file
    if size == 32:
        h.filter_cto = p[29]
        h.n_mru = p[30] + 1 if p[30] else 0
    h.filter = p[off_filter] if version >= 10 else 0
    if c_len < 2 or u_len < 2:
        return None
    return h


def find_packheader(data: bytes, hi: int, lo: int = 0, strict: bool = True) -> PackHeader | None:
    """Search ``data[lo:hi]`` backwards for a valid PackHeader."""
    i = data.rfind(UPX_MAGIC, lo, hi)
    while i >= 0:
        h = parse_packheader(data, i, strict)
        if h is not None:
            return h
        i = data.rfind(UPX_MAGIC, lo, i)
    return None


# ------------------------------------------------------------------------------------------------ ELF
PT_LOAD, PT_DYNAMIC = 1, 2
PF_X = 1
EM_386 = 3
ET_EXEC = 2


class ElfUnpacked:
    __slots__ = ("data", "method", "filters", "blocks", "checksum_ok", "arch", "end_marker")

    def __init__(self):
        self.data = b""
        self.method = 0
        self.filters: set[int] = set()
        self.blocks = 0
        self.checksum_ok = True
        self.arch = ""
        self.end_marker = False


_ARCH = {3: "x86", 62: "x86_64", 40: "arm", 183: "aarch64", 8: "mips", 20: "ppc", 21: "ppc64", 4: "m68k"}


def _stub_header(data: bytes) -> tuple:
    """(is64, byte-order prefix, ehsize, phsize, e_type, e_machine, e_entry, e_phnum) of the packed stub's ELF header."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise UpxError("not an ELF file")
    is64 = data[4] == 2
    be = data[5] == 2
    if data[4] not in (1, 2) or data[5] not in (1, 2):
        raise UpxError("bad ELF class or byte order")
    e = ">" if be else "<"
    ehsize = 64 if is64 else 52
    phsize = 56 if is64 else 32
    if is64:
        e_type, e_machine = struct.unpack_from(e + "HH", data, 16)
        e_entry, e_phoff = struct.unpack_from(e + "QQ", data, 24)
        e_phnum = struct.unpack_from(e + "H", data, 56)[0]
    else:
        e_type, e_machine = struct.unpack_from(e + "HH", data, 16)
        e_entry, e_phoff = struct.unpack_from(e + "II", data, 24)
        e_phnum = struct.unpack_from(e + "H", data, 44)[0]
    if e_phoff != ehsize:
        raise UpxError("program headers are not contiguous with the ELF header")
    # a packed shared object keeps its PT_DYNAMIC (the dynamic loader needs it); those are rebuilt differently
    for j in range(min(e_phnum, 64)):
        if struct.unpack_from(e + "I", data, ehsize + j * phsize)[0] == PT_DYNAMIC:
            raise UpxUnsupported("UPX-packed shared object (PT_DYNAMIC kept in the stub)")
    return is64, e, ehsize, phsize, e_type, e_machine, e_entry, e_phnum


class _Blocks:
    """The packed block stream after p_info (b_info header + block, repeated), read in order, with the running
    Adler-32 sums of the compressed and the uncompressed bytes."""

    def __init__(self, data: bytes, e: str, szb: int, blocksize: int, ph: PackHeader, res: ElfUnpacked, start: int):
        self.data, self.e, self.szb, self.blocksize, self.ph, self.res = data, e, szb, blocksize, ph, res
        self.pos = start
        self.c_adler = 1
        self.u_adler = 1

    def read(self, first_exec_hdr: bool) -> bytearray:
        data, e, szb, ph, res = self.data, self.e, self.szb, self.ph, self.res
        pos = self.pos
        if pos + szb > len(data):
            raise UpxError("block header runs past the file")
        sz_unc, sz_cpr = struct.unpack_from(e + "II", data, pos)
        method = ftid = cto = 0
        if szb == 12:
            method, ftid, cto = data[pos + 8], data[pos + 9], data[pos + 10]
        if sz_unc == 0 or sz_cpr == 0:
            raise UpxError("zero-sized block before the end of the data")
        if sz_cpr > sz_unc or sz_unc > self.blocksize:
            raise UpxError("block sizes are inconsistent")
        if pos + szb + sz_cpr > len(data):
            raise UpxError("block data runs past the file")
        raw = data[pos + szb:pos + szb + sz_cpr]
        self.pos = pos + szb + sz_cpr
        self.c_adler = zlib.adler32(raw, self.c_adler)
        if sz_cpr < sz_unc:
            m = method if method in METHOD_NAMES else ph.method
            if m not in METHOD_NAMES or szb == 8:
                m = ph.method
            buf = bytearray(decompress_block(m, raw, sz_unc))
            res.method = m
            if szb == 12:
                if ftid:
                    unfilter(ftid, buf, cto)
                    res.filters.add(ftid)
            elif not first_exec_hdr and ph.filter:  # ancient per-file filter; the ELF header block is never filtered
                unfilter(ph.filter, buf, ph.filter_cto)
                res.filters.add(ph.filter)
        else:
            buf = bytearray(raw)
        self.u_adler = zlib.adler32(buf, self.u_adler)
        res.blocks += 1
        return buf

    def extent(self, out: bytearray, offset: int, wanted: int, first_pf_x: bool) -> None:
        """Blocks until ``wanted`` bytes are written to ``out`` at ``offset``."""
        pos = offset
        fx = first_pf_x
        while wanted:
            buf = self.read(fx)
            fx = False
            if len(buf) > wanted:
                raise UpxError("block overruns its extent")
            if pos + len(buf) > len(out):
                raise UpxError("block writes past the original file size")
            out[pos:pos + len(buf)] = buf
            pos += len(buf)
            wanted -= len(buf)

    def plausible(self, pos: int, want: int) -> bool:
        """A block header at ``pos`` that could start a gap of ``want`` bytes."""
        if pos + self.szb > len(self.data):
            return False
        su, sc = struct.unpack_from(self.e + "II", self.data, pos)
        return 0 < sc <= su <= min(self.blocksize, want) and pos + self.szb + sc <= len(self.data)


def _original_phdrs(first: bytearray, data: bytes, e: str, is64: bool, ehsize: int, phsize: int) -> list[tuple]:
    """(p_type, p_offset, p_filesz, p_flags) of the original ELF, from its header block."""
    if len(first) < ehsize or first[:4] != b"\x7fELF":
        raise UpxError("first block is not an ELF header")
    if (first[4], first[5]) != (data[4], data[5]):
        raise UpxError("unpacked ELF class does not match the stub")
    u_phnum = struct.unpack_from(e + "H", first, 56 if is64 else 44)[0]
    if ehsize + u_phnum * phsize > len(first) or u_phnum > 64:
        raise UpxError("bad program header count in the original ELF")
    phdrs = []
    for j in range(u_phnum):
        o = ehsize + j * phsize
        if is64:
            p_type, p_flags, p_offset, _va, _pa, p_filesz = struct.unpack_from(e + "IIQQQQ", first, o)
        else:
            p_type, p_offset, _va, _pa, p_filesz, _ms, p_flags = struct.unpack_from(e + "IIIIIII", first, o)
        phdrs.append((p_type, p_offset, p_filesz, p_flags))
    return phdrs


def _load_gaps(phdrs: list[tuple], orig_size: int) -> list[tuple[int, int]]:
    """(offset, size) of the bytes after each PT_LOAD up to the next PT_LOAD (or the end of the file)."""
    gaps = []
    for k, (t, off, filesz, _flags) in enumerate(phdrs):
        if t != PT_LOAD:
            continue
        hi = off + filesz
        lo = orig_size
        if lo < hi:
            raise UpxError("PT_LOAD beyond the original size")
        for j, (t2, off2, _f, _fl) in enumerate(phdrs):
            if j != k and t2 == PT_LOAD and ((off2 - hi) & 0xFFFFFFFF) < ((lo - hi) & 0xFFFFFFFF) and off2 >= hi:
                lo = off2
        if lo - hi:
            gaps.append((hi, lo - hi))
    return gaps


def _first_load_va(data: bytes, e: str, is64: bool, ehsize: int, phsize: int, e_phnum: int) -> int:
    for j in range(min(e_phnum, 64)):
        o = ehsize + j * phsize
        if struct.unpack_from(e + "I", data, o)[0] == PT_LOAD:
            return struct.unpack_from(e + ("Q" if is64 else "I"), data, o + (16 if is64 else 8))[0]
    return 0


def unpack_elf(data: bytes, ph: PackHeader, limit: int) -> ElfUnpacked:
    """Rebuild the original ELF from a UPX-packed Linux executable (``data`` is the whole packed file)."""
    is64, e, ehsize, phsize, e_type, e_machine, e_entry, e_phnum = _stub_header(data)
    # overlay_offset: after the PackHeader; it points at p_info (the 12 bytes after l_info)
    ov_at = ph.offset + ph.size
    if ov_at + 4 > len(data):
        raise UpxError("no overlay offset after the PackHeader")
    overlay = struct.unpack_from(e + "I", data, ov_at)[0]
    if not 12 <= overlay <= len(data) - 12:
        raise UpxError("overlay offset outside the file")
    if data[overlay - 8:overlay - 4] != UPX_MAGIC:
        raise UpxError("l_info magic missing")
    p_progid, orig_size, blocksize = struct.unpack_from(e + "III", data, overlay)
    if orig_size < ehsize or orig_size > limit or orig_size > HARD_OUT_CAP:
        raise UpxError(f"implausible original size {orig_size}")
    if orig_size > max(1 << 20, len(data) * 400):
        raise UpxError(f"original size {orig_size} is out of proportion to the packed file")
    if len(data) > orig_size or blocksize > orig_size or blocksize == 0:
        raise UpxError("p_info is inconsistent")
    old_binfo = (e_machine == EM_386 and e_entry < 0x401180 and (e_type == ET_EXEC if not is64 else True))
    szb = 8 if old_binfo else 12
    res = ElfUnpacked()
    res.arch = _ARCH.get(e_machine, f"machine-{e_machine}")
    # the first block is the original ELF header + program headers; it is read again below as part of its extent
    phdrs = _original_phdrs(_Blocks(data, e, szb, blocksize, ph, ElfUnpacked(), overlay + 12).read(True),
                            data, e, is64, ehsize, phsize)
    blocks = _Blocks(data, e, szb, blocksize, ph, res, overlay + 12)
    out = bytearray(orig_size)
    first_pf_x = True
    for t, off, filesz, flags in phdrs:
        if t != PT_LOAD:
            continue
        if off + filesz > orig_size:
            raise UpxError("PT_LOAD extends past the original file")
        if flags & PF_X:
            blocks.extent(out, off, filesz, first_pf_x)
            first_pf_x = False
        else:
            blocks.extent(out, off, filesz, False)
    load_va = _first_load_va(data, e, is64, ehsize, phsize, e_phnum)
    lsize = struct.unpack_from(e + "H", data, overlay - 12 + 8)[0]
    gaps = _load_gaps(phdrs, orig_size)
    # The decompression stub sits between the PT_LOAD blocks and the gap blocks unless it is at the end of the file
    # (UPX's own test: the entry point's distance from the load address plus the stub against the file size; newer
    # UPX changed it for PIE files, so the block header that follows settles it).
    stub_first = (((e_entry - load_va) & 0xFFFFFFFF) + ((lsize + 3) & ~3) + ph.size + 4) < ((len(data) + 3) & ~3)
    if gaps:
        skipped = ((blocks.pos + 3) & ~3) + lsize
        order = (skipped, blocks.pos) if stub_first else (blocks.pos, skipped)
        for cand in order:
            if blocks.plausible(cand, gaps[0][1]):
                blocks.pos = cand
                break
    elif stub_first:
        blocks.pos = ((blocks.pos + 3) & ~3) + lsize
    for hi, size in gaps:
        blocks.extent(out, hi, size, False)
    # end marker: zero-size b_info followed by the magic
    pos = blocks.pos
    if pos + szb <= len(data):
        sz_unc = struct.unpack_from(e + "I", data, pos)[0]
        res.end_marker = sz_unc == 0 and data[pos + 4:pos + 8] == UPX_MAGIC
    res.checksum_ok = (blocks.c_adler == ph.c_adler and blocks.u_adler == ph.u_adler)
    res.data = bytes(out)
    return res
