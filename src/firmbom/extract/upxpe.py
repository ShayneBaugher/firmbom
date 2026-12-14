"""UPX-packed PE32 / PE32+ executables, rebuilt (after UPX 3.x ``PeFile::unpack0``).

Layout of a packed file: sections UPX0 (empty, the unpack target), UPX1 (stub + the PackHeader, found in the 1 KiB
after ``UPX1.rawdata - 64``, then the compressed image) and UPX2 (a compact import table and the stub's data), and
optionally a fourth section with the resources UPX left uncompressed. The decompressed image holds the original
sections laid out by RVA, followed by "extra info": the original PE header, the original section table, the compact
import table, the optimised relocations and (3.0x) the icon-directory count; the last 4 bytes of the image point
at it.

Rebuilt here: the DOS stub, header and section table, section data (with the CTO / call filters undone), imports
(DLL and function names, thunks) and relocations (including the 16-bit ones). Not rebuilt, and reported in
``notes``: the resource directory of files with an uncompressed resource section, and exports that were moved.
Both Adler-32 sums of the PackHeader are checked.
"""

from __future__ import annotations

import struct
import zlib

from .upxlib import (HARD_OUT_CAP, METHOD_NAMES, UPX_MAGIC, UpxError, UpxUnsupported, decompress_block,
                     parse_packheader, unfilter)

DD_EXPORT, DD_IMPORT, DD_RESOURCE, DD_RELOC, DD_DEBUG, DD_BOUND, DD_IAT = 0, 1, 2, 5, 6, 11, 12
RELOCS_STRIPPED = 1
WINCE_ARM = 21
MAX_DLLS = 4096


class PeUnpacked:
    __slots__ = ("data", "checksum_ok", "arch", "filters", "notes", "method")

    def __init__(self):
        self.notes: list[str] = []
        self.filters: set[int] = set()


def _align(n: int, a: int) -> int:
    return (n + a - 1) // a * a if a else n


def _cstr(buf, pos: int) -> bytes:
    if not 0 <= pos < len(buf):
        raise UpxError("name outside the data")
    end = buf.find(b"\0", pos)
    if end < 0:
        raise UpxError("unterminated name")
    return bytes(buf[pos:end])


def _sections(data, at: int, n: int):
    out = []
    for i in range(n):
        o = at + 40 * i
        if o + 40 > len(data):
            raise UpxError("section table outside the file")
        vsize, vaddr, size, raw = struct.unpack_from("<IIII", data, o + 8)
        out.append({"name": bytes(data[o:o + 8]), "vsize": vsize, "vaddr": vaddr, "size": size, "raw": raw})
    return out


def _put(obuf: bytearray, idx: int, b: bytes) -> None:
    if idx < 0 or idx + len(b) > len(obuf):
        raise UpxError("rebuilt data outside the image")
    obuf[idx:idx + len(b)] = b


# --------------------------------------------------------------------------------------------------- relocations
def _unoptimize_relocs(obuf: bytearray, pos: int, bits: int):
    """(offsets in the image, position after the list); the words at these offsets were stored byte-swapped."""
    p = pos
    n = len(obuf)
    w = bits // 8
    offs = []
    jc = 0xFFFFFFFC
    while True:
        if p >= n:
            raise UpxError("relocation list is not terminated")
        b = obuf[p]
        if b == 0:
            break
        if b < 0xF0:
            jc = (jc + b) & 0xFFFFFFFF
        else:
            if p + 3 > n:
                raise UpxError("relocation list is cut off")
            dif = (b & 0x0F) * 0x10000 + int.from_bytes(obuf[p + 1:p + 3], "little")
            p += 2
            if dif == 0:
                if p + 5 > n:
                    raise UpxError("relocation list is cut off")
                dif = int.from_bytes(obuf[p + 1:p + 5], "little")
                p += 4
            jc = (jc + dif) & 0xFFFFFFFF
        if jc + w > n:
            raise UpxError("relocation outside the image")
        offs.append(jc)
        obuf[jc:jc + w] = bytes(obuf[jc:jc + w])[::-1]
        p += 1
    return offs, p + 1


def _build_relocs(entries: list[tuple[int, int]]) -> bytes:
    """Standard base-relocation blocks (one per 4 KiB page) from (rva, type) pairs."""
    out = bytearray()
    page = None
    ents: list[int] = []

    def flush():
        if page is None:
            return
        if len(ents) & 1:
            ents.append(0)
        out.extend(struct.pack("<II", page, 8 + 2 * len(ents)))
        for e in ents:
            out.extend(struct.pack("<H", e))

    for rva, typ in sorted(set(entries)):
        pg = rva & ~0xFFF
        if pg != page:
            flush()
            page, ents = pg, []
        ents.append((typ << 12) | (rva & 0xFFF))
    flush()
    return bytes(out)


def _rebuild_relocs(obuf: bytearray, ep: int, rvamin: int, imagebase: int, bits: int, dd_rva: int, dd_size: int,
                    flags: int):
    """(new extra-info position, relocation table bytes or None)."""
    if not dd_rva or not dd_size or flags & RELOCS_STRIPPED:
        return ep, None
    if dd_size == 8:
        return ep, b"\0\0\0\0\x08\0\0\0"
    if ep + 5 > len(obuf):
        raise UpxError("extra info is cut off")
    rpos = struct.unpack_from("<I", obuf, ep)[0]
    big = obuf[ep + 4]
    ep += 5
    offs, q = _unoptimize_relocs(obuf, rpos, bits)
    entries: list[tuple[int, int]] = []
    if big & 6:
        def words():
            nonlocal q
            while True:
                if q + 4 > len(obuf):
                    raise UpxError("16-bit relocation list is cut off")
                v = struct.unpack_from("<I", obuf, q)[0]
                q += 4
                if v == 0:
                    return
                yield v

        for v in words():
            entries.append((v + rvamin, 2 if big & 4 else 1))
        if big & 6 == 6:
            for v in words():
                entries.append((v + rvamin, 1))
    mask = (1 << bits) - 1
    w = bits // 8
    for off in offs:
        v = int.from_bytes(obuf[off:off + w], "little")
        obuf[off:off + w] = ((v + imagebase + rvamin) & mask).to_bytes(w, "little")
        entries.append((rvamin + off, 3 if bits == 32 else 10))
    return ep, _build_relocs(entries)


# ------------------------------------------------------------------------------------------------------- imports
def _read_import_list(obuf: bytearray, idata: int):
    """The compact import list: per DLL (name offset, IAT offset, entries); entry = ("name", bytes) | ("ord", n) |
    ("raw", offset of a thunk value)."""
    n = len(obuf)
    p = idata
    dlls = []
    while True:
        if p + 4 > n:
            raise UpxError("import list is cut off")
        if struct.unpack_from("<I", obuf, p)[0] == 0:
            return dlls
        if len(dlls) >= MAX_DLLS or p + 8 > n:
            raise UpxError("import list is damaged")
        dname, iat = struct.unpack_from("<II", obuf, p)
        p += 8
        ents = []
        while True:
            if p >= n:
                raise UpxError("import list is cut off")
            b = obuf[p]
            if b == 0:
                break
            if b == 1:
                name = _cstr(obuf, p + 1)
                ents.append(("name", name))
                p += 1 + len(name) + 1
            elif b == 0xFF:
                if p + 3 > n:
                    raise UpxError("import list is cut off")
                ents.append(("ord", int.from_bytes(obuf[p + 1:p + 3], "little")))
                p += 3
            else:
                if p + 5 > n:
                    raise UpxError("import list is cut off")
                ents.append(("raw", struct.unpack_from("<I", obuf, p + 1)[0]))
                p += 5
        dlls.append((dname, iat, ents))
        p += 1


def _rebuild_imports(obuf: bytearray, ep: int, rvamin: int, imp: bytes, imp_base: int, dd_rva: int, dd_size: int,
                     width: int, set_oft: bool) -> int:
    if dd_rva == 0 or dd_size <= 20:
        return ep
    if ep + 8 > len(obuf):
        raise UpxError("extra info is cut off")
    idata, inames = struct.unpack_from("<II", obuf, ep)
    ep += 8
    ord_mask = 1 << (8 * width - 1)
    wmask = (1 << (8 * width)) - 1
    dlls = _read_import_list(obuf, idata)
    names = [_cstr(imp, imp_base + d[0]) for d in dlls]
    sdll = (sum(len(x) + 1 for x in names) + 1) & ~1
    im = dd_rva - rvamin
    dllpos = inames - rvamin
    npos = dllpos + sdll
    nstart = npos
    for (dname, iat, ents), nm in zip(dlls, names):
        iatoffs = (iat + rvamin) & 0xFFFFFFFF
        if inames:
            _put(obuf, dllpos, nm + b"\0")
            _put(obuf, im + 12, struct.pack("<I", dllpos + rvamin))
            dllpos += len(nm) + 1
        else:
            at = struct.unpack_from("<I", obuf, im + 12)[0] - rvamin
            _put(obuf, at, nm + b"\0")
        _put(obuf, im + 16, struct.pack("<I", iatoffs))
        if set_oft:
            _put(obuf, im, struct.pack("<I", iatoffs))
        pos = iatoffs - rvamin
        for kind, a in ents:
            if kind == "name":
                if inames:
                    if (npos - nstart) & 1:
                        npos -= 1
                    _put(obuf, npos + 2, a + b"\0")
                    val = npos + rvamin
                    npos += 2 + len(a) + 1
                else:  # the thunk still holds the original hint/name RVA: write the name there
                    if pos < 0 or pos + width > len(obuf):
                        raise UpxError("import thunk outside the image")
                    val = int.from_bytes(obuf[pos:pos + width], "little")
                    _put(obuf, (val & 0x7FFFFFFF) + 2 - rvamin, a + b"\0")
            elif kind == "ord":
                val = a + ord_mask
            else:
                o = imp_base + a
                if o < 0 or o + width > len(imp):
                    raise UpxError("import thunk outside the data")
                val = int.from_bytes(imp[o:o + width], "little")
            _put(obuf, pos, (val & wmask).to_bytes(width, "little"))
            pos += width
        _put(obuf, pos, bytes(width))
        im += 20
    return ep


# ------------------------------------------------------------------------------------------------------ unpacker
def unpack_pe(data: bytes, limit: int) -> PeUnpacked:
    n = len(data)
    if n < 0x200 or data[:2] != b"MZ":
        raise UpxError("not a PE file")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if pe + 24 > n or data[pe:pe + 4] != b"PE\0\0":
        raise UpxError("no PE header")
    magic = struct.unpack_from("<H", data, pe + 24)[0]
    if magic not in (0x10B, 0x20B):
        raise UpxError("unknown PE optional-header magic")
    plus = magic == 0x20B
    hsize, dd0, ptr = (264, 136, 8) if plus else (248, 120, 4)
    machine, nsec = struct.unpack_from("<HH", data, pe + 4)
    if pe + hsize > n:
        raise UpxError("PE header is cut off")
    if nsec not in (3, 4):
        raise UpxUnsupported(f"{nsec} sections: not the UPX layout")
    isec = _sections(data, pe + hsize, nsec)
    if not isec[0]["name"].startswith(b"UPX") or isec[2]["size"] == 0:
        raise UpxUnsupported("sections are not UPX0/UPX1/UPX2")
    filealign = struct.unpack_from("<I", data, pe + 60)[0]
    if filealign == 0:
        raise UpxError("zero file alignment")
    start = isec[1]["raw"] - 64
    ph = None
    if start >= 0:
        pos = data.find(UPX_MAGIC, start, start + 1024)
        while pos >= 0 and ph is None:
            ph = parse_packheader(data, pos)
            if ph is None:
                pos = data.find(UPX_MAGIC, pos + 1, start + 1024)
    if ph is None:
        raise UpxError("no PackHeader before the compressed section")
    if ph.method not in METHOD_NAMES:
        raise UpxUnsupported(f"compression method {ph.method}")
    out = PeUnpacked()
    out.method = METHOD_NAMES[ph.method]
    out.arch = {0x14C: "i386", 0x8664: "x86_64", 0x1C0: "arm", 0x1C2: "arm", 0xAA64: "aarch64"}.get(machine, hex(machine))
    if ph.u_len < 64 or ph.u_len > min(HARD_OUT_CAP, limit, max(1 << 20, 600 * ph.c_len)):
        raise UpxError("unpacked size is implausible for the packed size")
    blob_at = ph.offset + ph.size
    blob = data[blob_at:blob_at + ph.c_len]
    if len(blob) != ph.c_len:
        raise UpxError("compressed data is cut off")
    c_ok = zlib.adler32(blob) & 0xFFFFFFFF == ph.c_adler
    obuf = bytearray(decompress_block(ph.method, blob, ph.u_len))
    u_ok = zlib.adler32(obuf) & 0xFFFFFFFF == ph.u_adler
    skip = struct.unpack_from("<I", obuf, ph.u_len - 4)[0]
    if skip + hsize > ph.u_len:
        raise UpxError("bad extra-info offset")
    oh = bytearray(obuf[skip:skip + hsize])
    if oh[:4] != b"PE\0\0":
        raise UpxError("extra info does not start with a PE header")
    ep = skip + hsize
    objs = struct.unpack_from("<H", oh, 6)[0]
    if not 1 <= objs <= 96 or ep + 40 * objs > ph.u_len:
        raise UpxError("bad original section count")
    osec = _sections(obuf, ep, objs)
    osec_raw = bytes(obuf[ep:ep + 40 * objs])
    ep += 40 * objs
    rvamin = osec[0]["vaddr"]

    def odd(i):
        return struct.unpack_from("<II", oh, dd0 + 8 * i)

    def setdd(i, a, s):
        struct.pack_into("<II", oh, dd0 + 8 * i, a, s)

    def idd(i):
        return struct.unpack_from("<II", data, pe + dd0 + 8 * i)

    codebase, codesize = struct.unpack_from("<I", oh, 44)[0], struct.unpack_from("<I", oh, 28)[0]
    imagebase = int.from_bytes(oh[52:52 + ptr], "little")
    flags = struct.unpack_from("<H", oh, 22)[0]
    if ph.filter:
        off = codebase - rvamin
        if off < 0 or off + codesize > len(obuf):
            raise UpxError("code area outside the image")
        area = bytearray(obuf[off:off + codesize])
        unfilter(ph.filter, area, ph.filter_cto, off)
        obuf[off:off + codesize] = area
        out.filters.add(ph.filter)
    s2 = isec[2]
    imp = data[s2["raw"]:s2["raw"] + s2["size"]]
    imp_base = idd(DD_IMPORT)[0] - s2["vaddr"]
    oi_rva, oi_size = odd(DD_IMPORT)
    ep = _rebuild_imports(obuf, ep, rvamin, imp, imp_base, oi_rva, oi_size, ptr, ph.format == WINCE_ARM)
    r_rva, r_size = odd(DD_RELOC)
    ep, rel = _rebuild_relocs(obuf, ep, rvamin, imagebase, 8 * ptr, r_rva, r_size, flags)
    if rel is not None:
        _put(obuf, r_rva - rvamin, rel)
        setdd(DD_RELOC, r_rva, len(rel))
    x_rva, x_size = odd(DD_EXPORT)
    if x_size and x_rva != idd(DD_EXPORT)[0]:
        out.notes.append("export table was moved by UPX and is not rebuilt")
        setdd(DD_EXPORT, 0, 0)
    if odd(DD_RESOURCE)[1] and idd(DD_RESOURCE)[1]:
        out.notes.append("resources were kept in a separate section and are not rebuilt")
        setdd(DD_RESOURCE, 0, 0)
    for i in (DD_DEBUG, DD_IAT, DD_BOUND):
        setdd(i, 0, 0)
    struct.pack_into("<I", oh, 84, rvamin)  # SizeOfHeaders
    struct.pack_into("<I", oh, 88, 0)  # CheckSum
    first = next((s["raw"] for s in osec if s["raw"]), None)
    if first is None:
        raise UpxError("original image has no file data")
    total = first
    for s in osec:
        if s["raw"]:
            total = max(total, s["raw"] + _align(s["size"], filealign))
    over_at = _align(isec[-1]["raw"] + isec[-1]["size"], filealign)
    overlay = data[over_at:] if over_at < n else b""
    if total + len(overlay) > limit or total > HARD_OUT_CAP or first < pe + hsize + len(osec_raw):
        raise UpxError("rebuilt file exceeds the size limit")
    res = bytearray(total)
    res[:pe] = data[:pe]
    res[pe:pe + hsize] = oh
    res[pe + hsize:pe + hsize + len(osec_raw)] = osec_raw
    for s in osec:
        if not s["raw"]:
            continue
        a = s["vaddr"] - rvamin
        chunk = bytes(obuf[a:a + _align(s["size"], filealign)]) if a >= 0 else b""
        res[s["raw"]:s["raw"] + len(chunk)] = chunk
    out.data = bytes(res) + overlay
    out.checksum_ok = bool(c_ok and u_ok)
    return out
