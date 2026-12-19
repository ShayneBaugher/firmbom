"""Extents of Mach-O, WebAssembly and COFF object files, for ``trailing.py`` (a container behind an executable).

Each function returns the length the file states for itself (``off`` is where it starts; the result is relative to
``off``), or None when its headers are inconsistent, cut short or past the end of the file. Only structures the layout
defines are read; nothing is guessed.

* Mach-O thin file (Apple ``mach-o/loader.h``, ``nlist.h``, ``reloc.h``): the header and its load commands, every
  segment (``fileoff + filesize``), the relocations of every section, the symbol table and string table, the dynamic
  symbol table's tables, the dyld info blobs and the linkedit data commands (code signature, function starts, exports
  trie, chained fixups, ...).
* Mach-O universal file (``mach-o/fat.h``): the architecture table and the end of every slice (32- and 64-bit tables); each
  slice must start with a Mach-O magic.
* WebAssembly module (https://webassembly.github.io/spec/core/binary/modules.html): the header and every section up to the
  first byte that is not a section header (section id, u32 LEB128 size) in the order the specification requires.
* COFF object file (Microsoft PE/COFF specification, "COFF File Header", "Section Table", "COFF Relocations",
  "COFF Symbol Table", "String Table"): the section raw data, relocations, line numbers, the symbol table and the string
  table. Only the machines of ``identify.MS_COFF_MACHINES`` (TI COFF has another layout and is not read).
"""

from __future__ import annotations

import struct
from typing import Any

from ..identify import MS_COFF_MACHINES

MAX_TABLE = 4 << 20
MAX_LOAD_COMMANDS = 1 << 16
MAX_SECTIONS = 1 << 16

_MACHO = {b"\xfe\xed\xfa\xce": (">", False), b"\xce\xfa\xed\xfe": ("<", False),
          b"\xfe\xed\xfa\xcf": (">", True), b"\xcf\xfa\xed\xfe": ("<", True)}
_LC_SEGMENT, _LC_SYMTAB, _LC_DYSYMTAB, _LC_SEGMENT_64 = 0x1, 0x2, 0xB, 0x19
_LINKEDIT_DATA = {0x1D, 0x1E, 0x26, 0x29, 0x2B, 0x2E, 0x80000033, 0x80000034}
_LC_DYLD_INFO = {0x22, 0x80000022}
_ZEROFILL = {0x1, 0xC, 0x12}


def _macho_extent(f: Any, off: int, size: int) -> int | None:
    f.seek(off)
    h = f.read(32)
    if len(h) < 28 or h[:4] not in _MACHO:
        return None
    e, is64 = _MACHO[h[:4]]
    if is64 and len(h) < 32:
        return None
    ncmds, sizeofcmds = struct.unpack_from(e + "II", h, 16)
    hdr = 32 if is64 else 28
    if not 1 <= ncmds <= MAX_LOAD_COMMANDS or not 8 <= sizeofcmds <= MAX_TABLE or hdr + sizeofcmds > size - off:
        return None
    f.seek(off + hdr)
    cmds = f.read(sizeofcmds)
    if len(cmds) < sizeofcmds:
        return None
    end = hdr + sizeofcmds
    pos = 0
    for _ in range(ncmds):
        if pos + 8 > sizeofcmds:
            return None
        cmd, cmdsize = struct.unpack_from(e + "II", cmds, pos)
        if cmdsize < 8 or cmdsize % 4 or pos + cmdsize > sizeofcmds:
            return None
        end = max(end, _command_end(e, is64, cmd, cmds[pos:pos + cmdsize]))
        pos += cmdsize
    return end if end <= size - off else None


def _command_end(e: str, is64: bool, cmd: int, c: bytes) -> int:
    """The furthest file offset one load command refers to (0 when it refers to none)."""
    end = 0
    if cmd == _LC_SEGMENT and len(c) >= 56 and not is64 or cmd == _LC_SEGMENT_64 and len(c) >= 72 and is64:
        if is64:
            fileoff, filesize = struct.unpack_from(e + "QQ", c, 40)
            nsects, hdr, sec = struct.unpack_from(e + "I", c, 64)[0], 72, 80
        else:
            fileoff, filesize = struct.unpack_from(e + "II", c, 32)
            nsects, hdr, sec = struct.unpack_from(e + "I", c, 48)[0], 56, 68
        end = fileoff + filesize
        for i in range(min(nsects, (len(c) - hdr) // sec)):
            b = hdr + i * sec
            reloff, nreloc = struct.unpack_from(e + "II", c, b + (56 if is64 else 48))
            if nreloc:
                end = max(end, reloff + nreloc * 8)
    elif cmd == _LC_SYMTAB and len(c) >= 24:
        symoff, nsyms, stroff, strsize = struct.unpack_from(e + "IIII", c, 8)
        end = max(symoff + nsyms * (16 if is64 else 12) if nsyms else 0, stroff + strsize if strsize else 0)
    elif cmd == _LC_DYSYMTAB and len(c) >= 80:
        v = struct.unpack_from(e + "18I", c, 8)
        tocoff, ntoc, modtaboff, nmodtab, extrefoff, nextref, indoff, nind, extreloff, nextrel, locreloff, nlocrel = v[6:]
        for o, n, w in ((tocoff, ntoc, 8), (modtaboff, nmodtab, 56 if is64 else 52), (extrefoff, nextref, 4),
                        (indoff, nind, 4), (extreloff, nextrel, 8), (locreloff, nlocrel, 8)):
            if n:
                end = max(end, o + n * w)
    elif cmd in _LINKEDIT_DATA and len(c) >= 16:
        dataoff, datasize = struct.unpack_from(e + "II", c, 8)
        end = dataoff + datasize if datasize else 0
    elif cmd in _LC_DYLD_INFO and len(c) >= 48:
        v = struct.unpack_from(e + "10I", c, 8)
        for o, n in zip(v[0::2], v[1::2]):
            if n:
                end = max(end, o + n)
    return end


def _fat_extent(f: Any, off: int, size: int) -> int | None:
    f.seek(off)
    h = f.read(8)
    if len(h) < 8 or h[:4] not in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        return None
    wide = h[3] == 0xBF
    n, = struct.unpack_from(">I", h, 4)
    esz = 32 if wide else 20
    if not 1 <= n < 32 or 8 + n * esz > size - off:
        return None
    t = f.read(n * esz)
    if len(t) < n * esz:
        return None
    end = 8 + n * esz
    for i in range(n):
        if wide:
            o, ln, align = struct.unpack_from(">QQI", t, i * esz + 8)
        else:
            o, ln, align = struct.unpack_from(">III", t, i * esz + 8)
        if o < 8 + n * esz or ln < 28 or align > 30 or o + ln > size - off:
            return None
        f.seek(off + o)
        head = f.read(8)  # a slice is a Mach-O file, or a static library (``lipo`` joins both)
        if head[:4] not in _MACHO and head != b"!<arch>\n":
            return None
        end = max(end, o + ln)
    return end


def macho_extent(f: Any, off: int, size: int) -> int | None:
    f.seek(off)
    magic = f.read(4)
    return _fat_extent(f, off, size) if magic[:3] == b"\xca\xfe\xba" else _macho_extent(f, off, size)


# --------------------------------------------------------------------------------------------------- WebAssembly
_WASM_RANK = {1: 1, 2: 2, 3: 3, 4: 4, 5: 5, 13: 6, 6: 7, 7: 8, 8: 9, 9: 10, 12: 11, 10: 12, 11: 13}


def wasm_extent(f: Any, off: int, size: int) -> int | None:
    f.seek(off)
    h = f.read(8)
    if len(h) < 8 or h[:4] != b"\0asm" or h[4:] != b"\1\0\0\0":  # the core module, version 1
        return None
    pos, last = 8, 0
    total = size - off
    while pos < total:
        f.seek(off + pos)
        head = f.read(6)
        if not head:
            break
        sid = head[0]
        ln = shift = used = 0
        for b in head[1:]:  # a u32 LEB128: at most five bytes, the last without the continuation bit
            used += 1
            ln |= (b & 0x7F) << shift
            shift += 7
            if not b & 0x80:
                break
        else:
            break
        if shift > 35 or ln >= 1 << 32:
            break
        end = pos + 1 + used + ln
        rank = _WASM_RANK.get(sid)
        if end > total or (sid != 0 and (rank is None or rank <= last)) or sid > 13:
            break
        last = rank or last
        pos = end
    return pos if pos > 8 else None


# ------------------------------------------------------------------------------------------------- COFF objects
def coff_extent(f: Any, off: int, size: int) -> int | None:
    f.seek(off)
    h = f.read(20)
    if len(h) < 20:
        return None
    machine, nsec, _stamp, symptr, nsyms, optsz, _chars = struct.unpack_from("<HHIIIHH", h)
    total = size - off
    if machine not in MS_COFF_MACHINES or not 1 <= nsec <= MAX_SECTIONS or optsz > 1024:
        return None
    table = 20 + optsz
    if table + 40 * nsec > total or 40 * nsec > MAX_TABLE:
        return None
    f.seek(off + table)
    sec = f.read(40 * nsec)
    if len(sec) < 40 * nsec:
        return None
    end = table + 40 * nsec
    for i in range(nsec):
        rawsz, rawptr, relptr, lineptr, nrel, nline, chars = struct.unpack_from("<8xIIIIHHI", sec, i * 40 + 8)
        if rawsz and rawptr:
            end = max(end, rawptr + rawsz)
        if chars & 0x01000000 and nrel == 0xFFFF and relptr and relptr + 10 <= total:  # extended relocation count
            f.seek(off + relptr)
            first = f.read(4)
            if len(first) < 4:
                return None
            nrel = struct.unpack("<I", first)[0]
        if relptr and nrel:
            end = max(end, relptr + nrel * 10)
        if lineptr and nline:
            end = max(end, lineptr + nline * 6)
    if symptr:
        symend = symptr + nsyms * 18
        if symend + 4 > total:
            return None
        f.seek(off + symend)
        strsz = struct.unpack("<I", f.read(4))[0]
        end = max(end, symend + (strsz if strsz >= 4 else 4))
    return end if end <= total else None
