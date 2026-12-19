"""A container that follows an executable which states its own length.

An ELF file ends where its section header table, its sections and its segments end; a PE file where its last
section's raw data (or its certificate table) ends. A file that is longer than that holds something else behind it. When
what follows (after zero padding) is a format the engine recognises at that exact offset, with a length that fits, it is
carved as a member and the executable stays a leaf. Nothing is guessed: a tail whose first bytes are no known format is
left as it was (the executable is still named, as before).

Round 14 adds Mach-O (thin and universal), WebAssembly modules and Microsoft COFF objects (``trailing_ext.py``).

Layouts: ELF (System V gABI, ``elf.h``: ``e_shoff``, ``e_phoff``, ``sh_offset``/``sh_size``, ``p_offset``/``p_filesz``);
PE/COFF (Microsoft PE format: ``SizeOfRawData``/``PointerToRawData`` of every section, the certificate table data
directory, whose offset is a file offset).
"""

from __future__ import annotations

import struct
from typing import Any

from ..base import LimitExceeded, Match
from ..identify import leaf_format
from ..registry import by_name
from .trailing_ext import coff_extent, macho_extent, wasm_extent

MAX_TABLE = 4 << 20   # bytes of headers read to compute an extent
MAX_PAD = 4095        # zero padding allowed between the executable and what follows it
MIN_TAIL = 64
MAX_CHAIN = 16  # members carved behind one executable
HANDLER = "eng13-trailing"


def _elf_extent(f: Any, off: int, size: int) -> int | None:
    """Length of the ELF at ``off`` by its headers, or None when they are inconsistent or the file is cut short."""
    f.seek(off)
    h = f.read(64)
    if len(h) < 52 or h[:4] != b"\x7fELF" or h[4] not in (1, 2) or h[5] not in (1, 2):
        return None
    e = "<" if h[5] == 1 else ">"
    if h[4] == 2:
        if len(h) < 64:
            return None
        phoff, shoff = struct.unpack_from(e + "QQ", h, 0x20)
        phentsize, phnum, shentsize, shnum = struct.unpack_from(e + "HHHH", h, 0x36)
    else:
        phoff, shoff = struct.unpack_from(e + "II", h, 0x1C)
        phentsize, phnum, shentsize, shnum = struct.unpack_from(e + "HHHH", h, 0x2A)
    etype, = struct.unpack_from(e + "H", h, 0x10)
    if etype not in (1, 2, 3, 4) or h[6] != 1:
        return None
    is64 = h[4] == 2
    end = 52 if not is64 else 64
    if phnum and phoff:
        if phentsize < (56 if is64 else 32) or phoff + phentsize * phnum > size - off or phentsize * phnum > MAX_TABLE:
            return None
        f.seek(off + phoff)
        pt = f.read(phentsize * phnum)
        if len(pt) < phentsize * phnum:
            return None
        end = max(end, phoff + phentsize * phnum)
        for i in range(phnum):
            if is64:
                p_off, = struct.unpack_from(e + "Q", pt, i * phentsize + 8)
                p_filesz, = struct.unpack_from(e + "Q", pt, i * phentsize + 32)
            else:
                p_off, = struct.unpack_from(e + "I", pt, i * phentsize + 4)
                p_filesz, = struct.unpack_from(e + "I", pt, i * phentsize + 16)
            end = max(end, p_off + p_filesz)
    if shnum and shoff:
        if shentsize < (64 if is64 else 40) or shoff + shentsize * shnum > size - off or shentsize * shnum > MAX_TABLE:
            return None
        f.seek(off + shoff)
        st = f.read(shentsize * shnum)
        if len(st) < shentsize * shnum:
            return None
        end = max(end, shoff + shentsize * shnum)
        for i in range(shnum):
            base = i * shentsize
            sh_type, = struct.unpack_from(e + "I", st, base + 4)
            if sh_type in (0, 8):  # NULL, NOBITS: no bytes in the file
                continue
            if is64:
                s_off, s_size = struct.unpack_from(e + "QQ", st, base + 24)
            else:
                s_off, s_size = struct.unpack_from(e + "II", st, base + 16)
            end = max(end, s_off + s_size)
    return end if end <= size - off else None


def _pe_extent(f: Any, off: int, size: int) -> int | None:
    f.seek(off)
    h = f.read(64)
    if len(h) < 64 or h[:2] != b"MZ":
        return None
    pe, = struct.unpack_from("<I", h, 0x3C)
    if pe < 64 or pe + 24 > size - off:
        return None
    f.seek(off + pe)
    c = f.read(24)
    if len(c) < 24 or c[:4] != b"PE\0\0":
        return None
    nsec, = struct.unpack_from("<H", c, 6)
    opt, = struct.unpack_from("<H", c, 20)
    if not 1 <= nsec <= 96 or opt < 96 or opt > 1024:
        return None
    f.seek(off + pe + 24)
    o = f.read(opt)
    sec = f.read(40 * nsec)
    if len(o) < opt or len(sec) < 40 * nsec or o[:2] not in (b"\x0b\x01", b"\x0b\x02"):
        return None
    end = pe + 24 + opt + 40 * nsec
    for i in range(nsec):
        raw_size, raw_ptr = struct.unpack_from("<II", sec, i * 40 + 16)
        if raw_size:
            end = max(end, raw_ptr + raw_size)
    dd = 96 if o[:2] == b"\x0b\x01" else 112
    if opt >= dd + 8 * 5:
        c_off, c_size = struct.unpack_from("<II", o, dd + 8 * 4)
        if c_off and c_size:
            end = max(end, c_off + c_size)
    return end if end <= size - off else None


def _dtb_extent(f: Any, off: int, size: int) -> int | None:
    """A flattened device tree (devicetree specification, ch. 5): ``totalsize`` is the length of the whole blob."""
    f.seek(off)
    h = f.read(40)
    if len(h) < 40 or h[:4] != b"\xd0\x0d\xfe\xed":
        return None
    total, off_struct, off_strings, off_rsvmap, version, last_comp = struct.unpack_from(">6I", h, 4)
    if not 40 <= total <= size - off or version < 1 or last_comp > version or version > 17:
        return None
    if max(off_struct, off_strings, off_rsvmap) > total or off_rsvmap < 40:
        return None
    return total


def _dex_extent(f: Any, off: int, size: int) -> int | None:
    """A Dalvik executable (``dex-format``): ``file_size`` at 0x20, ``header_size`` 0x70, ``endian_tag`` 0x12345678."""
    f.seek(off)
    h = f.read(0x70)
    if len(h) < 0x70 or h[:4] != b"dex\n" or h[7] != 0 or not h[4:7].isdigit():
        return None
    total, hdr, tag = struct.unpack_from("<III", h, 0x20)
    if hdr != 0x70 or tag != 0x12345678 or not 0x70 <= total <= size - off:
        return None
    return total


EXTENTS = {"elf": _elf_extent, "pe": _pe_extent, "dtb": _dtb_extent, "dex": _dex_extent, "macho": macho_extent,
           "macho-fat": macho_extent, "wasm": wasm_extent, "coff": coff_extent}  # (round 14: the last four)
OTHER_EXECUTABLES = ("macho", "macho-fat", "wasm", "coff")


def extent(f: Any, fmt: str, size: int) -> int | None:
    fn = EXTENTS.get(fmt)
    if fn is None:
        return None
    try:
        return fn(f, 0, size)
    except (OSError, struct.error):
        return None


def tail_match(engine: Any, f: Any, start: int, size: int) -> Match | None:
    """What the engine recognises at the first non-padding byte at or after ``start``: a carvable format whose length
    fits in the file, or another executable whose own headers give its extent."""
    f.seek(start)
    pad = f.read(MAX_PAD + 1)
    n = len(pad) - len(pad.lstrip(b"\0"))
    if n > MAX_PAD or start + n >= size:
        return None
    at = start + n
    if size - at < MIN_TAIL:
        return None
    f.seek(at)
    head = f.read(4)
    if head == b"\x7fELF":
        ln = _elf_extent(f, at, size)
        if ln:
            return Match(HANDLER, at, ln, "elf", {"salvage": {"method": "trailing_executable", "after": start}})
        return None
    if head[:2] == b"MZ":
        ln = _pe_extent(f, at, size)
        if ln:
            return Match(HANDLER, at, ln, "pe", {"salvage": {"method": "trailing_executable", "after": start}})
    for fmt, magic in (("dtb", b"\xd0\x0d\xfe\xed"), ("dex", b"dex\n")):
        if head == magic:
            ln = EXTENTS[fmt](f, at, size)
            if ln:
                return Match(HANDLER, at, ln, fmt, {"salvage": {"method": "trailing_executable", "after": start}})
            return None
    f.seek(at)
    kind = leaf_format(f.read(512))
    if kind in OTHER_EXECUTABLES:  # another executable of a kind whose headers state its length
        ln = EXTENTS[kind](f, at, size)
        if ln and ln >= MIN_TAIL:
            return Match(HANDLER, at, ln, kind, {"salvage": {"method": "trailing_executable", "after": start}})
    try:
        m = engine._identify_open(f, at, size)
    except LimitExceeded:
        return None
    if m is None or m.offset != at or (m.length is not None and not MIN_TAIL <= m.length <= size - at):
        return None  # (an unknown length runs to the end of the file, as it does for a carved match)
    try:
        if not by_name(m.handler).carvable:
            return None
    except KeyError:
        return None
    m.info["salvage"] = {"method": "trailing_container", "after": start}
    return m


def find(engine: Any, path: Any, fmt: str, size: int, head: bytes) -> list[Match]:
    """The members behind the executable ``path`` (format ``fmt``), in file order, or []."""
    if fmt == "elf" and _ends_at_table(head, size):
        return []  # the usual case: the section header table is the last thing in the file
    with open(path, "rb") as f:
        end = extent(f, fmt, size)
        if end is None or size - end < MIN_TAIL:
            return []
        out: list[Match] = []
        pos = end
        while len(out) < MAX_CHAIN:  # a member that ends before the file does may be followed by another (round 14)
            m = tail_match(engine, f, pos, size)
            if m is None:
                break
            out.append(m)
            if m.length is None or size - (m.offset + m.length) < MIN_TAIL:
                break
            pos = m.offset + m.length
    return out


def carve(engine: Any, node: Any, path: Any, fmt: str, head: bytes, depth: int, queue: Any) -> bool:
    """Carve the member behind an executable leaf; the executable keeps its own format and stays a leaf (it is the
    program, as with an appended archive). True when a member was added."""
    try:
        found = find(engine, path, fmt, node.size, head)
    except OSError:
        return False
    if not found:
        return False
    engine._carve_children(node, path, depth, queue, start=found[0].offset, given=found)
    node.extracted = False
    node.fmt = fmt
    node.meta["trailing_container"] = found[0].fmt
    return True


def _ends_at_table(head: bytes, size: int) -> bool:
    """True when the ELF header's section header table ends at the end of the file (nothing can follow it)."""
    if len(head) < 64 or head[:4] != b"\x7fELF" or head[4] not in (1, 2) or head[5] not in (1, 2):
        return False
    e = "<" if head[5] == 1 else ">"
    if head[4] == 2:
        shoff, = struct.unpack_from(e + "Q", head, 0x28)
        shentsize, shnum = struct.unpack_from(e + "HH", head, 0x3A)
    else:
        shoff, = struct.unpack_from(e + "I", head, 0x20)
        shentsize, shnum = struct.unpack_from(e + "HH", head, 0x2E)
    return bool(shoff) and shoff + shentsize * shnum == size
