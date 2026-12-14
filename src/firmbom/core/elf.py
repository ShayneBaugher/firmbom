"""Minimal ELF reader for the weakness analysis: sections, dynamic symbols, GOT slot names and vaddr reads.

Only what the Capstone analysis needs: section headers, the dynamic symbol table, relocations that name a GOT slot
(REL and RELA, any type), the MIPS o32 global GOT layout (from DT_MIPS_GOTSYM and DT_MIPS_LOCAL_GOTNO), and reads
of initial section contents by virtual address. Every read is bounded by the file size and by explicit caps; a
malformed header yields a partial result with ``errors`` filled in, never an exception.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

SHT_NOBITS = 8
SHT_REL = 9
SHT_RELA = 4
SHT_DYNSYM = 11
SHT_DYNAMIC = 6
SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4
EM_MIPS = 8
EM_386 = 3
EM_X86_64 = 62
EM_ARM = 40
EM_AARCH64 = 183
DT_MIPS_GOTSYM = 0x70000013
DT_MIPS_LOCAL_GOTNO = 0x7000000A
MAX_SECTIONS = 4096
MAX_SYMS = 200_000
MAX_NAME = 512
MAX_ERRORS = 20


@dataclass
class Section:
    name: str
    type: int
    flags: int
    addr: int
    offset: int
    size: int
    link: int
    entsize: int

    @property
    def writable(self) -> bool:
        return bool(self.flags & SHF_WRITE)

    @property
    def executable(self) -> bool:
        return bool(self.flags & SHF_EXECINSTR)

    @property
    def alloc(self) -> bool:
        return bool(self.flags & SHF_ALLOC)


@dataclass
class Elf:
    data: bytes
    machine: int
    bits: int
    big_endian: bool
    sections: list[Section] = field(default_factory=list)
    dynsyms: list[str] = field(default_factory=list)
    got: dict[int, str] = field(default_factory=dict)  # GOT slot address -> dynamic symbol name
    errors: list[str] = field(default_factory=list)

    @property
    def ptr_size(self) -> int:
        return 8 if self.bits == 64 else 4

    def section_at(self, addr: int) -> Section | None:
        for s in self.sections:
            if s.alloc and s.addr <= addr < s.addr + s.size:
                return s
        return None

    def vaddr_read(self, addr: int, n: int) -> bytes | None:
        """Initial bytes at a virtual address (NOBITS reads as zeros), clipped to one section."""
        s = self.section_at(addr)
        if s is None or n <= 0:
            return None
        n = min(n, s.addr + s.size - addr)
        if s.type == SHT_NOBITS:
            return b"\0" * n
        off = s.offset + (addr - s.addr)
        if off < 0 or off >= len(self.data):
            return None
        return self.data[off:off + n]

    def word(self, addr: int, size: int) -> int | None:
        b = self.vaddr_read(addr, size)
        if b is None or len(b) < size:
            return None
        return int.from_bytes(b, "big" if self.big_endian else "little")


def _cstr(data: bytes, off: int) -> str:
    if off < 0 or off >= len(data):
        return ""
    end = data.find(b"\0", off, off + MAX_NAME)
    if end < 0:
        return ""
    return data[off:end].decode("latin-1")


def parse(data: bytes) -> Elf | None:
    """Parse an ELF image. Returns None when the bytes are not an ELF file this module reads."""
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return None
    cls, enc = data[4], data[5]
    if cls not in (1, 2) or enc not in (1, 2):
        return None
    bits = 32 if cls == 1 else 64
    if bits == 64 and len(data) < 64:  # the 64-bit header is longer than the 52 bytes checked above
        return None
    be = enc == 2
    e = ">" if be else "<"
    if bits == 64:
        hdr = struct.unpack_from(e + "HHIQQQIHHHHHH", data, 16)
        machine, shoff, shentsize, shnum, shstrndx = hdr[1], hdr[5], hdr[10], hdr[11], hdr[12]
        shfmt = e + "IIQQQQIIQQ"
    else:
        hdr = struct.unpack_from(e + "HHIIIIIHHHHHH", data, 16)
        machine, shoff, shentsize, shnum, shstrndx = hdr[1], hdr[5], hdr[10], hdr[11], hdr[12]
        shfmt = e + "IIIIIIIIII"
    elf = Elf(data=data, machine=machine, bits=bits, big_endian=be)
    shsize = struct.calcsize(shfmt)
    if shnum == 0 or shnum > MAX_SECTIONS or shentsize < shsize or shoff + shnum * shentsize > len(data):
        elf.errors.append("section table outside the file or too large")
        return elf
    raw = []
    for i in range(shnum):
        f = struct.unpack_from(shfmt, data, shoff + i * shentsize)
        if bits == 64:
            name_off, typ, flags, addr, off, size, link, _info, _al, entsize = f
        else:
            name_off, typ, flags, addr, off, size, link, _info, _al, entsize = f
        raw.append((name_off, typ, flags, addr, off, size, link, entsize))
    strtab = raw[shstrndx] if shstrndx < len(raw) else None
    for name_off, typ, flags, addr, off, size, link, entsize in raw:
        name = ""
        if strtab is not None:
            base = strtab[4]
            name = _cstr(data, base + name_off)
        elf.sections.append(Section(name, typ, flags, addr, off, size, link, entsize))
    _read_dynamic(elf, e)
    return elf


def _table(elf: Elf, s: Section) -> bytes | None:
    if s.type == SHT_NOBITS or s.offset + s.size > len(elf.data):
        return None
    return elf.data[s.offset:s.offset + s.size]


def _read_dynamic(elf: Elf, e: str) -> None:
    dynsym = next((s for s in elf.sections if s.type == SHT_DYNSYM), None)
    if dynsym is None:
        return
    strs = elf.sections[dynsym.link] if dynsym.link < len(elf.sections) else None
    syms_raw = _table(elf, dynsym)
    strraw = _table(elf, strs) if strs is not None else None
    if syms_raw is None or strraw is None:
        elf.errors.append("dynamic symbol table unreadable")
        return
    if elf.bits == 64:
        sfmt, ssz = e + "IBBHQQ", 24
    else:
        sfmt, ssz = e + "IIIBBH", 16
    n = min(len(syms_raw) // ssz, MAX_SYMS)
    names = []
    for i in range(n):
        f = struct.unpack_from(sfmt, syms_raw, i * ssz)
        name_off = f[0]
        names.append(_cstr(strraw, name_off) if name_off else "")
    elf.dynsyms = names
    dynsym_index = next(i for i, s in enumerate(elf.sections) if s is dynsym)
    # relocations that name a dynamic symbol: the GOT slot they fill
    for s in elf.sections:
        if s.type not in (SHT_REL, SHT_RELA) or s.link != dynsym_index:
            continue
        raw = _table(elf, s)
        if raw is None:
            continue
        if s.type == SHT_RELA:
            rfmt, rsz = (e + "QQq", 24) if elf.bits == 64 else (e + "IIi", 12)
        else:
            rfmt, rsz = (e + "QQ", 16) if elf.bits == 64 else (e + "II", 8)
        for i in range(min(len(raw) // rsz, MAX_SYMS)):
            f = struct.unpack_from(rfmt, raw, i * rsz)
            off, info = f[0], f[1]
            sym = (info >> 32) if elf.bits == 64 else (info >> 8)
            if 0 < sym < len(names) and names[sym]:
                elf.got.setdefault(off, names[sym])
    if elf.machine == EM_MIPS and elf.bits == 32:
        _mips_got(elf, e, names)


def _mips_got(elf: Elf, e: str, names: list[str]) -> None:
    """MIPS o32: global GOT entry i (dynsym index >= DT_MIPS_GOTSYM) sits at local_gotno + (i - gotsym)."""
    dyn = next((s for s in elf.sections if s.type == SHT_DYNAMIC), None)
    got = next((s for s in elf.sections if s.name == ".got"), None)
    raw = _table(elf, dyn) if dyn is not None else None
    if raw is None or got is None:
        return
    tags: dict[int, int] = {}
    for i in range(min(len(raw) // 8, 4096)):
        tag, val = struct.unpack_from(e + "iI", raw, i * 8)
        if tag == 0:
            break
        tags.setdefault(tag & 0xFFFFFFFF, val)
    gotsym = tags.get(DT_MIPS_GOTSYM)
    local = tags.get(DT_MIPS_LOCAL_GOTNO)
    if gotsym is None or local is None:
        return
    for i in range(gotsym, len(names)):
        if names[i]:
            elf.got[got.addr + 4 * (local + i - gotsym)] = names[i]
