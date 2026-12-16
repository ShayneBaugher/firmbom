"""Bare-metal (microcontroller) ELF executables, joined into flash images.

A firmware ELF carries its code and initialised data as ``PT_LOAD`` segments whose *physical* address (``p_paddr``, the
load memory address) is where they sit in flash, while ``p_vaddr`` is where they run (``.data`` is copied from flash to
RAM at start-up). The flash dump of the same firmware is these segments laid at their load addresses, gaps erased
(0xFF). That image is what a reader of a chip dump, a VBF or a hex file sees, so file systems, tables and strings that
cross a segment boundary appear whole in it, and the ELF can be compared with the other flash artefacts.

Layout: ELF-32/64 ``Elf_Ehdr`` / ``Elf_Phdr`` / ``Elf_Shdr`` of the System V gABI
(<https://refspecs.linuxfoundation.org/elf/gabi4+/ch4.eheader.html>, ``ch5.pheader.html``).

Which ELF files: ``ET_EXEC`` with at least one loadable segment that holds bytes, and nothing that marks a hosted
program or an operating system kernel: no ``PT_INTERP``, ``PT_DYNAMIC`` or ``PT_GNU_STACK`` (hosted tool chains write
them; ``arm-none-eabi-ld`` does not), no GNU/Linux or FreeBSD ABI byte, no ``__ksymtab`` / ``.init.text`` section
(a kernel image is handled elsewhere), and no load segment that maps the ELF header itself (a program for an
ELF-reading loader: static Linux programs from tool chains that write no ``PT_GNU_STACK``). Without program headers (some vendor linkers write only sections) the allocated
``PROGBITS`` / ``INIT_ARRAY`` sections are laid at their ``sh_addr``.

The ELF itself stays a leaf for the analyzers; this handler is tried through the engine's appended-archive hook and adds
the joined ``image_<start>-<end>.bin`` files as children, with ``elf_segments`` (``paddr+length``) and ``elf_machine``
in their metadata. A segment that reaches past the end of the file is skipped and reported; paddr/vaddr tables that
overlap are reported by ``flashimage``.
"""

from __future__ import annotations

import struct

from ..base import ExtractContext, Handler, NotThisFormat, read_at
from ..flashimage import Segment, emit_images

MAX_SEGMENTS = 4096
ET_EXEC = 2
PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_GNU_STACK = 1, 2, 3, 0x6474E551
HOSTED_ABI = {3, 9}  # GNU/Linux, FreeBSD
KERNEL_SECTIONS = (b".init.text", b"__ksymtab", b".modinfo")
SHT_PROGBITS, SHT_INIT_ARRAY, SHT_FINI_ARRAY, SHT_PREINIT_ARRAY = 1, 14, 15, 16
SHF_ALLOC = 2
MACHINES = {3: "x86", 4: "m68k", 8: "mips", 20: "ppc", 21: "ppc64", 40: "arm", 42: "sh", 44: "tricore", 53: "hc12",
            62: "x86-64", 83: "avr", 87: "v850", 88: "m32r", 94: "xtensa", 105: "msp430", 183: "aarch64",
            243: "riscv"}


class _Elf:
    """The header fields of an ELF file that a flash image is built from."""

    def __init__(self, f, size: int):
        head = read_at(f, 0, 64)
        if len(head) < 52 or head[:4] != b"\x7fELF" or head[4] not in (1, 2) or head[5] not in (1, 2):
            raise NotThisFormat("not an ELF file")
        self.f, self.size = f, size
        self.is64 = head[4] == 2
        self.e = "<" if head[5] == 1 else ">"
        self.osabi = head[7]
        e = self.e
        if self.is64:
            if len(head) < 64:
                raise NotThisFormat("short ELF header")
            (self.type, self.machine, _v, _entry, self.phoff, self.shoff, _flags, _eh, self.phentsize, self.phnum,
             self.shentsize, self.shnum, self.shstrndx) = struct.unpack_from(e + "HHIQQQIHHHHHH", head, 16)
        else:
            (self.type, self.machine, _v, _entry, self.phoff, self.shoff, _flags, _eh, self.phentsize, self.phnum,
             self.shentsize, self.shnum, self.shstrndx) = struct.unpack_from(e + "HHIIIIIHHHHHH", head, 16)

    def phdrs(self) -> list[tuple[int, int, int, int, int]]:
        """(type, offset, vaddr, paddr, filesz) of every program header."""
        need = 56 if self.is64 else 32
        if self.phnum == 0 or self.phnum > 1024 or self.phentsize < need:
            return []
        raw = read_at(self.f, self.phoff, self.phnum * self.phentsize)
        if len(raw) < self.phnum * self.phentsize:
            raise NotThisFormat("program header table is cut off")
        out = []
        for i in range(self.phnum):
            b = i * self.phentsize
            if self.is64:
                t, _fl, off, va, pa, fsz, _msz, _al = struct.unpack_from(self.e + "IIQQQQQQ", raw, b)
            else:
                t, off, va, pa, fsz, _msz, _fl, _al = struct.unpack_from(self.e + "IIIIIIII", raw, b)
            out.append((t, off, va, pa, fsz))
        return out

    def sections(self) -> list[tuple[bytes, int, int, int, int, int]]:
        """(name, type, flags, addr, offset, size) of every section header (empty when absent or implausible)."""
        need = 64 if self.is64 else 40
        if self.shnum == 0 or self.shnum > 4096 or self.shentsize < need or self.shoff + self.shnum * self.shentsize > self.size:
            return []
        raw = read_at(self.f, self.shoff, self.shnum * self.shentsize)
        rows = []
        for i in range(self.shnum):
            b = i * self.shentsize
            if self.is64:
                name, typ, flags, addr, off, sz = struct.unpack_from(self.e + "IIQQQQ", raw, b)
            else:
                name, typ, flags, addr, off, sz = struct.unpack_from(self.e + "IIIIII", raw, b)
            rows.append((name, typ, flags, addr, off, sz))
        names = b""
        if 0 < self.shstrndx < len(rows):
            _n, t, _fl, _a, off, sz = rows[self.shstrndx]
            if t == 3 and off + sz <= self.size and sz <= 1 << 20:
                names = read_at(self.f, off, sz)
        out = []
        for name, typ, flags, addr, off, sz in rows:
            end = names.find(b"\0", name) if name < len(names) else -1
            out.append((names[name:end] if end >= 0 else b"", typ, flags, addr, off, sz))
        return out


def _flash_segments(elf: _Elf) -> tuple[list[Segment], list[str]]:
    """The flash pieces of a firmware ELF and notes on what was left out; NotThisFormat for a hosted program."""
    if elf.type != ET_EXEC or elf.osabi in HOSTED_ABI:
        raise NotThisFormat("not a bare-metal executable")
    phdrs = elf.phdrs()
    if any(t in (PT_INTERP, PT_DYNAMIC, PT_GNU_STACK) for t, *_ in phdrs):
        raise NotThisFormat("hosted program")
    sections = elf.sections()
    if any(any(k in name for k in KERNEL_SECTIONS) for name, *_ in sections):
        raise NotThisFormat("operating-system kernel image")
    segs: list[Segment] = []
    notes: list[str] = []
    loads = [p for p in phdrs if p[0] == PT_LOAD and p[4] > 0]
    if any(off < (64 if elf.is64 else 52) for _t, off, *_ in loads):
        # a segment that maps the ELF header is for a loader that reads ELF (an operating system, a boot loader):
        # a static Linux program from a tool chain without PT_GNU_STACK (RouterOS's /init, an ARM opkg binary).
        # Flash never starts with an ELF header (a Cortex-M part starts with its vector table), and the "image"
        # would be an ELF again, split the same way down to the depth limit.
        raise NotThisFormat("a load segment maps the ELF header")
    if loads:
        # a linker that leaves p_paddr zero and puts the address in p_vaddr: use that
        use_v = all(p[3] == 0 for p in loads) and any(p[2] for p in loads)
        for _t, off, va, pa, fsz in loads[:MAX_SEGMENTS]:
            if off + fsz > elf.size:
                notes.append(f"segment at {pa:#x} reaches past the end of the file; skipped")
                continue
            segs.append(Segment(va if use_v else pa, fsz, pos=off))
    elif not phdrs:
        for name, typ, flags, addr, off, sz in sections[:MAX_SEGMENTS]:
            if typ in (SHT_PROGBITS, SHT_INIT_ARRAY, SHT_FINI_ARRAY, SHT_PREINIT_ARRAY) and flags & SHF_ALLOC and sz:
                if off + sz > elf.size:
                    notes.append(f"section {name.decode('latin-1')} reaches past the end of the file; skipped")
                    continue
                segs.append(Segment(addr, sz, pos=off))
    if not segs:
        raise NotThisFormat("no loadable bytes")
    return segs, notes


class FirmwareElf(Handler):
    """A bare-metal ELF: its load segments laid out as the flash image they describe."""

    name = "auto2-elf-flash"
    fmt = "elf-flash"
    magics: list = []
    carvable = False
    appended = True  # tried by the engine for an ELF no other handler claims; the ELF itself stays a leaf
    priority = 4

    def probe(self, f, offset, size):
        if offset != 0 or size < 128:
            return None
        try:
            elf = _Elf(f, size)
            segs, _notes = _flash_segments(elf)
        except (NotThisFormat, struct.error):
            return None
        return self.match(0, size, machine=MACHINES.get(elf.machine, str(elf.machine)), segments=len(segs))

    def extract(self, src, offset, length, ctx: ExtractContext, m):
        with open(src, "rb") as f:
            size = f.seek(0, 2)
            try:
                elf = _Elf(f, size)
                segs, notes = _flash_segments(elf)
            except struct.error as ex:
                raise NotThisFormat(f"damaged ELF headers: {ex}") from ex
            for n in notes:
                ctx.warn(f"elf: {n}")
            machine = MACHINES.get(elf.machine, str(elf.machine))
            ctx.meta.update(elf_machine=machine, elf_bits=64 if elf.is64 else 32,
                            elf_endian="little" if elf.e == "<" else "big", elf_flash_segments=len(segs))

            def meta(g, members):
                return {"load_address": f"0x{g.start:08x}", "elf_machine": machine,
                        "elf_segments": [f"{s.addr:#x}+{s.length}" for s in members]}

            emit_images(ctx, segs, f, namer=lambda g, _m: f"image_{g.start:08x}-{g.end:08x}.bin", meta=meta)


HANDLERS = [FirmwareElf]
