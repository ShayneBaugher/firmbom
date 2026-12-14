"""Pure-Python ELF facts: headers, dynamic linking, notes, symbols and toolchain metadata.

Covers 32/64-bit, little and big endian. Every read is bounded by the real file size
and by explicit caps, so hostile headers (absurd offsets, counts, sizes, cyclic string
or version lists) produce partial results plus an ``errors`` list instead of exceptions.
"""

from __future__ import annotations

import json
import mmap
import os
import re
import struct
import zlib
from typing import Any, BinaryIO

MAX_SECTION_READ = 64 << 20
MAX_NOTE_READ = 1 << 20
MAX_SMALL_READ = 1 << 20
MAX_MODINFO_READ = 4 << 20
MAX_SYM_READ = 32 << 20
MAX_STRTAB_READ = 16 << 20
MAX_TABLE_READ = 16 << 20
MAX_PH = 4096
MAX_SH = 65535
MAX_SCAN = 64 << 20
MAX_ERRORS = 50
MAX_NAME = 4096
MAX_DEFINED = 50000

STB_GLOBAL = 1
STB_WEAK = 2
STT_OBJECT = 1
STT_FUNC = 2
SHN_UNDEF = 0

SHT_SYMTAB = 2
SHT_DYNAMIC = 6
SHT_NOTE = 7
SHT_NOBITS = 8
SHT_DYNSYM = 11
SHT_GNU_VERDEF = 0x6FFFFFFD
SHT_GNU_VERNEED = 0x6FFFFFFE

PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_NOTE = 4

DT_NULL = 0
DT_NEEDED = 1
DT_HASH = 4
DT_STRTAB = 5
DT_SYMTAB = 6
DT_GNU_HASH = 0x6FFFFEF5
DT_STRSZ = 10
DT_SONAME = 14
DT_RPATH = 15
DT_RUNPATH = 29
DT_TEXTREL = 22
DT_BIND_NOW = 24
DT_FLAGS = 30
DT_RELA = 7
DT_RELASZ = 8
DT_REL = 17
DT_RELSZ = 18
# e_machine -> the relocation type that adds the load base to an addend (R_*_RELATIVE)
RELATIVE_TYPE = {3: 8, 62: 8, 183: 1027, 40: 23, 20: 22, 21: 22, 243: 3, 8: 3, 22: 12, 2: 22, 43: 22, 258: 3}
DT_FLAGS_1 = 0x6FFFFFFB
DF_BIND_NOW = 0x8
DF_1_NOW = 0x1
DF_1_PIE = 0x08000000
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552
PF_X = 0x1

NT_GNU_ABI_TAG = 1
NT_GNU_PROPERTY_TYPE_0 = 5
GNU_PROPERTY_AARCH64_FEATURE_1_AND = 0xC0000000
GNU_PROPERTY_X86_FEATURE_1_AND = 0xC0000002
EM_386, EM_X86_64, EM_AARCH64 = 3, 62, 183
NT_GNU_BUILD_ID = 3
NT_FDO_PACKAGING = 0xCAFE1A7E

ET_TYPES = {1: "rel", 2: "exec", 3: "dyn", 4: "core"}
PPC_VLE = 0x10000000  # PF_PPC_VLE / SHF_PPC_VLE: segment / section holds VLE code
ABI_OS = {0: "Linux", 1: "Hurd", 2: "Solaris", 3: "FreeBSD", 4: "NetBSD", 5: "Syllable", 6: "NaCl"}

# e_machine -> arch name. 8 (EM_MIPS) is special-cased by ELF class.
# Not mapped on purpose: C166 (its e_machine value is not verified here).
ARCH = {
    2: "sparc", 3: "x86", 4: "m68k", 18: "sparc", 20: "ppc", 21: "ppc64", 22: "s390", 40: "arm",
    42: "sh", 43: "sparc", 44: "tricore", 45: "arc", 62: "x86_64", 83: "avr", 87: "v850",
    93: "arc", 94: "xtensa", 105: "msp430", 113: "nios2", 164: "hexagon", 183: "aarch64",
    189: "microblaze", 243: "riscv", 258: "loongarch",
    15: "parisc", 46: "h8300", 50: "ia64", 53: "68hc12", 70: "68hc11", 76: "cris", 88: "m32r", 92: "openrisc",
    106: "blackfin", 140: "ti-c6000", 141: "ti-c2000", 142: "ti-c5500", 195: "arcv2", 220: "z80", 247: "bpf",
    252: "csky", 36: "v800", 47: "h8300h", 48: "h8s", 52: "coldfire", 144: "ti-pru", 173: "rx", 197: "rl78",
    0x9026: "alpha",  # the unofficial EM_ALPHA; Renesas RH850 toolchains write EM_V850 (87)
}

GO_MAGIC = b"\xff Go buildinf:"
_ZEND_BUILD_ID = re.compile(rb"API(20\d{6}),N?TS")
# (distribution builds set "-X main.version=$pkgver-$pkgrel": Alpine's shfmt "3.11.0-5", the packaging revision
# stripped later)
# (or a dated release: kcptun's "-X main.VERSION=20230207")
_GO_RELEASE = re.compile(rb"v?\d+\.\d+(?:\.\d+)?(?:-(?:rc|beta|alpha)\.?\d+)?(?:-r?\d{1,3})?"
                         rb"|(?:19|20)\d\d(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])")
KERNEL_BANNER = re.compile(rb"Linux version [0-9][\x20-\x7e]*")


def _empty() -> dict[str, Any]:
    return {
        "class": None,
        "endian": None,
        "machine": None,
        "arch": None,
        "type": None,
        "osabi": None,
        "entry": None,
        "flags": None,
        "interp": None,
        "soname": None,
        "needed": [],
        "rpath": None,
        "runpath": None,
        "sections": [],
        "has_symtab": False,
        "stripped": True,
        "comment": [],
        "arm_attributes": None,
        "build_id": None,
        "debugaltlink": None,
        "debuglink": None,
        "abi_tag": None,
        "android_ident": None,
        "package_note": None,
        "version_needs": [],
        "version_defs": [],
        "exported": 0,
        "exported_sample": [],
        "imported_sample": [],
        "symbols_sample": [],
        "defined_symbols": [],
        "cxx_namespaces": {},
        "modinfo": None,
        "qnx_info": None,
        "go_buildinfo": None,
        "rust_deps": [],
        "kernel_banner": None,
        "segments": 0,
        "is_kernel_module": False,
        "hardening": None,
        "errors": [],
    }


_ARM_CPU_ARCH = {0: "pre-v4", 1: "v4", 2: "v4T", 3: "v5T", 4: "v5TE", 5: "v5TEJ", 6: "v6", 7: "v6KZ", 8: "v6T2",
                 9: "v6K", 10: "v7", 11: "v6-M", 12: "v6S-M", 13: "v7E-M", 14: "v8-A", 15: "v8-R",
                 16: "v8-M.baseline", 17: "v8-M.mainline", 18: "v8.1-M.mainline"}
_ARM_PROFILE = {0x41: "application", 0x52: "real-time", 0x4D: "microcontroller", 0x53: "classic"}
_ARM_VFP_ARGS = {0: "base (soft-float)", 1: "VFP (hard-float)", 2: "toolchain-specific", 3: "VFP or base"}
_ARM_STRING_TAGS = frozenset({4, 5, 65, 67})  # Tag_CPU_raw_name, Tag_CPU_name, Tag_also_compatible_with, conformance


def _uleb(data: bytes, i: int, end: int) -> tuple[int | None, int]:
    """(value, next offset) of an unsigned LEB128 number at i; None when it runs past ``end``."""
    val = shift = 0
    while i < end and shift < 64:
        b = data[i]
        i += 1
        val |= (b & 0x7F) << shift
        if not b & 0x80:
            return val, i
        shift += 7
    return None, end


def _arm_tags(data: bytes, p: int, end: int, out: dict[str, Any]) -> None:
    """The aeabi attributes of one Tag_File: ULEB128 tags; Tag_compatibility (32) is a number then a vendor string,
    the string tags are read as strings, every other tag is a number. Stops at the first malformed tag."""
    while p < end:
        tag, p = _uleb(data, p, end)
        if tag is None:
            return
        if tag == 32:
            _, p = _uleb(data, p, end)
            nul = data.find(b"\0", p, end)
            if nul < 0:
                return
            out.setdefault("compatibility", data[p:nul].decode("utf-8", "replace")[:64])
            p = nul + 1
            continue
        if tag in _ARM_STRING_TAGS or (tag > 67 and tag % 2 == 1):
            nul = data.find(b"\0", p, end)
            if nul < 0:
                return
            if tag == 5:
                out.setdefault("cpu_name", data[p:nul].decode("utf-8", "replace")[:64])
            p = nul + 1
            continue
        value, p = _uleb(data, p, end)
        if value is None:
            return
        if tag == 6:
            out.setdefault("cpu_arch", _ARM_CPU_ARCH.get(value, f"unknown ({value})"))
        elif tag == 7 and value in _ARM_PROFILE:
            out.setdefault("cpu_arch_profile", _ARM_PROFILE[value])
        elif tag == 28:
            out.setdefault("abi_vfp_args", _ARM_VFP_ARGS.get(value, f"unknown ({value})"))


def elf_facts(path) -> dict[str, Any]:
    """Facts for the ELF file at ``path``. Never raises."""
    out = _empty()
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            _Elf(f, size, out).run()
    except Exception as e:  # noqa: BLE001
        _add_err(out, f"{type(e).__name__}: {e}")
    return out


def _add_err(out: dict, msg: str) -> None:
    if len(out["errors"]) < MAX_ERRORS:
        out["errors"].append(str(msg)[:300])


MAX_NAMESPACES = 2000


def cxx_namespace_keys(name: str) -> list[str]:
    """The leading namespace of an Itanium-mangled name (``_ZN4asio6detail...`` -> ["asio", "asio::detail"]);
    [] for anything else. Only the first one or two qualifiers: a count per project namespace, not a symbol list."""
    if not name.startswith("_ZN"):
        return []
    i = 3
    while i < len(name) and name[i] in "rVKOR":
        i += 1
    ids: list[str] = []
    for _ in range(2):
        j = i
        while j < len(name) and name[j].isdigit():
            j += 1
        if j == i or j - i > 3:
            break
        n = int(name[i:j])
        ident = name[j:j + n]
        if len(ident) != n:
            break
        ids.append(ident)
        i = j + n
    if not ids:
        return []
    return [ids[0]] + (["::".join(ids)] if len(ids) == 2 else [])


def _cstr(buf: bytes, off: int) -> str:
    if off < 0 or off >= len(buf):
        return ""
    end = buf.find(b"\0", off, min(len(buf), off + MAX_NAME))
    if end < 0:
        end = min(len(buf), off + MAX_NAME)
    return buf[off:end].decode("utf-8", "replace")


def _insecure_search_path(path: str) -> list[str]:
    """RPATH/RUNPATH entries that let whoever controls the current directory or a writable location supply a
    library: empty entries (= the current directory), relative paths, and temporary or home directories."""
    if not path:
        return []
    out = []
    for e in path.split(":"):
        if e == "" or (not e.startswith("/") and not e.startswith("$ORIGIN") and not e.startswith("${ORIGIN}")) \
                or re.match(r"^/(?:tmp|var/tmp|dev/shm|home)(?:/|$)", e):
            out.append(e or "(empty)")
    return out[:10]


def _align4(n: int) -> int:
    return (n + 3) & ~3


def _iter_notes(data: bytes, e: str) -> Any:
    pos = 0
    count = 0
    while pos + 12 <= len(data) and count < 4096:
        namesz, descsz, ntype = struct.unpack_from(e + "III", data, pos)
        name_end = pos + 12 + namesz
        desc_start = _align4(name_end)
        desc_end = desc_start + descsz
        if name_end > len(data) or desc_end > len(data):
            break
        name = data[pos + 12:name_end].rstrip(b"\0").decode("utf-8", "replace")
        yield ntype, name, data[desc_start:desc_end]
        pos = _align4(desc_end)
        count += 1


def _uvarint(buf: bytes) -> tuple[int, int] | None:
    value = 0
    shift = 0
    for i in range(min(len(buf), 10)):
        b = buf[i]
        value |= (b & 0x7F) << shift
        if b < 0x80:
            return value, i + 1
        shift += 7
    return None


def _modrec(parts: list[str]) -> dict[str, str]:
    return {
        "path": parts[0] if len(parts) > 0 else "",
        "version": parts[1] if len(parts) > 1 else "",
        "sum": parts[2] if len(parts) > 2 else "",
    }


class _Elf:
    def __init__(self, f: BinaryIO, size: int, out: dict[str, Any]):
        self.f = f
        self.size = size
        self.out = out
        self.bits = 64
        self.e = "<"
        self.phdrs: list[dict[str, int]] = []
        self.shdrs: list[dict[str, Any]] = []
        self.by_name: dict[str, dict[str, Any]] = {}
        self.mm: mmap.mmap | None = None
        self.dyn_tables: dict[int, int] = {}
        self.dyn_strtab = b""
        self.dyn_flags = 0
        self.dyn_flags_1 = 0
        self.dyn_textrel = False
        self.has_dynamic = False
        self.cf_features: dict[int, int] = {}
        # mitigation symbols this file uses (references, or a local helper such as i386 __stack_chk_fail_local)
        # versus provides (a C library exporting __stack_chk_fail is not thereby built with canaries)
        self.has_canary = False
        self.has_fortify = False
        self.provides_canary = False
        self.provides_fortify = False
        self.has_symtab_syms = False
        self.ns_counts: dict[str, int] = {}

    # ----- primitives -------------------------------------------------------------------

    def err(self, msg: str) -> None:
        _add_err(self.out, msg)

    def read(self, off: int, n: int) -> bytes:
        if n <= 0 or off < 0 or off >= self.size:
            return b""
        n = min(n, self.size - off)
        self.f.seek(off)
        return self.f.read(n)

    def sec_bytes(self, sh: dict[str, Any], cap: int) -> bytes:
        if sh["type"] == SHT_NOBITS:
            return b""
        return self.read(sh["offset"], min(sh["size"], cap))

    def strtab_of(self, sh: dict[str, Any]) -> bytes:
        link = sh["link"]
        if 0 < link < len(self.shdrs):
            return self.sec_bytes(self.shdrs[link], MAX_STRTAB_READ)
        return b""

    def vaddr_off(self, addr: int) -> int | None:
        for p in self.phdrs:
            if p["type"] == PT_LOAD and p["filesz"] and p["vaddr"] <= addr < p["vaddr"] + p["filesz"]:
                return p["offset"] + (addr - p["vaddr"])
        return None

    def step(self, label: str, fn, *args) -> None:
        try:
            fn(*args)
        except Exception as e:  # noqa: BLE001
            self.err(f"{label}: {type(e).__name__}: {e}")

    # ----- driver -----------------------------------------------------------------------

    def run(self) -> None:
        ident = self.read(0, 16)
        if len(ident) < 16 or ident[:4] != b"\x7fELF":
            self.err("not an ELF file (bad magic or truncated identification)")
            return
        if ident[4] not in (1, 2):
            self.err(f"bad EI_CLASS {ident[4]}")
            return
        if ident[5] not in (1, 2):
            self.err(f"bad EI_DATA {ident[5]}")
            return
        self.bits = 32 if ident[4] == 1 else 64
        self.e = "<" if ident[5] == 1 else ">"
        self.out["class"] = self.bits
        self.out["endian"] = "le" if ident[5] == 1 else "be"
        self.out["osabi"] = ident[7]

        if not self.step_header():
            return
        mm = None
        try:
            if self.size > 0:
                mm = mmap.mmap(self.f.fileno(), 0, access=mmap.ACCESS_READ)
        except Exception as e:  # noqa: BLE001
            self.err(f"mmap: {type(e).__name__}: {e}")
        self.mm = mm
        try:
            self.step("sections", self.load_section_names)
            self.step("interp", self.load_interp)
            self.step("dynamic", self.load_dynamic)
            self.step("notes", self.load_notes)
            self.step("symbols", self.load_symbols)
            self.step("versions", self.load_versions)
            self.step("comment", self.load_comment)
            self.step("arm attributes", self.load_arm_attributes)
            self.step("debugaltlink", self.load_debugaltlink)
            self.step("debuglink", self.load_debuglink)
            self.step("modinfo", self.load_modinfo)
            self.step("qnx_info", self.load_qnx_info)
            self.step("go", self.load_go)
            self.step("php module", self.load_php_module)
            self.step("gst plugin", self.load_gst_plugin)
            self.step("rust", self.load_rust)
            self.step("banner", self.load_banner)
            self.step("hardening", self.load_hardening)
            self.out["is_kernel_module"] = bool(
                self.by_name.get(".modinfo") and self.by_name.get(".gnu.linkonce.this_module"))
        finally:
            if mm is not None:
                mm.close()

    # ----- headers ----------------------------------------------------------------------

    def step_header(self) -> bool:
        try:
            return self.load_header()
        except Exception as e:  # noqa: BLE001
            self.err(f"header: {type(e).__name__}: {e}")
            return False

    def load_header(self) -> bool:
        e = self.e
        hsz = 64 if self.bits == 64 else 52
        hdr = self.read(0, hsz)
        if len(hdr) < hsz:
            self.err("truncated ELF header")
            return False
        if self.bits == 64:
            (etype, mach, _ver, entry, phoff, shoff, flags, _ehs, phent, phnum, shent, shnum,
             shstrndx) = struct.unpack_from(e + "HHIQQQIHHHHHH", hdr, 16)
        else:
            (etype, mach, _ver, entry, phoff, shoff, flags, _ehs, phent, phnum, shent, shnum,
             shstrndx) = struct.unpack_from(e + "HHIIIIIHHHHHH", hdr, 16)

        out = self.out
        out["machine"] = mach
        out["type"] = ET_TYPES.get(etype, f"unknown-{etype}")
        out["entry"] = entry
        out["flags"] = flags
        out["arch"] = self.arch_name(mach)

        # program headers
        std = 56 if self.bits == 64 else 32
        ent = max(phent, std)
        n = min(phnum, MAX_PH)
        if phnum > MAX_PH:
            self.err(f"e_phnum {phnum} capped at {MAX_PH}")
        if phoff and n:
            data = self.read(phoff, min(n * ent, MAX_TABLE_READ))
            cnt = min(n, len(data) // ent)
            if cnt < phnum:
                self.err(f"program header table truncated ({cnt} of {phnum})")
            fmt = e + ("IIQQQQQQ" if self.bits == 64 else "IIIIIIII")
            for i in range(cnt):
                if self.bits == 64:
                    pt, pf, po, pv, _pp, pfs, pms, _pa = struct.unpack_from(fmt, data, i * ent)
                else:
                    pt, po, pv, _pp, pfs, pms, pf, _pa = struct.unpack_from(fmt, data, i * ent)
                self.phdrs.append({"type": pt, "flags": pf, "offset": po, "vaddr": pv,
                                   "filesz": pfs, "memsz": pms})
        out["segments"] = len(self.phdrs)

        # section headers
        std = 64 if self.bits == 64 else 40
        ent = max(shent, std)
        n = min(shnum, MAX_SH)
        if shoff and n:
            data = self.read(shoff, min(n * ent, MAX_TABLE_READ))
            cnt = min(n, len(data) // ent)
            if cnt < shnum:
                self.err(f"section header table truncated ({cnt} of {shnum})")
            if self.bits == 64:
                fmt = e + "IIQQQQIIQQ"
            else:
                fmt = e + "IIIIIIIIII"
            for i in range(cnt):
                vals = struct.unpack_from(fmt, data, i * ent)
                self.shdrs.append({
                    "name_off": vals[0], "type": vals[1], "flags": vals[2], "addr": vals[3],
                    "offset": vals[4], "size": vals[5], "link": vals[6], "info": vals[7],
                    "entsize": vals[9], "name": "",
                })
        self.shstrndx = shstrndx
        if mach == 20 and (any(p["flags"] & PPC_VLE for p in self.phdrs) or any(sh["flags"] & PPC_VLE for sh in self.shdrs)):
            out["arch"] = "ppc-vle"  # Power Architecture VLE code (automotive MPC5xxx / SPC5 controllers)
        return True

    def arch_name(self, mach: int) -> str:
        if mach == 8:
            return "mips64" if self.bits == 64 else "mips"
        return ARCH.get(mach, f"unknown-{mach}")

    def load_section_names(self) -> None:
        shstr = b""
        if 0 < self.shstrndx < len(self.shdrs):
            shstr = self.sec_bytes(self.shdrs[self.shstrndx], MAX_STRTAB_READ)
        names: list[str] = []
        for i, sh in enumerate(self.shdrs):
            sh["name"] = _cstr(shstr, sh["name_off"])
            if sh["name"]:
                self.by_name.setdefault(sh["name"], sh)
            if i > 0 and len(names) < 500:
                names.append(sh["name"])
        self.out["sections"] = names
        has_symtab = any(sh["type"] == SHT_SYMTAB for sh in self.shdrs)
        self.out["has_symtab"] = has_symtab
        self.out["stripped"] = not has_symtab

    # ----- interp / dynamic -------------------------------------------------------------

    def load_interp(self) -> None:
        for p in self.phdrs:
            if p["type"] == PT_INTERP:
                data = self.read(p["offset"], min(p["filesz"], 4096))
                self.out["interp"] = _cstr(data, 0) or None
                return

    def load_dynamic(self) -> None:
        loc = None
        for p in self.phdrs:
            if p["type"] == PT_DYNAMIC:
                loc = (p["offset"], min(p["filesz"], MAX_SMALL_READ))
                break
        if loc is None:
            for sh in self.shdrs:
                if sh["type"] == SHT_DYNAMIC:
                    loc = (sh["offset"], min(sh["size"], MAX_SMALL_READ))
                    break
        if loc is None:
            return
        data = self.read(*loc)
        fmt = self.e + ("QQ" if self.bits == 64 else "II")
        step = 16 if self.bits == 64 else 8
        needed: list[int] = []
        rpaths: list[int] = []
        runpaths: list[int] = []
        soname_off = None
        strtab_va = None
        strsz = None
        flags = flags_1 = 0
        for i in range(len(data) // step):
            tag, val = struct.unpack_from(fmt, data, i * step)
            if tag == DT_NULL:
                break
            if tag == DT_NEEDED and len(needed) < 500:
                needed.append(val)
            elif tag == DT_SONAME:
                soname_off = val
            elif tag == DT_RPATH:
                rpaths.append(val)
            elif tag == DT_RUNPATH:
                runpaths.append(val)
            elif tag == DT_STRTAB:
                strtab_va = val
            elif tag == DT_STRSZ:
                strsz = val
            elif tag == DT_FLAGS:
                flags |= val
            elif tag == DT_FLAGS_1:
                flags_1 |= val
            elif tag == DT_BIND_NOW:
                flags |= DF_BIND_NOW
            elif tag == DT_TEXTREL:
                self.dyn_textrel = True
            elif tag in (DT_SYMTAB, DT_HASH, DT_GNU_HASH, DT_RELA, DT_RELASZ, DT_REL, DT_RELSZ):
                self.dyn_tables[tag] = val
        self.dyn_flags, self.dyn_flags_1 = flags, flags_1
        self.has_dynamic = True
        strtab = self._dynstr(strtab_va, strsz)
        self.dyn_strtab = strtab
        self.out["needed"] = [_cstr(strtab, o) for o in needed]
        if soname_off is not None:
            self.out["soname"] = _cstr(strtab, soname_off) or None
        if rpaths:
            self.out["rpath"] = ":".join(_cstr(strtab, o) for o in rpaths)
        if runpaths:
            self.out["runpath"] = ":".join(_cstr(strtab, o) for o in runpaths)

    def _dynstr(self, strtab_va: int | None, strsz: int | None) -> bytes:
        if strtab_va is not None:
            off = self.vaddr_off(strtab_va)
            if off is not None:
                n = min(strsz or MAX_SMALL_READ, MAX_STRTAB_READ)
                self.out["dynstr_range"] = [off, n]
                return self.read(off, n)
        sh = self.by_name.get(".dynstr")
        if sh is not None:
            self.out["dynstr_range"] = [sh["offset"], min(sh["size"], MAX_STRTAB_READ)]
            return self.sec_bytes(sh, MAX_STRTAB_READ)
        return b""

    # ----- notes ------------------------------------------------------------------------

    def load_notes(self) -> None:
        blobs: list[bytes] = []
        for sh in self.shdrs:
            # .note.* sections added with objcopy are PROGBITS, so match on name as well
            is_note = sh["type"] == SHT_NOTE or sh["name"].startswith(".note")
            if is_note and sh["type"] != SHT_NOBITS and sh["size"] and len(blobs) < 64:
                blobs.append(self.read(sh["offset"], min(sh["size"], MAX_NOTE_READ)))
        if not blobs:
            for p in self.phdrs:
                if p["type"] == PT_NOTE and p["filesz"] and len(blobs) < 64:
                    blobs.append(self.read(p["offset"], min(p["filesz"], MAX_NOTE_READ)))
        notes = [n for blob in blobs for n in _iter_notes(blob, self.e)]

        for ntype, name, desc in notes:
            if name == "GNU" and ntype == NT_GNU_BUILD_ID and self.out["build_id"] is None:
                self.out["build_id"] = desc.hex()
            elif name == "GNU" and ntype == NT_GNU_ABI_TAG and len(desc) >= 16 and self.out["abi_tag"] is None:
                osv, major, minor, sub = struct.unpack_from(self.e + "IIII", desc, 0)
                self.out["abi_tag"] = {
                    "os": ABI_OS.get(osv, f"unknown-{osv}"),
                    "kernel": f"{major}.{minor}.{sub}",
                }
            elif name == "GNU" and ntype == NT_GNU_PROPERTY_TYPE_0:
                self._gnu_properties(desc)
            elif name == "Android" and ntype == 1 and len(desc) >= 4 and self.out["android_ident"] is None:
                # NT_ANDROID_TYPE_IDENT: u32 API level, then (NDK r14+) char ndk_version[64], ndk_build_number[64]
                ident = {"api": struct.unpack_from(self.e + "I", desc, 0)[0]}
                if len(desc) >= 68:
                    ndk = _cstr(desc, 4)
                    if ndk and re.fullmatch(r"r\d+[a-z]?(?:-beta\d+)?", ndk):
                        ident["ndk"] = ndk
                if len(desc) >= 132:
                    build = _cstr(desc, 68)
                    if build and build.isdigit():
                        ident["ndk_build"] = build
                self.out["android_ident"] = ident
            elif name == "FDO" and ntype == NT_FDO_PACKAGING and self.out["package_note"] is None:
                try:
                    text = desc.rstrip(b"\0")
                    if len(text) > MAX_NOTE_READ:
                        raise ValueError("package note too large")
                    obj = json.loads(text.decode("utf-8"))
                    self.out["package_note"] = obj if isinstance(obj, dict) else {"value": obj}
                except Exception as ex:  # noqa: BLE001
                    self.err(f"package note: {type(ex).__name__}: {ex}")

    # ----- symbols ----------------------------------------------------------------------

    def _sym_records(self, sh: dict[str, Any]) -> Any:
        """Generator of (name_off, info, shndx) for every entry of a symbol table section."""
        ent = 24 if self.bits == 64 else 16
        data = self.sec_bytes(sh, MAX_SYM_READ)
        data = data[: (len(data) // ent) * ent]
        if self.bits == 64:
            return ((r[0], r[1], r[3]) for r in struct.iter_unpack(self.e + "IBBHQQ", data))
        return ((r[0], r[3], r[5]) for r in struct.iter_unpack(self.e + "IIIBBH", data))

    def _dynsym_from_dynamic(self) -> dict[str, Any] | None:
        """The dynamic symbol table located through the dynamic segment, for a file without section headers
        (OpenWrt's sstrip removes them): DT_SYMTAB gives its start, and the symbol count is DT_HASH's chain
        count or, with only DT_GNU_HASH, one past the last symbol its hash chains reach."""
        va = self.dyn_tables.get(DT_SYMTAB)
        off = self.vaddr_off(va) if va else None
        if off is None:
            return None
        ent = 24 if self.bits == 64 else 16
        count = None
        if DT_HASH in self.dyn_tables:
            hoff = self.vaddr_off(self.dyn_tables[DT_HASH])
            raw = self.read(hoff, 8) if hoff is not None else b""
            if len(raw) == 8:
                count = struct.unpack(self.e + "II", raw)[1]
        if count is None and DT_GNU_HASH in self.dyn_tables:
            count = self._gnu_hash_count(self.dyn_tables[DT_GNU_HASH])
        if not count:
            return None
        count = min(count, MAX_SYM_READ // ent)
        return {"type": SHT_DYNSYM, "offset": off, "size": count * ent, "link": 0, "name": ".dynsym"}

    def _gnu_hash_count(self, va: int) -> int | None:
        hoff = self.vaddr_off(va)
        hdr = self.read(hoff, 16) if hoff is not None else b""
        if len(hdr) < 16:
            return None
        nbuckets, symoffset, bloom_size, _shift = struct.unpack(self.e + "IIII", hdr)
        if not 0 < nbuckets <= 1 << 20 or bloom_size > 1 << 20:
            return None
        boff = hoff + 16 + bloom_size * (8 if self.bits == 64 else 4)
        raw = self.read(boff, nbuckets * 4)
        if len(raw) < nbuckets * 4:
            return None
        last = max(struct.unpack(self.e + "%dI" % nbuckets, raw))
        if last < symoffset:
            return symoffset
        coff = boff + nbuckets * 4
        for i in range(last, last + (1 << 16)):  # walk the last chain to its end marker (low bit set)
            raw = self.read(coff + (i - symoffset) * 4, 4)
            if len(raw) < 4:
                return None
            if struct.unpack(self.e + "I", raw)[0] & 1:
                return i + 1
        return None

    def load_symbols(self) -> None:
        symtab = None
        dynsym = None
        for sh in self.shdrs:
            if sh["type"] == SHT_SYMTAB and symtab is None:
                symtab = sh
            elif sh["type"] == SHT_DYNSYM and dynsym is None:
                dynsym = sh

        # Global function/object names this file defines (dynamic exports, plus the static symbol
        # table of unstripped files and relocatable objects): the fingerprint of the code it carries,
        # including statically linked libraries.
        defined: set[str] = set()
        if symtab is not None:
            try:
                strtab = self.strtab_of(symtab)
                names: list[str] = []
                for name_off, info, shndx in self._sym_records(symtab):
                    if not name_off:
                        continue
                    if (info & 0xF) not in (STT_OBJECT, STT_FUNC):
                        if shndx == SHN_UNDEF:  # an untyped reference still counts as a use of a mitigation
                            self._note_hardening_symbol(_cstr(strtab, name_off), defined=False, local=False)
                        continue
                    name = _cstr(strtab, name_off)
                    if not name:
                        continue
                    if shndx not in (SHN_UNDEF, 0xFFF1) and (info >> 4) in (STB_GLOBAL, STB_WEAK):
                        self._count_namespaces(name)
                    if len(names) < 2000:
                        names.append(name)
                    self.has_symtab_syms = True
                    self._note_hardening_symbol(name, defined=shndx not in (SHN_UNDEF,),
                                                local=(info >> 4) not in (STB_GLOBAL, STB_WEAK))
                    # strong definitions only: weak ones are mostly C++ inline/template (COMDAT) copies of
                    # header code that every *user* of a library emits
                    if (shndx not in (SHN_UNDEF, 0xFFF1) and (info >> 4) == STB_GLOBAL
                            and len(defined) < MAX_DEFINED):
                        defined.add(name)
                self.out["symbols_sample"] = names
            except Exception as ex:  # noqa: BLE001
                self.err(f"symtab: {type(ex).__name__}: {ex}")

        symtab_counted = symtab is not None  # an unstripped file's static table already counted its names
        dyn_strtab = None
        if dynsym is None:
            dynsym = self._dynsym_from_dynamic()
            dyn_strtab = self.dyn_strtab if dynsym is not None else None
        if dynsym is not None:
            strtab = dyn_strtab if dyn_strtab is not None else self.strtab_of(dynsym)
            exported = 0
            exp_names: list[str] = []
            imp_names: list[str] = []
            for name_off, info, shndx in self._sym_records(dynsym):
                bind = info >> 4
                # SHN_ABS (0xfff1) entries are version-definition markers, not code/data exports
                if shndx not in (SHN_UNDEF, 0xFFF1) and bind in (STB_GLOBAL, STB_WEAK):
                    exported += 1
                    if name_off:
                        name = _cstr(strtab, name_off)
                        if name and not symtab_counted:
                            self._count_namespaces(name)
                    if name_off and (len(exp_names) < 200 or len(defined) < MAX_DEFINED):
                        name = _cstr(strtab, name_off)
                        if name:
                            self._note_hardening_symbol(name, defined=True, local=False)
                            if len(exp_names) < 200:
                                exp_names.append(name)
                            if bind == STB_GLOBAL and len(defined) < MAX_DEFINED:
                                defined.add(name)
                elif shndx == SHN_UNDEF and name_off:
                    name = _cstr(strtab, name_off)
                    if name:
                        if len(imp_names) < 300:
                            imp_names.append(name)
                        self._note_hardening_symbol(name, defined=False, local=False)
            self.out["exported"] = exported
            self.out["exported_sample"] = exp_names
            self.out["imported_sample"] = imp_names
        if defined:
            self.out["defined_symbols"] = sorted(defined)
        if self.ns_counts:
            self.out["cxx_namespaces"] = dict(sorted(self.ns_counts.items(), key=lambda kv: -kv[1])[:MAX_NAMESPACES])

    def _count_namespaces(self, name: str) -> None:
        """Global and weak definitions per C++ namespace. A header-only library (asio, Eigen, fmt) is only ever
        present as weak (COMDAT) copies in the code that uses it, so the strong ``defined_symbols`` never hold it."""
        for key in cxx_namespace_keys(name):
            if key in self.ns_counts or len(self.ns_counts) < 4 * MAX_NAMESPACES:
                self.ns_counts[key] = self.ns_counts.get(key, 0) + 1

    def _gnu_properties(self, desc: bytes) -> None:
        """.note.gnu.property: the control-flow protection the whole binary was built with (the linker ANDs the
        feature bits of every input object)."""
        align = 8 if self.bits == 64 else 4
        pos = 0
        while pos + 8 <= len(desc):
            ptype, size = struct.unpack_from(self.e + "II", desc, pos)
            data = desc[pos + 8:pos + 8 + size]
            if len(data) >= 4 and ptype in (GNU_PROPERTY_X86_FEATURE_1_AND, GNU_PROPERTY_AARCH64_FEATURE_1_AND):
                self.cf_features[ptype] = struct.unpack_from(self.e + "I", data, 0)[0]
            pos += 8 + ((size + align - 1) & ~(align - 1))

    def _note_hardening_symbol(self, name: str, defined: bool, local: bool) -> None:
        """A reference (or a file-local definition) is use; an exported definition only provides the routine.
        In a static program the linker pulled the routine in because something referenced it, so any
        definition counts as use there (load_hardening decides)."""
        if name in ("__stack_chk_fail", "__stack_chk_guard", "__stack_chk_fail_local", "__stack_smash_handler"):
            kind = "canary"
        elif name.startswith("__") and name.endswith("_chk") and name != "__stack_chk":
            kind = "fortify"
        else:
            return
        used = not defined or local
        if kind == "canary":
            if used:
                self.has_canary = True
            else:
                self.provides_canary = True
        elif used:
            self.has_fortify = True
        else:
            self.provides_fortify = True

    def _mitigation(self, used: bool, provided: bool, static: bool) -> bool | None:
        """checksec's canary / FORTIFY answer, or None when the symbols cannot tell: a stripped static program,
        or a library that provides the routine itself (it calls it internally, not through a reference)."""
        if used or (static and provided):
            return True
        if provided:
            return None
        if static and not self.has_symtab_syms:
            return None
        return False

    def load_hardening(self) -> None:
        """Exploit-mitigation flags as built (checksec semantics). None = not applicable / not determinable."""
        if self.out.get("type") not in ("exec", "dyn") or self.out.get("is_kernel_module"):
            return
        stack = [p for p in self.phdrs if p["type"] == PT_GNU_STACK]
        relro = any(p["type"] == PT_GNU_RELRO for p in self.phdrs)
        now = bool(self.dyn_flags & DF_BIND_NOW or self.dyn_flags_1 & DF_1_NOW)
        if self.out["type"] == "exec":
            pie = False
        elif self.out.get("interp") or self.dyn_flags_1 & DF_1_PIE:
            pie = True
        else:
            pie = None  # a shared library: position independent by construction
        # static: no dynamic section, or a static-PIE (DF_1_PIE, no interpreter, nothing to load)
        static = not self.has_dynamic or bool(
            self.out["type"] == "dyn" and self.dyn_flags_1 & DF_1_PIE and not self.out.get("interp")
            and not self.out.get("needed"))
        self.out["hardening"] = {
            "nx": (not stack[0]["flags"] & PF_X) if stack else None,
            "pie": pie,
            "relro": ("full" if now else "partial") if relro else "none",
            "canary": self._mitigation(self.has_canary, self.provides_canary, static),
            "fortify": self._mitigation(self.has_fortify, self.provides_fortify, static),
            "textrel": self.dyn_textrel,
            "static": static,
        }
        weak = _insecure_search_path(":".join(x for x in (self.out.get("rpath"), self.out.get("runpath")) if x))
        if weak:
            self.out["hardening"]["insecure_rpath"] = weak
        mach = self.out.get("machine")
        if mach in (EM_386, EM_X86_64):  # Intel CET: indirect branch tracking, shadow stack
            bits = self.cf_features.get(GNU_PROPERTY_X86_FEATURE_1_AND, 0)
            self.out["hardening"].update({"cet_ibt": bool(bits & 1), "cet_shstk": bool(bits & 2)})
        elif mach == EM_AARCH64:  # Armv8.5 branch target identification, Armv8.3 pointer authentication
            bits = self.cf_features.get(GNU_PROPERTY_AARCH64_FEATURE_1_AND, 0)
            self.out["hardening"].update({"bti": bool(bits & 1), "pac": bool(bits & 2)})

    # ----- versions ---------------------------------------------------------------------

    def load_versions(self) -> None:
        for sh in self.shdrs:
            if sh["type"] == SHT_GNU_VERNEED:
                self.out["version_needs"] = self._verneed(sh)
            elif sh["type"] == SHT_GNU_VERDEF:
                self.out["version_defs"] = self._verdef(sh)

    def _verneed(self, sh: dict[str, Any]) -> list[dict[str, Any]]:
        e = self.e
        data = self.sec_bytes(sh, MAX_SMALL_READ)
        strtab = self.strtab_of(sh)
        res: list[dict[str, Any]] = []
        off = 0
        seen: set[int] = set()
        while off + 16 <= len(data) and len(res) < 1000 and off not in seen:
            seen.add(off)
            _vver, vcnt, vfile, vaux, vnext = struct.unpack_from(e + "HHIII", data, off)
            versions: list[str] = []
            aoff = off + vaux
            seen_aux: set[int] = set()
            for _ in range(min(vcnt, 1024)):
                if aoff + 16 > len(data) or aoff in seen_aux:
                    break
                seen_aux.add(aoff)
                _h, _fl, _o, vname, anext = struct.unpack_from(e + "IHHII", data, aoff)
                versions.append(_cstr(strtab, vname))
                if anext == 0:
                    break
                aoff += anext
            res.append({"file": _cstr(strtab, vfile), "versions": versions})
            if vnext == 0:
                break
            off += vnext
        return res

    def _verdef(self, sh: dict[str, Any]) -> list[str]:
        e = self.e
        data = self.sec_bytes(sh, MAX_SMALL_READ)
        strtab = self.strtab_of(sh)
        names: list[str] = []
        off = 0
        seen: set[int] = set()
        while off + 20 <= len(data) and len(names) < 1000 and off not in seen:
            seen.add(off)
            _ver, _fl, _ndx, _cnt, _hash, aux, vnext = struct.unpack_from(e + "HHHHIII", data, off)
            aoff = off + aux
            if aoff + 8 <= len(data):
                vname, _anext = struct.unpack_from(e + "II", data, aoff)
                name = _cstr(strtab, vname)
                if name:
                    names.append(name)
            if vnext == 0:
                break
            off += vnext
        return names

    # ----- misc sections ----------------------------------------------------------------

    def load_comment(self) -> None:
        sh = self.by_name.get(".comment")
        if sh is None:
            return
        data = self.sec_bytes(sh, 64 << 10)
        items = []
        for part in data.split(b"\0"):
            if part and len(items) < 200:
                items.append(part.decode("utf-8", "replace"))
        self.out["comment"] = items

    def load_arm_attributes(self) -> None:
        """.ARM.attributes (aeabi build attributes): the CPU architecture and name the object was compiled for, its
        profile and float ABI, and Tag_compatibility's vendor ("gnu": a GCC-compatible toolchain built it)."""
        sh = self.by_name.get(".ARM.attributes")
        if sh is None:
            return
        data = self.sec_bytes(sh, 4096)
        if data[:1] != b"A":
            return
        out: dict[str, Any] = {}
        pos = 1
        while pos + 4 <= len(data):
            length = struct.unpack_from(self.e + "I", data, pos)[0]
            if length < 5:
                break
            end = min(len(data), pos + length)
            nul = data.find(b"\0", pos + 4, end)
            if nul < 0:
                break
            if data[pos + 4:nul] == b"aeabi":
                p = nul + 1
                while p + 5 <= end:
                    kind = data[p]
                    size = struct.unpack_from(self.e + "I", data, p + 1)[0]
                    if size < 5:
                        break
                    if kind == 1:  # Tag_File: the attributes of the whole object
                        _arm_tags(data, p + 5, min(end, p + size), out)
                    p += size
            pos += length
        if out:
            self.out["arm_attributes"] = out

    def load_debugaltlink(self) -> None:
        """.gnu_debugaltlink: path of the shared DWARF file dwz factored out ("/usr/lib/debug/.dwz/
        x86_64-linux-gnu/coreutils.debug" on Debian, where the file is named after the binary package)."""
        sh = self.by_name.get(".gnu_debugaltlink")
        if sh is None:
            return
        data = self.sec_bytes(sh, 4096)
        path = data.split(b"\0", 1)[0]
        if path:
            self.out["debugaltlink"] = path.decode("utf-8", "replace")

    def load_debuglink(self) -> None:
        """.gnu_debuglink: file name of the separate debug file (then padding and a CRC32). RPM builds name it
        "<file>-<version>-<release>.<arch>.debug" (libstdc++.so.6.0.33-14.2.1-3.fc40.x86_64.debug); Debian's
        are build-id names. Only the name is kept (distro_versions.parse_rpm_debuglink reads it)."""
        sh = self.by_name.get(".gnu_debuglink")
        if sh is None:
            return
        name = self.sec_bytes(sh, 1024).split(b"\0", 1)[0]
        if name and len(name) < 512:
            self.out["debuglink"] = name.decode("utf-8", "replace")

    def load_modinfo(self) -> None:
        sh = self.by_name.get(".modinfo")
        if sh is None:
            return
        data = self.sec_bytes(sh, MAX_SMALL_READ)
        info: dict[str, list[str]] = {}
        for item in data.split(b"\0"):
            if not item:
                continue
            key, sep, value = item.decode("utf-8", "replace").partition("=")
            if not sep or not key:
                continue
            info.setdefault(key, []).append(value)
        self.out["modinfo"] = info

    def load_qnx_info(self) -> None:
        """QNX ``QNX_info`` section (written by the QNX build tools / ``usemsg -i``): NAME=, DESCRIPTION=,
        VERSION=, DATE=, STATE=, HOST=, USER=, TAGID= records separated by NUL or newlines."""
        sh = self.by_name.get("QNX_info")
        if sh is None:
            return
        data = self.sec_bytes(sh, 64 << 10)
        info: dict[str, str] = {}
        for item in data.replace(b"\n", b"\0").split(b"\0"):
            key, sep, value = item.decode("utf-8", "replace").strip().partition("=")
            if sep and key.isupper() and len(key) <= 32 and key not in info:
                info[key] = value.strip()[:500]
        if info:
            self.out["qnx_info"] = info

    def load_banner(self) -> None:
        if self.mm is None:
            return
        limit = min(self.size, MAX_SCAN)
        pos = 0
        for _ in range(64):
            i = self.mm.find(b"Linux version ", pos, limit)
            if i < 0:
                return
            m = KERNEL_BANNER.match(self.mm[i:i + 1024])
            if m:
                self.out["kernel_banner"] = m.group().decode("ascii", "replace")
                return
            pos = i + 1

    # ----- Go buildinfo -----------------------------------------------------------------

    def load_go(self) -> None:
        if self.mm is None:
            return
        limit = min(self.size, MAX_SCAN)
        pos = 0
        for _ in range(32):
            idx = self.mm.find(GO_MAGIC, pos, limit)
            if idx < 0:
                return
            try:
                res = self._go_at(idx)
            except Exception as ex:  # noqa: BLE001
                self.err(f"go buildinfo: {type(ex).__name__}: {ex}")
                res = None
            if res is not None:
                if (res.get("main") or {}).get("version") in (None, "", "(devel)") and \
                        not res.get("settings", {}).get("-ldflags"):
                    self.step("go strings", self._go_release_strings, res)
                self.out["go_buildinfo"] = res
                return
            pos = idx + 1

    # ----- PHP extension module entry -------------------------------------------------------

    def load_php_module(self) -> None:
        """A PHP extension's ``zend_module_entry`` (what its ``get_module()`` returns): the module's name and
        release, read through the pointers at their fixed offsets (stable since PHP 5). The entry is found in
        writable data by its leading size and Zend API number, and confirmed by its trailing build-id pointer
        ("API20220829,NTS"); program headers suffice, so section-stripped (sstrip) files read too."""
        if self.mm is None:
            return
        m = _ZEND_BUILD_ID.search(self.mm, 0, min(self.size, MAX_SCAN))
        if m is None:
            return
        api = int(m.group(1))
        ptr = 8 if self.bits == 64 else 4
        name_at, version_at = (32, 88) if ptr == 8 else (20, 48)
        pfmt = self.e + ("Q" if ptr == 8 else "I")
        head = struct.Struct(self.e + "H2xI")
        for p in self.phdrs:
            if p["type"] != PT_LOAD or not p["flags"] & 2 or not p["filesz"]:
                continue
            data = self.read(p["offset"], min(p["filesz"], 16 << 20))
            # sstrip drops trailing zero bytes, even the high bytes of the entry's last pointer: the loader
            # zero-fills the rest of the segment, and so does this
            data += bytes(min(max(p["memsz"] - len(data), 0), 4096))
            for k in range(0, len(data) - version_at - ptr + 1, ptr):
                size, entry_api = head.unpack_from(data, k)
                if entry_api != api or not version_at + ptr <= size <= 512 or k + size > len(data):
                    continue
                build = self._cstr_at(struct.unpack_from(pfmt, data, k + size - ptr)[0])
                if not build or not build.startswith(b"API%d" % api):
                    continue
                name = self._cstr_at(struct.unpack_from(pfmt, data, k + name_at)[0])
                version = self._cstr_at(struct.unpack_from(pfmt, data, k + version_at)[0])
                if name and re.fullmatch(rb"[A-Za-z][\w.+-]{0,63}", name):
                    self.out["php_module"] = {"name": name.decode(), "api": api, "build_id": build.decode(),
                                              "version": version.decode() if version and re.fullmatch(
                                                  rb"[\w.+~-]{1,64}", version) else None}
                    return

    def load_gst_plugin(self) -> None:
        """A GStreamer plugin's ``GstPluginDesc`` (what ``gst_plugin_<name>_get_desc()`` returns): the plugin's
        name, release, license, source module, package and origin, read through the pointers at their fixed
        offsets (unchanged since GStreamer 0.10). The descriptor is not exported, so it is found as the data
        that points at the plugin's name with the API major/minor in front; a pointer the linker left zero for
        the loader (aarch64 BFD, lld) is read from its RELATIVE relocation's addend."""
        if self.mm is None or b"_get_desc\0" not in self.dyn_strtab:
            return
        names = {m.group(1) for m in re.finditer(rb"(?<=\0)gst_plugin_(\w{1,64})_get_desc\0", self.dyn_strtab)}
        if len(names) != 1:
            return
        name = names.pop()
        ptr = 8 if self.bits == 64 else 4
        pfmt = self.e + ("Q" if ptr == 8 else "I")
        targets: set[int] = set()
        pos = 0
        end = min(self.size, MAX_SCAN)
        while len(targets) < 64:
            # (no NUL required in front: the linker merges a string into the tail of a longer one)
            pos = self.mm.find(name + b"\0", pos, end)
            if pos < 0:
                break
            va = self._off_vaddr(pos)
            if va is not None:
                targets.add(va)
            pos += 1
        if not targets:
            return
        slots: list[int] = []
        for p in self.phdrs:
            if p["type"] != PT_LOAD or not p["flags"] & 2 or not p["filesz"]:
                continue
            data = self.read(p["offset"], min(p["filesz"], 16 << 20))
            for t in targets:
                needle = struct.pack(pfmt, t)
                k = data.find(needle)
                while k >= 0 and len(slots) < 32:
                    if k % ptr == 0:
                        slots.append(p["vaddr"] + k)
                    k = data.find(needle, k + 1)
        slots += [off for off, add in self._relative_addends().items() if add in targets]
        for slot in slots:
            base = slot - 8
            off = self.vaddr_off(base)
            head = self.read(off, 8) if off is not None else b""
            if len(head) < 8:
                continue
            major, minor = struct.unpack(self.e + "ii", head)
            if not (major == 1 and 0 <= minor < 100 or (major, minor) == (0, 10)):
                continue
            fields = [self._ptr_at(base + 8 + ptr * i) for i in range(8)]
            strs = [self._cstr_at(fields[i]) if fields[i] else None for i in (3, 4, 5, 6, 7)]
            version = strs[0]
            if not version or not re.fullmatch(rb"\d+(?:\.\d+){1,3}(?:[\w.+~-]{0,32})", version):
                continue
            safe = [s.decode("utf-8", "replace") if s and re.fullmatch(rb"[\x20-\x7e]{1,96}", s) else None
                    for s in strs]
            self.out["gst_plugin"] = {"name": name.decode(), "api": f"{major}.{minor}", "version": safe[0],
                                      "license": safe[1], "source": safe[2], "package": safe[3],
                                      "origin": safe[4]}
            return

    def _off_vaddr(self, off: int) -> int | None:
        for p in self.phdrs:
            if p["type"] == PT_LOAD and p["filesz"] and p["offset"] <= off < p["offset"] + p["filesz"]:
                return p["vaddr"] + (off - p["offset"])
        return None

    def _relative_addends(self) -> dict[int, int]:
        """slot address -> addend of every RELATIVE relocation in the dynamic RELA table (empty for REL
        tables, whose addends sit in place)."""
        cached = getattr(self, "_rel_add", None)
        if cached is not None:
            return cached
        self._rel_add: dict[int, int] = {}
        rtype = RELATIVE_TYPE.get(self.out.get("machine") or -1)
        va, size = self.dyn_tables.get(DT_RELA), self.dyn_tables.get(DT_RELASZ)
        off = self.vaddr_off(va) if va else None
        if rtype is None or off is None or not size:
            return self._rel_add
        ent = 24 if self.bits == 64 else 12
        raw = self.read(off, min(size, MAX_TABLE_READ))
        fmt = self.e + ("QQq" if self.bits == 64 else "IIi")
        for r_off, info, add in struct.iter_unpack(fmt, raw[: len(raw) // ent * ent]):
            t = info & 0xFFFFFFFF if self.bits == 64 else info & 0xFF
            if t == rtype:
                self._rel_add[r_off] = add
        return self._rel_add

    def _ptr_at(self, addr: int) -> int | None:
        off = self.vaddr_off(addr)
        raw = self.read(off, 8 if self.bits == 64 else 4) if off is not None else b""
        if len(raw) < (8 if self.bits == 64 else 4):
            return None
        val = struct.unpack(self.e + ("Q" if self.bits == 64 else "I"), raw)[0]
        return val or self._relative_addends().get(addr)

    def _cstr_at(self, addr: int) -> bytes | None:
        off = self.vaddr_off(addr) if addr else None
        if off is None:
            return None
        s = self.read(off, 96)
        end = s.find(b"\0")
        return s[:end] if end > 0 else None

    def _go_release_strings(self, res: dict[str, Any]) -> None:
        """Release-shaped string variables of a Go program built without a module version: the {ptr, len}
        headers in initialised data (``.data``/``.noptrdata``) that point at exactly a release such as
        "v1.9.2". A build's ``-X main.version=…`` lands there, and with ``-trimpath`` the build info keeps
        no record of the flag."""
        ptr = 8 if self.bits == 64 else 4
        fmt = self.e + ("QQ" if ptr == 8 else "II")
        found: dict[str, int] = {}
        for name in (".data", ".noptrdata"):
            sh = self.by_name.get(name)
            if sh is None:
                continue
            data = self.sec_bytes(sh, 16 << 20)
            for k in range(0, len(data) - 2 * ptr + 1, ptr):
                dptr, dlen = struct.unpack_from(fmt, data, k)
                if not 3 <= dlen <= 24:
                    continue
                doff = self.vaddr_off(dptr)
                if doff is None:
                    continue
                s = self.read(doff, dlen)
                if _GO_RELEASE.fullmatch(s):
                    v = s.decode("ascii")
                    found[v] = found.get(v, 0) + 1
                    if len(found) > 64:
                        return
        if found:
            res["release_strings"] = sorted(found)

    def _uvstr(self, pos: int) -> tuple[bytes | None, int]:
        buf = self.read(pos, 10)
        dec = _uvarint(buf)
        if dec is None:
            return None, pos
        length, used = dec
        if length > MAX_MODINFO_READ:
            return None, pos
        start = pos + used
        data = self.read(start, length)
        if len(data) != length:
            return None, start
        return data, start + length

    def _gostr_at(self, addr: int, ptr: int, e: str) -> bytes | None:
        off = self.vaddr_off(addr)
        if off is None:
            return None
        hdr = self.read(off, 2 * ptr)
        if len(hdr) < 2 * ptr:
            return None
        dptr, dlen = struct.unpack_from(e + ("II" if ptr == 4 else "QQ"), hdr, 0)
        if dlen > MAX_MODINFO_READ:
            return None
        doff = self.vaddr_off(dptr)
        if doff is None:
            return None
        data = self.read(doff, dlen)
        return data if len(data) == dlen else None

    def _go_at(self, idx: int) -> dict[str, Any] | None:
        hdr = self.read(idx, 32)
        if len(hdr) < 32:
            return None
        ptr = hdr[14]
        flags = hdr[15]
        if ptr not in (4, 8):
            return None
        e = ">" if flags & 1 else "<"
        if flags & 2:
            ver, pos = self._uvstr(idx + 32)
            mod, _ = self._uvstr(pos) if ver is not None else (None, pos)
        else:
            pfmt = e + ("I" if ptr == 4 else "Q")
            vraw = self.read(idx + 16, ptr)
            mraw = self.read(idx + 16 + ptr, ptr)
            if len(vraw) < ptr or len(mraw) < ptr:
                return None
            ver = self._gostr_at(struct.unpack_from(pfmt, vraw, 0)[0], ptr, e)
            mod = self._gostr_at(struct.unpack_from(pfmt, mraw, 0)[0], ptr, e)
        if ver is None or b"go" not in ver[:32]:
            return None

        text = mod.decode("utf-8", "replace") if mod else ""
        if len(text) >= 33 and text[-17] == "\n":
            text = text[16:-16]
        else:
            text = ""

        path = None
        main: dict[str, str] = {}
        deps: list[dict[str, Any]] = []
        settings: dict[str, str] = {}
        for line in text.split("\n"):
            parts = line.split("\t")
            tag = parts[0]
            if tag == "path" and len(parts) > 1:
                path = parts[1]
            elif tag == "mod" and len(parts) > 1:
                main = _modrec(parts[1:])
            elif tag == "dep" and len(parts) > 1 and len(deps) < 100000:
                deps.append(_modrec(parts[1:]))
            elif tag == "=>" and deps and len(parts) > 1:
                deps[-1]["replace"] = _modrec(parts[1:])
            elif tag == "build" and len(parts) > 1:
                key, _, value = parts[1].partition("=")
                if key:
                    settings[key] = value
        if path is None:
            path = main.get("path")
        return {
            "go_version": ver.decode("utf-8", "replace").split(" ")[0] if ver else None,
            "path": path,
            "main": main,
            "deps": deps,
            "settings": settings,
        }

    # ----- Rust cargo-auditable ---------------------------------------------------------

    def load_rust(self) -> None:
        sh = self.by_name.get(".dep-v0")
        if sh is None:
            return
        raw = self.sec_bytes(sh, MAX_TABLE_READ)
        js = zlib.decompressobj().decompress(raw, 32 << 20)
        data = json.loads(js.decode("utf-8", "replace"))
        pkgs = data.get("packages", []) if isinstance(data, dict) else []
        out: list[dict[str, str]] = []
        for p in pkgs[:200000]:
            if isinstance(p, dict):
                dep = {
                    "name": str(p.get("name", "")),
                    "version": str(p.get("version", "")),
                    "source": str(p.get("source", "")),
                }
                if p.get("root") is True:
                    dep["root"] = True  # the package the binary was built from
                out.append(dep)
        self.out["rust_deps"] = out
