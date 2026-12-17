"""A release a shared library exports as a data symbol.

Some libraries publish their release as an exported integer instead of a string: libunistring's
``_libunistring_version`` is (major << 8) | minor. This reads that symbol's value from the dynamic symbol table of
an ELF shared library (the bytes its address maps to through the program headers) and names the release.
"""

from __future__ import annotations

import struct

from ...model import Candidate, Evidence
from ..rules.index import get_database
from ._util import item

MAX_FILE = 64 << 20
SHT_DYNSYM = 11
STT_OBJECT = 1


def _hexversion(raw: bytes, e: str) -> str | None:
    """(major << 16) | (minor << 8) | subminor, gnulib's HEXVERSION: 0x010200 is 1.2, 0x00090a is 0.9.10."""
    v = struct.unpack(e + "I", raw[:4])[0] if len(raw) >= 4 else None
    if v is None or not 0x000100 <= v <= 0x09FFFF:
        return None
    major, minor, sub = v >> 16, v >> 8 & 0xFF, v & 0xFF
    if minor > 50 or sub > 50:
        return None
    return f"{major}.{minor}.{sub}" if sub else f"{major}.{minor}"


# exported data symbol -> (project, reading of its bytes)
SYMBOLS = {
    "_libunistring_version": ("libunistring", _hexversion),
}


def _ldap_vendor(v: int) -> str | None:
    """LDAP_VENDOR_VERSION, major * 10000 + minor * 100 + patch: 20608 is OpenLDAP 2.6.8."""
    if not 20000 <= v < 40000 or v // 100 % 100 > 30:
        return None
    return f"{v // 10000}.{v // 100 % 100}.{v % 100}"


# project -> (the vendor-name string the code loads, a symbol the library defines, reading of the immediate the code
# stores next to it). OpenLDAP's ldap_get_option(LDAP_OPT_API_INFO) fills ldapai_vendor_name with a copy of
# "OpenLDAP" and ldapai_vendor_version with LDAP_VENDOR_VERSION.
VENDOR_VERSIONS = {
    "openldap": (b"OpenLDAP\0", "ldap_get_option", _ldap_vendor),
}
WINDOW = 24  # instructions after the string's address is loaded


def _segments(buf: bytes):
    """(is64, byte order, PT_LOAD segments as (vaddr, file offset, file size)), or None when unreadable."""
    if buf[:4] != b"\x7fELF" or len(buf) < 64:
        return None
    is64, e = buf[4] == 2, "<" if buf[5] == 1 else ">"
    try:
        if is64:
            phoff = struct.unpack_from(e + "Q", buf, 0x20)[0]
            phentsize, phnum = struct.unpack_from(e + "HH", buf, 0x36)
        else:
            phoff = struct.unpack_from(e + "I", buf, 0x1C)[0]
            phentsize, phnum = struct.unpack_from(e + "HH", buf, 0x2A)
        loads = []
        for i in range(phnum):
            o = phoff + i * phentsize
            if is64:
                ptype, _fl, off, vaddr, _pa, filesz = struct.unpack_from(e + "IIQQQQ", buf, o)
            else:
                ptype, off, vaddr, _pa, filesz = struct.unpack_from(e + "IIIII", buf, o)
            if ptype == 1:
                loads.append((vaddr, off, filesz))
    except struct.error:
        return None
    return is64, e, loads


def _to_vaddr(loads, off: int) -> int | None:
    for vaddr, foff, filesz in loads:
        if foff <= off < foff + filesz:
            return vaddr + off - foff
    return None


def _to_off(loads, va: int) -> int | None:
    for vaddr, foff, filesz in loads:
        if vaddr <= va < vaddr + filesz:
            return foff + va - vaddr
    return None


def vendor_version(buf: bytes, text: bytes, read) -> str | None:
    """The one release the code stores as an immediate shortly after loading the address of ``text`` (x86-64 and
    AArch64); None when there is none or more than one."""
    seg = _segments(buf)
    if not seg or not seg[0]:
        return None
    _is64, e, loads = seg
    machine = struct.unpack_from(e + "H", buf, 0x12)[0]
    try:
        import capstone
    except ImportError:
        return None
    found: set[str] = set()

    def names_text(va: int) -> bool:
        off = _to_off(loads, va)
        return off is not None and buf[off: off + len(text)] == text

    if machine == 62:  # x86-64: lea r64, [rip + disp32]
        import re
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        md.detail = True
        for m in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", buf):
            pos = m.start()
            pc = _to_vaddr(loads, pos)
            if pc is None or pos + 7 > len(buf):
                continue
            disp = struct.unpack_from("<i", buf, pos + 3)[0]
            if not names_text(pc + 7 + disp):
                continue
            for n, ins in enumerate(md.disasm(buf[pos: pos + 15 * WINDOW], pc)):
                if n >= WINDOW or ins.mnemonic in ("ret", "jmp") or ins.mnemonic.startswith("j"):
                    break
                ops = ins.operands
                if (ins.mnemonic == "mov" and len(ops) == 2 and ops[0].type == capstone.x86.X86_OP_MEM
                        and ops[1].type == capstone.x86.X86_OP_IMM and ops[0].size == 4):
                    v = read(ops[1].imm & 0xFFFFFFFF)
                    if v:
                        found.add(v)
    elif machine == 183 and e == "<":  # AArch64: adrp xN, page ; add xN, xN, #lo12
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        for pos in range(0, len(buf) - 8, 4):
            w = struct.unpack_from("<I", buf, pos)[0]
            if w & 0x9F000000 != 0x90000000:
                continue
            pc = _to_vaddr(loads, pos)
            if pc is None:
                continue
            imm = ((w >> 5 & 0x7FFFF) << 2 | w >> 29 & 3)
            imm = (imm - (1 << 21) if imm & 1 << 20 else imm) << 12
            page, rd = (pc & ~0xFFF) + imm, w & 31
            for k in range(1, 5):
                a = struct.unpack_from("<I", buf, pos + 4 * k)[0] if pos + 4 * k + 4 <= len(buf) else 0
                if a & 0xFFC00000 == 0x91000000 and a >> 5 & 31 == rd:
                    if not names_text(page + (a >> 10 & 0xFFF)):
                        break
                    consts: dict[str, int] = {}
                    for ins in md.disasm(buf[pos: pos + 4 * WINDOW], pc):
                        if ins.mnemonic in ("ret", "b", "br") or ins.mnemonic.startswith("b."):
                            break
                        parts = [p.strip() for p in ins.op_str.split(",")]
                        if ins.mnemonic in ("mov", "movz") and len(parts) == 2 and parts[1].startswith("#"):
                            try:
                                consts[parts[0]] = int(parts[1][1:], 0)
                            except ValueError:
                                pass
                        elif ins.mnemonic == "str" and parts and parts[0].startswith("w") and parts[0] in consts:
                            v = read(consts[parts[0]])
                            if v:
                                found.add(v)
                    break
    return found.pop() if len(found) == 1 else None


def exported_objects(buf: bytes, wanted: set[str]) -> dict[str, bytes]:
    """name -> the first 8 bytes of each wanted exported data object of an ELF file (empty when unreadable)."""
    seg = _segments(buf)
    if not seg:
        return {}
    is64, e, loads = seg
    try:
        if is64:
            shoff = struct.unpack_from(e + "Q", buf, 0x28)[0]
            shentsize, shnum = struct.unpack_from(e + "HH", buf, 0x3A)
        else:
            shoff = struct.unpack_from(e + "I", buf, 0x20)[0]
            shentsize, shnum = struct.unpack_from(e + "HH", buf, 0x2E)
        secs = []
        for i in range(shnum):
            o = shoff + i * shentsize
            if is64:
                _n, typ, _f, _a, off, size, link, _i, _al, ent = struct.unpack_from(e + "IIQQQQIIQQ", buf, o)
            else:
                _n, typ, _f, _a, off, size, link, _i, _al, ent = struct.unpack_from(e + "IIIIIIIIII", buf, o)
            secs.append((typ, off, size, link, ent))
    except struct.error:
        return {}
    out: dict[str, bytes] = {}
    for typ, off, size, link, ent in secs:
        if typ != SHT_DYNSYM or not ent or link >= len(secs):
            continue
        str_off = secs[link][1]
        for j in range(min(size // ent, 1 << 16)):
            o = off + j * ent
            try:
                if is64:
                    name, info, _oth, shndx, value, _sz = struct.unpack_from(e + "IBBHQQ", buf, o)
                else:
                    name, value, _sz, info, _oth, shndx = struct.unpack_from(e + "IIIBBH", buf, o)
            except struct.error:
                break
            if info & 0xF != STT_OBJECT or shndx == 0:
                continue
            end = buf.find(b"\0", str_off + name, str_off + name + 128)
            sym = bytes(buf[str_off + name: end]).decode("ascii", "replace") if end > 0 else ""
            if sym not in wanted:
                continue
            for vaddr, foff, filesz in loads:
                if vaddr <= value < vaddr + filesz:
                    p = foff + value - vaddr
                    out[sym] = bytes(buf[p: p + 8])
                    break
    return out


def detect_version_symbols(view, facts) -> list[Candidate]:
    db = get_database()
    out: list[Candidate] = []
    names = set(SYMBOLS)
    vendor_syms = {sym for _t, sym, _r in VENDOR_VERSIONS.values()}
    for _sha, nodes in sorted(view.unique_leaf_files().items()):
        with item(facts, nodes[0].path):
            n = nodes[0]
            if n.fmt != "elf" or not 64 <= (n.size or 0) <= MAX_FILE:
                continue
            ef = facts.elf(n) or {}
            syms = set(ef.get("exported_sample") or []) | set(ef.get("defined_symbols") or [])
            if not syms & (names | vendor_syms):
                continue
            try:
                with open(view.blob_path(n), "rb") as f:
                    buf = f.read()
            except OSError:
                continue
            e = "<" if buf[5:6] == b"\x01" else ">"
            paths = sorted({x.path for x in nodes})
            for project, (text, sym, read) in sorted(VENDOR_VERSIONS.items()):
                if sym not in syms or text not in buf:
                    continue
                version = vendor_version(buf, text, read)
                if not version:
                    continue
                sig = db.signatures.get(project)
                out.append(Candidate(
                    name=sig.name if sig else project, version=version, type="library",
                    supplier=sig.supplier if sig else None, origin="open-source",
                    licenses=[sig.license] if sig and sig.license else [], purl_type="generic",
                    cpe=sig.cpe if sig else None, files=paths,
                    evidence=[Evidence(method=f"binary:vendor-version:{project}",
                                       detail="the release the code stores beside the vendor name it reports",
                                       location=paths[0], quote=f"{text.rstrip(bytes(1)).decode()} {version}",
                                       confidence=0.8)],
                    properties={"firmbom:version_basis": "vendor version immediate"},
                    group_key=f"sig:{project}" if sig else f"name:{project}", description=None))
            for sym, raw in sorted(exported_objects(buf, names).items()):
                project, read = SYMBOLS[sym]
                version = read(raw, e)
                if not version:
                    continue
                sig = db.signatures.get(project)
                out.append(Candidate(
                    name=sig.name if sig else project, version=version, type="library",
                    supplier=sig.supplier if sig else None, origin="open-source",
                    licenses=[sig.license] if sig and sig.license else [], purl_type="generic",
                    cpe=sig.cpe if sig else None, files=paths,
                    evidence=[Evidence(method=f"binary:version-symbol:{project}",
                                       detail=f"the release the library exports as {sym}", location=paths[0],
                                       quote=f"{sym} = {raw[:4].hex()}", confidence=0.8)],
                    properties={"firmbom:version_basis": "exported version symbol"},
                    group_key=f"sig:{project}" if sig else f"name:{project}", description=None))
    return out


DETECTORS = [detect_version_symbols]
