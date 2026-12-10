"""A release a shared library exports as a data symbol.

Some libraries publish their release as an exported integer instead of a string: libunistring's
``_libunistring_version`` is (major << 8) | minor. This reads that symbol's value from the dynamic symbol table of
an ELF shared library (the bytes its address maps to through the program headers) and names the release.
"""

from __future__ import annotations

import struct

from ...model import Candidate, Evidence
from ..signatures import get_database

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


def exported_objects(buf: bytes, wanted: set[str]) -> dict[str, bytes]:
    """name -> the first 8 bytes of each wanted exported data object of an ELF file (empty when unreadable)."""
    if buf[:4] != b"\x7fELF" or len(buf) < 64:
        return {}
    is64, e = buf[4] == 2, "<" if buf[5] == 1 else ">"
    try:
        if is64:
            phoff, shoff = struct.unpack_from(e + "QQ", buf, 0x20)
            phentsize, phnum, shentsize, shnum = struct.unpack_from(e + "HHHH", buf, 0x36)
        else:
            phoff, shoff = struct.unpack_from(e + "II", buf, 0x1C)
            phentsize, phnum, shentsize, shnum = struct.unpack_from(e + "HHHH", buf, 0x2A)
        loads = []
        for i in range(phnum):
            o = phoff + i * phentsize
            if is64:
                ptype, _fl, off, vaddr, _pa, filesz = struct.unpack_from(e + "IIQQQQ", buf, o)
            else:
                ptype, off, vaddr, _pa, filesz = struct.unpack_from(e + "IIIII", buf, o)
            if ptype == 1:
                loads.append((vaddr, off, filesz))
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
    for _sha, nodes in sorted(view.unique_leaf_files().items()):
        n = nodes[0]
        if n.fmt != "elf" or not 64 <= (n.size or 0) <= MAX_FILE:
            continue
        ef = facts.elf(n) or {}
        if not set(ef.get("exported_sample") or []) & names and not set(ef.get("defined_symbols") or []) & names:
            continue
        try:
            with open(view.blob_path(n), "rb") as f:
                buf = f.read()
        except OSError:
            continue
        e = "<" if buf[5:6] == b"\x01" else ">"
        paths = sorted({x.path for x in nodes})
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
