""".NET (ECMA-335) assembly identity from a PE file's CLR metadata.

Reads the CLI header (data directory 14), the metadata root ("BSJB"), and the compressed table
stream ("#~" / "#-") far enough to decode the Assembly row (name, version, culture, public key) and
the AssemblyRef rows (the assemblies it was compiled against). Every offset is bounds-checked;
a malformed file gives None, never an exception.
"""

from __future__ import annotations

import hashlib
import struct
from typing import Any

MAX_REFS = 500

# Column kinds: an int is a fixed width; "s"/"g"/"b" are #Strings/#GUID/#Blob heap indices;
# ("t", table) is a simple table index; ("c", name) is a coded index.
_CODED: dict[str, tuple[int, tuple[int, ...]]] = {
    "TypeDefOrRef": (2, (0x02, 0x01, 0x1B)),
    "HasConstant": (2, (0x04, 0x08, 0x17)),
    "HasCustomAttribute": (5, (0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11,
                               0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B)),
    "HasFieldMarshal": (1, (0x04, 0x08)),
    "HasDeclSecurity": (2, (0x02, 0x06, 0x20)),
    "MemberRefParent": (3, (0x02, 0x01, 0x1A, 0x06, 0x1B)),
    "HasSemantics": (1, (0x14, 0x17)),
    "MethodDefOrRef": (1, (0x06, 0x0A)),
    "MemberForwarded": (1, (0x04, 0x06)),
    "Implementation": (2, (0x26, 0x23, 0x27)),
    "CustomAttributeType": (3, (0x06, 0x0A)),
    "ResolutionScope": (2, (0x00, 0x1A, 0x23, 0x01)),
}

_SCHEMA: dict[int, tuple] = {
    0x00: (2, "s", "g", "g", "g"),
    0x01: (("c", "ResolutionScope"), "s", "s"),
    0x02: (4, "s", "s", ("c", "TypeDefOrRef"), ("t", 0x04), ("t", 0x06)),
    0x03: (("t", 0x04),),
    0x04: (2, "s", "b"),
    0x05: (("t", 0x06),),
    0x06: (4, 2, 2, "s", "b", ("t", 0x08)),
    0x07: (("t", 0x08),),
    0x08: (2, 2, "s"),
    0x09: (("t", 0x02), ("c", "TypeDefOrRef")),
    0x0A: (("c", "MemberRefParent"), "s", "b"),
    0x0B: (2, ("c", "HasConstant"), "b"),
    0x0C: (("c", "HasCustomAttribute"), ("c", "CustomAttributeType"), "b"),
    0x0D: (("c", "HasFieldMarshal"), "b"),
    0x0E: (2, ("c", "HasDeclSecurity"), "b"),
    0x0F: (2, 4, ("t", 0x02)),
    0x10: (4, ("t", 0x04)),
    0x11: ("b",),
    0x12: (("t", 0x02), ("t", 0x14)),
    0x13: (("t", 0x14),),
    0x14: (2, "s", ("c", "TypeDefOrRef")),
    0x15: (("t", 0x02), ("t", 0x17)),
    0x16: (("t", 0x17),),
    0x17: (2, "s", "b"),
    0x18: (2, ("t", 0x06), ("c", "HasSemantics")),
    0x19: (("t", 0x02), ("c", "MethodDefOrRef"), ("c", "MethodDefOrRef")),
    0x1A: ("s",),
    0x1B: ("b",),
    0x1C: (2, ("c", "MemberForwarded"), "s", ("t", 0x1A)),
    0x1D: (4, ("t", 0x04)),
    0x1E: (4, 4),
    0x1F: (4,),
    0x20: (4, 2, 2, 2, 2, 4, "b", "s", "s"),
    0x21: (4,),
    0x22: (4, 4, 4),
    0x23: (2, 2, 2, 2, 4, "b", "s", "s", "b"),
}
ASSEMBLY, ASSEMBLY_REF = 0x20, 0x23


class _Bad(Exception):
    pass


def _u(fmt: str, data: bytes, off: int) -> tuple:
    if off < 0 or off + struct.calcsize(fmt) > len(data):
        raise _Bad(f"read past end at 0x{off:x}")
    return struct.unpack_from(fmt, data, off)


def _sections(data: bytes) -> tuple[list[tuple[int, int, int, int]], int]:
    """[(virtual_address, virtual_size, raw_offset, raw_size)], CLR directory RVA."""
    lfanew = _u("<I", data, 0x3C)[0]
    if data[lfanew:lfanew + 4] != b"PE\0\0":
        raise _Bad("no PE signature")
    nsec, opt_size = _u("<H", data, lfanew + 6)[0], _u("<H", data, lfanew + 20)[0]
    opt = lfanew + 24
    magic = _u("<H", data, opt)[0]
    dd = opt + (96 if magic == 0x10B else 112 if magic == 0x20B else -1)
    if dd < opt:
        raise _Bad("bad optional header magic")
    ndirs = _u("<I", data, dd - 4)[0]
    if ndirs <= 14:
        raise _Bad("no CLR directory")
    clr_rva = _u("<I", data, dd + 8 * 14)[0]
    secs = []
    base = opt + opt_size
    for i in range(min(nsec, 96)):
        vsize, va, rsize, roff = _u("<IIII", data, base + 40 * i + 8)
        secs.append((va, vsize, roff, rsize))
    return secs, clr_rva


def _rva(secs, rva: int) -> int:
    for va, vsize, roff, rsize in secs:
        if va <= rva < va + max(vsize, rsize):
            if rva - va >= rsize:
                raise _Bad("RVA in uninitialised section data")
            return roff + rva - va
    raise _Bad(f"RVA 0x{rva:x} outside every section")


def _cstr(data: bytes, off: int, limit: int = 1024) -> str:
    end = data.find(b"\0", off, off + limit)
    if off < 0 or off >= len(data) or end < 0:
        raise _Bad("unterminated string")
    return data[off:end].decode("utf-8", "replace")


def _blob(data: bytes, heap: tuple[int, int], idx: int) -> bytes:
    off, size = heap
    if idx >= size:
        raise _Bad("blob index out of range")
    p = off + idx
    b0 = _u("B", data, p)[0]
    if b0 & 0x80 == 0:
        n, p = b0, p + 1
    elif b0 & 0xC0 == 0x80:
        n, p = ((b0 & 0x3F) << 8) | _u("B", data, p + 1)[0], p + 2
    else:
        n, p = ((b0 & 0x1F) << 24) | (_u(">I", data, p)[0] & 0xFFFFFF), p + 4
    if p + n > off + size:
        raise _Bad("blob runs past its heap")
    return data[p:p + n]


def _token(public_key: bytes) -> str:
    """Public key token: the last 8 bytes of SHA-1(public key), reversed."""
    return hashlib.sha1(public_key).digest()[-8:][::-1].hex()


def assembly_identity(data: bytes) -> dict[str, Any] | None:
    """{"name", "version", "culture", "public_key_token", "runtime", "refs": [{"name", "version",
    "culture", "public_key_token"}]} for a .NET PE image, else None."""
    try:
        return _identity(data)
    except (_Bad, struct.error, ValueError, IndexError):
        return None


def _identity(data: bytes) -> dict[str, Any] | None:
    if data[:2] != b"MZ":
        return None
    secs, clr_rva = _sections(data)
    if not clr_rva:
        return None
    cli = _rva(secs, clr_rva)
    md_rva, md_size = _u("<II", data, cli + 8)
    root = _rva(secs, md_rva)
    if data[root:root + 4] != b"BSJB":
        raise _Bad("no metadata root")
    vlen = _u("<I", data, root + 12)[0]
    if vlen > 255:
        raise _Bad("bad version length")
    runtime = data[root + 16:root + 16 + vlen].split(b"\0", 1)[0].decode("ascii", "replace")
    p = root + 16 + vlen
    nstreams = _u("<H", data, p + 2)[0]
    p += 4
    streams: dict[str, tuple[int, int]] = {}
    for _ in range(min(nstreams, 16)):
        off, size = _u("<II", data, p)
        name = _cstr(data, p + 8, 32)
        p += 8 + ((len(name) + 4) & ~3)
        if root + off + size > len(data) or off > md_size:
            raise _Bad(f"stream {name} outside the file")
        streams[name] = (root + off, size)
    tables = streams.get("#~") or streams.get("#-")
    strings = streams.get("#Strings")
    blobs = streams.get("#Blob", (0, 0))
    if not tables or not strings:
        return None
    t = tables[0]
    heap_sizes = _u("B", data, t + 6)[0]
    valid = _u("<Q", data, t + 8)[0]
    rows: dict[int, int] = {}
    p = t + 24
    for i in range(64):
        if valid >> i & 1:
            rows[i] = _u("<I", data, p)[0]
            p += 4
    if heap_sizes & 0x40:  # extra data after the row counts (uncompressed "#-" streams)
        p += 4
    swide, gwide, bwide = heap_sizes & 1, heap_sizes & 2, heap_sizes & 4

    def width(col) -> int:
        if isinstance(col, int):
            return col
        if col == "s":
            return 4 if swide else 2
        if col == "g":
            return 4 if gwide else 2
        if col == "b":
            return 4 if bwide else 2
        if col[0] == "t":
            return 4 if rows.get(col[1], 0) >= 1 << 16 else 2
        bits, targets = _CODED[col[1]]
        return 4 if max(rows.get(x, 0) for x in targets) >= 1 << (16 - bits) else 2

    def read_row(off: int, schema: tuple) -> list[int]:
        vals = []
        for col in schema:
            w = width(col)
            vals.append(_u("<H" if w == 2 else "<I" if w == 4 else "B", data, off)[0])
            off += w
        return vals

    def string(idx: int) -> str:
        if idx >= strings[1]:
            raise _Bad("string index out of range")
        return _cstr(data, strings[0] + idx)

    offsets: dict[int, int] = {}
    for i in range(ASSEMBLY_REF + 1):
        if not rows.get(i):
            continue
        offsets[i] = p
        p += rows[i] * sum(width(c) for c in _SCHEMA[i])
    if p > t + tables[1] + 4:
        raise _Bad("tables run past their stream")

    out: dict[str, Any] = {"runtime": runtime, "name": None, "version": None, "culture": None,
                           "public_key_token": None, "refs": []}
    if rows.get(ASSEMBLY):
        _hash, ma, mi, bu, re_, _flags, pk, nm, cu = read_row(offsets[ASSEMBLY], _SCHEMA[ASSEMBLY])
        out["name"] = string(nm) or None
        out["version"] = f"{ma}.{mi}.{bu}.{re_}"
        out["culture"] = string(cu) or None
        key = _blob(data, blobs, pk) if pk and blobs[1] else b""
        out["public_key_token"] = _token(key) if key else None
    if rows.get(ASSEMBLY_REF):
        rs = sum(width(c) for c in _SCHEMA[ASSEMBLY_REF])
        for r in range(min(rows[ASSEMBLY_REF], MAX_REFS)):
            ma, mi, bu, re_, flags, pk, nm, cu, _hv = read_row(offsets[ASSEMBLY_REF] + r * rs, _SCHEMA[ASSEMBLY_REF])
            key = _blob(data, blobs, pk) if pk and blobs[1] else b""
            tok = (_token(key) if flags & 1 else key.hex()) if key else None
            out["refs"].append({"name": string(nm), "version": f"{ma}.{mi}.{bu}.{re_}",
                                "culture": string(cu) or None, "public_key_token": tok})
    if not out["name"] and not out["refs"]:
        return None
    return out
