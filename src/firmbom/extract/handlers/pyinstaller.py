"""PyInstaller one-file archives appended to an executable (ELF, PE, Mach-O).

The CArchive ends with a cookie: magic ``MEI\\014\\013\\012\\013\\016``, then (big endian) archive length,
TOC offset, TOC length, Python version (major*100+minor; 27 for 2.7), and since 3.x a 64-byte libpython
name. The archive starts at cookie end - archive length. TOC entries are {u32 entry size, u32 data offset,
u32 stored size, u32 size, u8 compressed (zlib), char type, name}. Entries are bundled libraries, data
files (dist-info metadata), scripts and the PYZ module archive; runtime options ('o') are skipped.

The executable stays a leaf of its own (the bootloader is the application's file); the engine attaches
the archive members as its children.
"""

from __future__ import annotations

import io
import struct
import zlib

from ..base import Handler, NotThisFormat, Window, read_at
from .compression import _ended, _Stream

MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
TAIL = 64 << 10  # the cookie ends the file; a PE may append an Authenticode signature after it
_COOKIE_NEW = struct.Struct("!8sIIii64s")
_COOKIE_OLD = struct.Struct("!8sIIii")
_ENTRY = struct.Struct("!IIIIBc")


def find_cookie(f, size: int) -> dict | None:
    start = max(0, size - TAIL)
    tail = read_at(f, start, size - start)
    i = tail.rfind(MAGIC)
    while i >= 0:
        pos = start + i
        for st, has_lib in ((_COOKIE_NEW, True), (_COOKIE_OLD, False)):
            raw = tail[i:i + st.size]
            if len(raw) < st.size:
                continue
            fields = st.unpack(raw)
            pkg_len, toc_off, toc_len, pyver = fields[1:5]
            pkg_start = pos + st.size - pkg_len
            lib = fields[5].split(b"\0", 1)[0] if has_lib else b""
            if has_lib and lib and not lib.isascii():
                continue
            if pkg_start < 0 or not 0 < toc_len <= pkg_len or toc_off + toc_len > pkg_len or not 20 <= pyver <= 400:
                continue
            return {"start": pkg_start, "length": pkg_len, "toc": toc_off, "toc_len": toc_len,
                    "python": f"{pyver // 100}.{pyver % 100}" if pyver >= 100 else f"{pyver // 10}.{pyver % 10}",
                    "pylib": lib.decode("ascii", "replace")}
        i = tail.rfind(MAGIC, 0, i)
    return None


def parse_toc(toc: bytes) -> list[tuple[int, int, int, bool, str, str]]:
    out = []
    pos = 0
    while pos + _ENTRY.size <= len(toc):
        esize, dpos, stored, size, flag, typ = _ENTRY.unpack_from(toc, pos)
        if esize < _ENTRY.size or pos + esize > len(toc):
            break
        name = toc[pos + _ENTRY.size:pos + esize].split(b"\0", 1)[0].decode("utf-8", "replace")
        out.append((dpos, stored, size, bool(flag), typ.decode("latin-1"), name))
        pos += esize
    return out


class _Unsupported(Exception):
    pass


def read_marshal(data: bytes, max_items: int = 200000):
    """A subset of the marshal format: None/bools, ints, strings, tuples, lists, dicts and back-references
    (FLAG_REF). Anything else (code objects, floats ...) raises, so untrusted data never reaches
    marshal.loads."""
    pos = 0
    refs: list = []
    budget = [max_items]

    def take(n: int) -> bytes:
        nonlocal pos
        if pos + n > len(data):
            raise _Unsupported("truncated")
        b = data[pos:pos + n]
        pos += n
        return b

    def obj():
        budget[0] -= 1
        if budget[0] < 0:
            raise _Unsupported("too many items")
        code = take(1)[0]
        flag, t = code & 0x80, chr(code & 0x7F)
        slot = None
        if flag:
            slot = len(refs)
            refs.append(None)
        if t == "N":
            v = None
        elif t in "TF":
            v = t == "T"
        elif t == "i":
            v = struct.unpack("<i", take(4))[0]
        elif t in "sutaA":
            v = take(struct.unpack("<I", take(4))[0])
            v = v if t == "s" else v.decode("utf-8", "replace")
        elif t in "zZ":
            v = take(take(1)[0]).decode("latin-1")
        elif t in "([<":
            n = struct.unpack("<I", take(4))[0]
            v = [obj() for _ in range(n)]
            v = tuple(v) if t == "(" else v
        elif t == ")":
            v = tuple(obj() for _ in range(take(1)[0]))
        elif t == "{":
            v = {}
            while data[pos:pos + 1] != b"0":
                k = obj()
                v[k] = obj()
            take(1)
        elif t == "r":
            i = struct.unpack("<I", take(4))[0]
            if i >= len(refs):
                raise _Unsupported("bad ref")
            v = refs[i]
        else:
            raise _Unsupported(f"marshal type {t!r}")
        if slot is not None:
            refs[slot] = v
        return v

    return obj()


PYZ_MAX_OUT = 256 << 20  # decoded modules are held in memory: their total is capped (a large app's PYZ is ~50 MB)


def pyz_modules(data: bytes, max_out: int = PYZ_MAX_OUT) -> list[tuple[str, bool, bytes]]:
    """(module name, is package, marshalled code) of a PYZ archive: b'PYZ\\0', 4-byte pyc magic, big-endian
    TOC offset, then zlib-compressed modules; the TOC is a marshalled list (or dict) of
    name -> (typecode, offset, length). Decoding stops once ``max_out`` bytes of modules are decoded: TOC
    entries may overlap, so many entries can point at one small zlib bomb."""
    if data[:4] != b"PYZ\0" or len(data) < 12:
        return []
    toc_off = struct.unpack("!i", data[8:12])[0]
    if not 12 <= toc_off < len(data):
        return []
    try:
        toc = read_marshal(data[toc_off:])
    except (_Unsupported, struct.error, RecursionError, TypeError):
        return []
    items = list(toc.items()) if isinstance(toc, dict) else toc
    out: list[tuple[str, bool, bytes]] = []
    for item in items if isinstance(items, (list, tuple)) else []:
        try:
            name, (typ, pos, length) = item
        except (TypeError, ValueError):
            continue
        name = name.decode("utf-8", "replace") if isinstance(name, bytes) else str(name)
        if not isinstance(pos, int) or not isinstance(length, int) or pos < 0 or pos + length > len(data):
            continue
        d = zlib.decompressobj()
        try:
            code = d.decompress(data[pos:pos + length], max_out + 1)
            if len(code) <= max_out:
                code += d.flush()
        except zlib.error:
            continue
        if len(code) > max_out:
            break
        if not d.eof:  # truncated (zlib.decompress raised here before)
            continue
        max_out -= len(code)
        out.append((name, typ in (1, 3), code))  # 1 = package, 3 = namespace package (PyInstaller PYZ_ITEM_*)
    return out


class PyInstaller(Handler):
    name = "pyinstaller"
    magics = []  # found by the engine at the end of executables, not by a leading magic
    is_filesystem = False
    carvable = False
    priority = 40

    def probe(self, f, offset, size):
        c = find_cookie(f, size)
        return self.match(0, None, python_version=c["python"], archive_offset=c["start"]) if c else None

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            c = find_cookie(f, f.tell())
            if c is None:
                raise NotThisFormat("no PyInstaller cookie")
            ctx.meta.update({"python_version": c["python"], "python_library": c["pylib"]})
            toc = read_at(f, c["start"] + c["toc"], c["toc_len"])
            for dpos, stored, size, compressed, typ, name in parse_toc(toc):
                ctx.check()
                if typ == "o" or not name or stored <= 0 or dpos + stored > c["length"]:
                    continue
                rel = name.replace("\\", "/").lstrip("/")
                if typ in ("s", "m", "M") and not rel.endswith((".py", ".pyc")):
                    rel += ".pyc"
                elif typ in ("z", "Z") and not rel.endswith(".pyz"):
                    rel += ".pyz"
                if typ in ("z", "Z") and stored <= ctx.limits.max_file_bytes:
                    data = read_at(f, c["start"] + dpos, stored)
                    mods = pyz_modules(data)
                    for mod, is_pkg, code in mods:
                        ctx.check()
                        ctx.add_file(f"{rel}_extracted/{mod.replace('.', '/')}{'/__init__' if is_pkg else ''}.pyc",
                                     code, meta={"frozen_module": mod})
                    if mods:
                        continue
                if compressed:
                    if size > ctx.limits.max_file_bytes:
                        ctx.warn(f"{rel}: too large")
                        continue
                    # streamed, so the budget and ratio guards act as it inflates; never more than the declared size
                    s = _Stream(io.BufferedReader(Window(f, c["start"] + dpos, stored), 1 << 18), zlib.decompressobj)
                    try:
                        ctx.add_file(rel, io.BufferedReader(s, 1 << 20), length=size)
                    except zlib.error as e:
                        ctx.warn(f"{rel}: {e}")
                        continue
                    if not _ended(s) and s.eof:
                        ctx.warn(f"{rel}: truncated zlib stream, kept what decoded")
                else:
                    f.seek(c["start"] + dpos)
                    ctx.add_file(rel, f, length=stored)


HANDLERS = [PyInstaller]
