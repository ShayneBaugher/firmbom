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

import struct
import zlib

from ..base import Handler, NotThisFormat, read_at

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
                if compressed:
                    if size > ctx.limits.max_file_bytes:
                        ctx.warn(f"{rel}: too large")
                        continue
                    try:
                        data = zlib.decompress(read_at(f, c["start"] + dpos, stored))
                    except zlib.error as e:
                        ctx.warn(f"{rel}: {e}")
                        continue
                    ctx.add_file(rel, data)
                else:
                    f.seek(c["start"] + dpos)
                    ctx.add_file(rel, f, length=stored)


HANDLERS = [PyInstaller]
