"""Cisco IOS self-decompressing images: a loader ELF with the compressed system image appended or embedded.

IOS ``.bin`` files of the c1900/c2900/c3900/ISR families are ELF files whose data holds a zip archive (``PK``) of the
real image (itself an ELF), commonly introduced by a ``0xFEEDFACE`` header word. The engine tries this handler on
executables that no format handler claimed (as it does for PyInstaller): the zip is found, checked to open, and
emitted as ``ios-image.zip`` so the zip handler unpacks it and the inner ELF is analysed like any other executable.
The loader ELF itself stays a leaf.

A zip is accepted when a ``FEEDFACE`` word sits within 32 bytes before it, or when it opens and holds at least
1 MiB of members (a stray ``PK`` inside compressed data does not). At most ``MAX_CANDIDATES`` candidates are
tried and the search is capped at ``MAX_SCAN`` bytes.
"""

from __future__ import annotations

import zipfile

from ..base import Handler, NotThisFormat, Window

PK = b"PK\x03\x04"
FEEDFACE = b"\xfe\xed\xfa\xce"
MAX_SCAN = 1 << 30
MAX_CANDIDATES = 16
MIN_UNMARKED_BYTES = 1 << 20
CHUNK = 1 << 22


def _candidates(f, size: int):
    pos, tail = 0, b""
    while pos < min(size, MAX_SCAN):
        f.seek(pos)
        buf = f.read(CHUNK)
        if not buf:
            return
        data = tail + buf
        base = pos - len(tail)
        i = data.find(PK)
        while i != -1:
            yield base + i
            i = data.find(PK, i + 1)
        tail = data[-3:]
        pos += len(buf)


def find_zip(f, size: int) -> tuple[int, bool] | None:
    tried = 0
    for off in _candidates(f, size):
        tried += 1
        if tried > MAX_CANDIDATES:
            return None
        f.seek(max(0, off - 32))
        marked = FEEDFACE in f.read(min(32, off))
        try:
            z = zipfile.ZipFile(Window(f, off, None))
            infos = z.infolist()
        except (zipfile.BadZipFile, OSError, ValueError, EOFError, NotImplementedError):
            continue
        if infos and (marked or sum(i.file_size for i in infos) >= MIN_UNMARKED_BYTES):
            return off, marked
    return None


class CiscoIosPayload(Handler):
    name = "cisco-ios-payload"
    magics = []  # tried by the engine on executables, not found by a leading magic
    is_filesystem = False
    carvable = False
    priority = 40
    appended = True  # tried by the engine's appended-archive pass on executables

    def probe(self, f, offset, size):
        r = find_zip(f, size)
        if r is None:
            return None
        return self.match(0, None, zip_offset=r[0], feedface=r[1])

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            r = find_zip(f, f.tell())
            if r is None:
                raise NotThisFormat("no embedded zip")
            f.seek(r[0])
            ctx.meta.update({"cisco_ios": True, "zip_offset": r[0], "feedface_header": r[1]})
            ctx.add_file("ios-image.zip", f)


HANDLERS = [CiscoIosPayload]
