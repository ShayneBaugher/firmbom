"""MikroTik RouterOS packages (.npk).

An NPK is the magic 0xBAD0F11E (little endian), the u32 size of what follows, then parts {u16 type, u32 size,
data}. Part 21 is the package's SquashFS root file system; part 4 (FileContainer) is a zlib stream of file
records {u16 mode, u16 type, 20 bytes of times and flags, u32 size, u16 name length, name, data} holding what
lives outside the SquashFS (RouterOS 7's boot/kernel, bin/bash). The SquashFS is emitted as ``squashfs`` and
the records under ``FileContainer/`` so each file is scanned under its own name.
"""

from __future__ import annotations

import stat
import struct
import zlib

from ..base import Handler, NotThisFormat, read_at

MAGIC = struct.pack("<I", 0xBAD0F11E)
PART_FILES = 4
PART_SQUASHFS = 21
MAX_PARTS = 64
REC_HEAD = 30


def _parts(f, offset: int, end: int):
    pos = offset + 8
    for _ in range(MAX_PARTS):
        hdr = read_at(f, pos, 6)
        if len(hdr) < 6:
            return
        typ, size = struct.unpack("<HI", hdr)
        if pos + 6 + size > end:
            return
        yield typ, pos + 6, size
        pos += 6 + size
        if pos >= end:
            return


class MikrotikNpk(Handler):
    name = "mikrotik-npk"
    magics = [(0, MAGIC)]
    is_filesystem = False
    carvable = False
    priority = 60

    def probe(self, f, offset, size):
        hdr = read_at(f, offset, 14)
        if len(hdr) < 14 or hdr[:4] != MAGIC:
            return None
        total = struct.unpack_from("<I", hdr, 4)[0]
        end = offset + 8 + total
        if end > size or total < 6:
            return None
        if not any(t in (PART_FILES, PART_SQUASHFS) for t, _, _ in _parts(f, offset, end)):
            return None
        return self.match(offset, 8 + total)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = offset + (length or 0)
            found = False
            for typ, pos, size in _parts(f, offset, end):
                if typ == PART_SQUASHFS:
                    f.seek(pos)
                    ctx.add_file("squashfs", f, length=size)
                    found = True
                elif typ == PART_FILES:
                    self._file_container(read_at(f, pos, size), ctx)
                    found = True
            if not found:
                raise NotThisFormat("no NPK file system or file container")

    @staticmethod
    def _file_container(data: bytes, ctx) -> None:
        # bounded like any decompression: the ratio guard and the container's byte budget
        cap = int(min(len(data) * ctx.limits.max_ratio, ctx.budget_bytes)) or 1
        try:
            raw = zlib.decompressobj().decompress(data, cap)
        except zlib.error as e:
            ctx.warn(f"NPK file container: {e}")
            return
        i = 0
        while i + REC_HEAD <= len(raw):
            ctx.check()
            mode = struct.unpack_from("<H", raw, i)[0]
            size = struct.unpack_from("<I", raw, i + 24)[0]
            nlen = struct.unpack_from("<H", raw, i + 28)[0]
            name_end = i + REC_HEAD + nlen
            if not 0 < nlen <= 1024 or name_end + size > len(raw):
                ctx.warn(f"NPK file container: bad record at 0x{i:x}")
                return
            name = raw[i + REC_HEAD:name_end].decode("utf-8", "replace").strip("/")
            body = raw[name_end:name_end + size]
            rel = f"FileContainer/{name}" if name else ""
            if rel and stat.S_ISDIR(mode):
                ctx.add_dir(rel, mode=stat.S_IMODE(mode))
            elif rel and stat.S_ISLNK(mode):
                ctx.add_symlink(rel, body, mode=stat.S_IMODE(mode))
            elif rel:
                ctx.add_file(rel, body, mode=stat.S_IMODE(mode))
            i = name_end + size


HANDLERS = [MikrotikNpk]
