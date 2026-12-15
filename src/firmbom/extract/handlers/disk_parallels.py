"""Parallels Desktop hard disk images (".hds" extents of a ".hdd" bundle), expanded to the raw guest disk.

Layout as implemented by QEMU's block/parallels driver and documented in the Parallels disk format notes
(little endian): a 64-byte header, "WithoutFreeSpace" (BAT entries count sectors) or "WithouFreSpacExt" (entries
count clusters of ``tracks`` sectors), version 2, heads, cylinders, tracks (sectors per cluster), BAT entry
count, guest size in sectors, an in-use marker (0x746F6E59 after an unclean close) and the data offset; the block
allocation table (u32 per cluster, 0 = unallocated) follows the header. Parallels bundles of several extents
(a ``DiskDescriptor.xml`` plus ``*.hds`` files) hold one extent per file: an extent that does not cover the guest
size is expanded to what it covers and reported.
"""

from __future__ import annotations

import struct
from typing import Iterator

from ..base import Handler, NotThisFormat, read_at
from .fs_util import emit_raw, zeros
from .partitions import file_end

MAGIC_V1 = b"WithoutFreeSpace"
MAGIC_V2 = b"WithouFreSpacExt"
INUSE = 0x746F6E59
MAX_BAT = 64 << 20


def header(f, offset: int, end: int) -> dict:
    h = read_at(f, offset, 64)
    if len(h) < 64 or h[:16] not in (MAGIC_V1, MAGIC_V2):
        raise NotThisFormat("no Parallels magic")
    version, heads, cyl, tracks, nbat, nsect, inuse, data_off = struct.unpack_from("<IIIIIQII", h, 16)
    if version != 2 or not 1 <= tracks <= 1 << 16 or nbat == 0 or nsect == 0 or nsect > 1 << 42:
        raise NotThisFormat("implausible Parallels header")
    if nbat * 4 > MAX_BAT or offset + 64 + nbat * 4 > end or nbat * tracks < nsect // 2:
        raise NotThisFormat("Parallels allocation table out of range")
    return {"ext": h[:16] == MAGIC_V2, "tracks": tracks, "nbat": nbat, "sectors": nsect, "inuse": inuse,
            "data_off": data_off, "heads": heads, "cylinders": cyl}


class Parallels(Handler):
    name = "parallels"
    fmt = "parallels"
    magics = [(0, MAGIC_V1), (0, MAGIC_V2)]
    priority = 60

    def probe(self, f, offset, size):
        try:
            h = header(f, offset, size)
        except (NotThisFormat, struct.error):
            return None
        return self.match(offset, None, size=h["sectors"] * 512)

    def extract(self, src, offset, length, ctx, m):
        f = open(src, "rb")
        end = file_end(f, offset, length)
        try:
            h = header(f, offset, end)
        except (NotThisFormat, struct.error) as ex:
            f.close()
            raise NotThisFormat(str(ex)) from ex
        if h["inuse"] == INUSE:
            ctx.warn("parallels: image was not closed cleanly (in-use marker set); tables are read as they are")
        tracks, size = h["tracks"], h["sectors"] * 512
        csize = tracks * 512
        unit = csize if h["ext"] else 512
        bat = struct.unpack(f"<{h['nbat']}I", read_at(f, offset + 64, h["nbat"] * 4))
        bad = [0]

        def gen() -> Iterator[bytes]:
            try:
                guest = 0
                for e in bat:
                    if guest >= size:
                        return
                    ctx.check()
                    n = min(csize, size - guest)
                    pos = e * unit
                    if e == 0:
                        yield bytes(n)
                    elif offset + pos + n > end:
                        bad[0] += 1
                        yield bytes(n)
                    else:
                        yield read_at(f, offset + pos, n)
                    guest += n
                if guest < size:
                    ctx.warn(f"parallels: the table covers {guest} of {size} bytes; the rest reads as zeros "
                             f"(another extent of the bundle?)")
                    yield from zeros(size - guest)
            finally:
                f.close()
                if bad[0]:
                    ctx.warn(f"parallels: {bad[0]} clusters lie outside the file; they read as zeros")

        ctx.consumed = end - offset
        emit_raw(ctx, "disk.raw", size, gen(), {"parallels": {"cluster_size": csize, "virtual_size": size,
                                                               "extended_offsets": h["ext"]}})


HANDLERS = [Parallels]
