"""ReFS (Microsoft Resilient File System) volumes: recognised and named, not opened.

Layout of the boot sector from the libyal "Resilient File System (ReFS) format" notes (libfsrefs, https://github.com/
libyal/libfsrefs/blob/main/documentation/Resilient%20File%20System%20(ReFS).asciidoc): jump bytes, file system
signature ``ReFS\\0\\0\\0\\0`` at offset 3, ``FSRS`` at 16, structure length and checksum, the volume's sector count,
bytes per sector, sectors per cluster, format version (major, minor) and a volume serial number. The volume itself is
a set of copy-on-write B+-trees (object tables, checkpoints, a container table) whose on-disk layout Microsoft has not
published, so nothing below the boot sector is read: the volume is named with the facts the boot sector states.

Not verified on a real sample: no ReFS image was available to check these offsets against (no tool writes ReFS outside
Windows); the test uses a boot sector built from the documented offsets.
"""

from __future__ import annotations

import struct

from ..base import ExtractContext, Handler, Match, read_at

SIGNATURE = b"ReFS\0\0\0\0"


class Refs(Handler):
    name = "refs-unread"
    fmt = "refs"
    magics = [(3, SIGNATURE)]
    carvable = False
    priority = 38
    is_filesystem = False

    def probe(self, f, offset, size):
        b = read_at(f, offset, 80)
        if len(b) < 80 or b[3:11] != SIGNATURE or b[16:20] != b"FSRS" or any(b[11:16]):
            return None
        mbz, length, checksum, sectors, bps, spc = struct.unpack_from("<HHHxxxxxxQII", b, 20)
        major, minor = b[48], b[49]
        if bps not in (512, 4096) or spc == 0 or spc & (spc - 1) or spc > 1024 or sectors == 0 or mbz != 0:
            return None
        if major not in (1, 2, 3, 4) or length < 80 or length > 4096:
            return None
        total = sectors * bps
        return self.match(offset, total if 0 < total <= size - offset else None, version=f"{major}.{minor}",
                          bytes_per_sector=bps, cluster_bytes=bps * spc, sectors=sectors,
                          serial=struct.unpack_from("<Q", b, 56)[0])

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match) -> None:
        ctx.add_other("refs-volume", "refs")
        ctx.warn(f"refs: ReFS {m.info['version']} volume ({m.info['cluster_bytes']}-byte clusters), not read: "
                 "the on-disk B+-tree layout is not published")
        ctx.meta["refs"] = dict(m.info)


HANDLERS = [Refs]
