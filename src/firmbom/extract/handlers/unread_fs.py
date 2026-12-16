"""File systems recognised and reported but not read: UDF-only volumes.

Nothing is decoded and no content is added: one "other" entry names the container and a warning says why, so the
scan is marked incomplete rather than silently missing the files (the squashfs_unread.py pattern).
ISO 9660 / UDF bridge discs are still read by the iso9660 handler (priority 60, above this one).
"""

from __future__ import annotations

import struct

from ..base import Handler, NotThisFormat, read_at


class UdfUnread(Handler):
    name = "udf-unread"
    magics = [(0x8001 + 0x800 * i, b"BEA01") for i in range(8)]
    carvable = False
    priority = 40

    def probe(self, f, offset, size):
        vsd = read_at(f, offset + 0x8000, 2048 * 12)
        starts = [i for i in range(len(vsd) // 2048) if vsd[i * 2048 + 1:i * 2048 + 6] == b"BEA01"]
        if not starts:
            return None
        # the recognition area begins at offset + 0x8000: every sector before BEA01 is an ISO 9660 descriptor, so a
        # header (padding, a wrapper) in front of the volume cannot make an earlier offset claim it
        if any(vsd[i * 2048 + 1:i * 2048 + 6] != b"CD001" for i in range(starts[0])):
            return None
        nsr = [vsd[i * 2048 + 1:i * 2048 + 6] for i in range(starts[0] + 1, len(vsd) // 2048)]
        ver = next((n for n in nsr if n in (b"NSR02", b"NSR03")), None)
        if ver is None:
            return None
        return self.match(offset, None, nsr=ver.decode())

    def extract(self, src, offset, length, ctx, m):
        ctx.add_other("udf-volume", "udf-unread")
        ctx.warn(f"udf: {m.info.get('nsr')} volume without an ISO 9660 view is not read")
        ctx.meta["udf_unread"] = {"nsr": m.info.get("nsr")}


HANDLERS = [UdfUnread]
