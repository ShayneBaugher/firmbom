"""File systems recognised and reported but not read: APFS containers and UDF-only volumes.

Nothing is decoded and no content is added: one "other" entry names the container and a warning says why, so the
scan is marked incomplete rather than silently missing the files (the squashfs_unread.py pattern).
ISO 9660 / UDF bridge discs are still read by the iso9660 handler (priority 60, above this one).
"""

from __future__ import annotations

import struct

from ..base import Handler, NotThisFormat, read_at


class ApfsUnread(Handler):
    name = "apfs-unread"
    magics = [(32, b"NXSB")]
    carvable = False
    priority = 40

    def probe(self, f, offset, size):
        sb = read_at(f, offset, 64)
        if len(sb) < 64 or sb[32:36] != b"NXSB":
            return None
        bs, blocks = struct.unpack_from("<IQ", sb, 36)
        if bs < 4096 or bs > 65536 or bs & (bs - 1) or blocks == 0:
            return None
        return self.match(offset, min(bs * blocks, size - offset), block_size=bs, blocks=blocks)

    def extract(self, src, offset, length, ctx, m):
        ctx.add_other("apfs-container", "apfs-unread")
        ctx.warn(f"apfs: container of {m.info.get('blocks')} blocks of {m.info.get('block_size')} bytes is not read "
                 "(APFS is not supported)")
        ctx.meta["apfs_unread"] = {"block_size": m.info.get("block_size"), "blocks": m.info.get("blocks")}


class UdfUnread(Handler):
    name = "udf-unread"
    magics = [(0x8001, b"BEA01")]
    carvable = False
    priority = 40

    def probe(self, f, offset, size):
        vsd = read_at(f, offset + 0x8000, 2048 * 8)
        if len(vsd) < 2048 or vsd[1:6] != b"BEA01":
            return None
        nsr = [vsd[i * 2048 + 1:i * 2048 + 6] for i in range(1, len(vsd) // 2048)]
        ver = next((n for n in nsr if n in (b"NSR02", b"NSR03")), None)
        if ver is None:
            return None
        return self.match(offset, None, nsr=ver.decode())

    def extract(self, src, offset, length, ctx, m):
        ctx.add_other("udf-volume", "udf-unread")
        ctx.warn(f"udf: {m.info.get('nsr')} volume without an ISO 9660 view is not read")
        ctx.meta["udf_unread"] = {"nsr": m.info.get("nsr")}


HANDLERS = [ApfsUnread, UdfUnread]
