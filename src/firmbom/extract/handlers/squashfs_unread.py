"""A squashfs superblock that the squashfs reader does not read, reported with the reason.

Recognised from the magic ("hsqs" little-endian, "sqsh" big-endian) at a candidate offset, when the squashfs
handler has refused the same bytes. Two refusals are told apart, from the superblock fields alone:

* truncated: a version 4.0 superblock with a plausible block size, compression id 1 to 6 and inode count, whose
  bytes_used runs past the end of the data. Its inode and directory tables sit in the part that is missing, so
  the file system cannot be listed (reason class: truncated).
* unsupported format: a superblock whose major.minor version the reader does not implement (for example 3.76;
  the 2.x/3.x reader takes minor 0 and 1). The version and byte order are reported; its layout is not decoded
  (reason class: unsupported format).

Anything else (a zeroed superblock, a magic inside compressed data with implausible fields) is not reported: the
probe returns no match and the bytes stay unexplained. The region is consumed: when it is recognised, the bytes
from its offset to the end of the data are one unread container, not carved again for false magics. Nothing is
decoded and no content is added (one "other" entry names the container).
"""

from __future__ import annotations

import struct

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from .fs_a import Squashfs as _SquashfsReader

BLOCK_MIN = 4096
BLOCK_MAX = 1 << 20
COMPRESSION_IDS = range(1, 7)


class SquashfsUnread(Handler):
    name = "squashfs-unread"
    fmt = "squashfs-unread"
    magics = [(0, b"hsqs"), (0, b"sqsh")]
    is_filesystem = False
    isolate = True
    priority = 40  # below the squashfs reader: when that one reads the bytes, this one does not run

    def _classify(self, f, offset: int, size: int) -> dict | None:
        head = read_at(f, offset, 128)
        if len(head) < 96 or head[:4] not in (b"hsqs", b"sqsh"):
            return None
        e = "<" if head[:4] == b"hsqs" else ">"
        byte_order = "little" if e == "<" else "big"
        major, minor = struct.unpack_from(e + "HH", head, 28)
        inodes = struct.unpack_from(e + "I", head, 4)[0]
        if major == 4:
            block_size, _frags, comp, block_log, _flags = struct.unpack_from(e + "IIHHH", head, 12)
            bytes_used = struct.unpack_from(e + "Q", head, 40)[0]
            plausible = (BLOCK_MIN <= block_size <= BLOCK_MAX and block_size & (block_size - 1) == 0
                         and block_log == block_size.bit_length() - 1 and comp in COMPRESSION_IDS and inodes > 0)
            if not plausible:
                return None
            present = size - offset
            if bytes_used > present:
                # the reader refuses a truncated image whose tables are missing; this is the reason it gives
                return {"kind": "truncated", "version": f"4.{minor}", "byte_order": byte_order,
                        "declared_bytes": bytes_used, "present_bytes": present, "inodes": inodes}
            return None  # a well-formed 4.0 image the reader refused for another cause: not claimed here
        if major in (2, 3) and minor > 1:
            return {"kind": "unsupported format", "version": f"{major}.{minor}", "byte_order": byte_order,
                    "inodes": inodes, "present_bytes": size - offset}
        return None

    def probe(self, f, offset, size):
        if size - offset < 96:
            return None
        try:
            if _SquashfsReader().probe(f, offset, size) is not None:
                return None  # the squashfs reader takes these bytes
        except Exception:  # noqa: BLE001 - a probe crash means the reader does not take them
            pass
        info = self._classify(f, offset, size)
        if info is None:
            return None
        return self.match(offset, size - offset, **info)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        info = m.info
        kind = info.get("kind")
        if kind == "truncated":
            msg = (f"squashfs {info['version']} ({info['byte_order']} endian) image truncated: its superblock declares "
                   f"{info['declared_bytes']} bytes, {info['present_bytes']} are present, and the inode and directory "
                   f"tables lie in the missing part; the file system is not listed (truncated)")
        elif kind == "unsupported format":
            msg = (f"squashfs superblock version {info['version']} ({info['byte_order']} endian, "
                   f"{info['inodes']} inodes) is not read by this tool (unsupported format)")
        else:
            raise NotThisFormat("no squashfs superblock to report")
        ctx.meta["squashfs_unread"] = {k: v for k, v in info.items() if k != "present_bytes"}
        ctx.add_other("squashfs-unread", "squashfs-unread")
        ctx.warn(msg)
        ctx.consumed = length if length is not None else info.get("present_bytes")


HANDLERS = [SquashfsUnread]
