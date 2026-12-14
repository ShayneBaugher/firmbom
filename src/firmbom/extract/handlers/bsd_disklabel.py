"""BSD disklabel (FreeBSD / NetBSD / OpenBSD / JunOS slices, MBR type 0xA5 / 0xA6 / 0xA9).

A 512-byte sector at 512 into the slice holds the label: magic 0x82564557 at 0 and again at 132 (little or big
endian by the machine that wrote it), sector size at 40, partition count u16 at 138, and 16-byte partition entries
from 148: size u32, offset u32 (sectors from the start of the slice), fsize u32, fstype u8, frag u8, cpg u16.
Every used partition other than the whole-slice one (letter c, and the raw "d" of older labels) becomes a file named
after its letter and file system type, which the UFS / other file system handlers then open.
"""

from __future__ import annotations

import struct

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from .partitions import copy_region, file_end

MAGIC = 0x82564557
LABEL_OFF = 512
FSTYPES = {1: "swap", 2: "v6", 3: "v7", 4: "sysv", 5: "v71k", 6: "v8", 7: "bsdffs", 8: "msdos", 9: "bsdlfs",
           10: "unused", 11: "hpfs", 12: "iso9660", 13: "boot", 14: "vinum", 15: "raid", 16: "filecore",
           17: "ext2fs", 18: "ntfs", 19: "ccd", 20: "jfs2", 21: "apfs", 22: "zfs", 23: "hammer"}
MAX_PARTS = 16
MAGIC_BYTES = [struct.pack("<I", MAGIC), struct.pack(">I", MAGIC)]


def _parse(sec: bytes):
    for e in ("<", ">"):
        if struct.unpack_from(e + "I", sec, 0)[0] == MAGIC and struct.unpack_from(e + "I", sec, 132)[0] == MAGIC:
            secsize = struct.unpack_from(e + "I", sec, 40)[0]
            nparts = struct.unpack_from(e + "H", sec, 138)[0]
            if secsize not in (512, 1024, 2048, 4096) or not 1 <= nparts <= MAX_PARTS:
                return None
            parts = []
            for i in range(nparts):
                size, off, _fs, fstype, _fr, _cpg = struct.unpack_from(e + "IIIBBH", sec, 148 + 16 * i)
                parts.append((i, size, off, fstype))
            return e, secsize, parts
    return None


class BsdDisklabel(Handler):
    name = "bsd-disklabel"
    fmt = "bsd-disklabel"
    magics = [(LABEL_OFF, m) for m in MAGIC_BYTES]
    carvable = False
    priority = 41

    def probe(self, f, offset, size):
        sec = read_at(f, offset + LABEL_OFF, 148 + 16 * MAX_PARTS)
        if len(sec) < 148 + 16 or _parse(sec) is None:
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match) -> None:
        with open(src, "rb") as f:
            end = file_end(f, offset, length)
            parsed = _parse(read_at(f, offset + LABEL_OFF, 148 + 16 * MAX_PARTS))
            if parsed is None:
                raise NotThisFormat("no BSD disklabel")
            _e, secsize, parts = parsed
            total = (end - offset) // secsize
            meta = []
            for idx, size, off, fstype in parts:
                letter = chr(ord("a") + idx)
                if fstype == 0 or size == 0:
                    continue
                if off == 0 and size >= total - 1 and idx in (2, 3):
                    continue  # the whole-slice partition (c, or d in older labels)
                ctx.check()
                tname = FSTYPES.get(fstype, f"type{fstype}")
                meta.append({"partition": letter, "type": tname, "start_sector": off, "sectors": size})
                copy_region(ctx, f, offset + off * secsize, size * secsize, f"{letter}-{tname}.img", end)
            if not meta:
                raise NotThisFormat("disklabel lists no partitions")
            ctx.meta["partitions"] = meta
            ctx.meta["sector_size"] = secsize


HANDLERS = [BsdDisklabel]
