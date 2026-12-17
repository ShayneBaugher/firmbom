"""Hybrid ISO 9660 images (``iso9660-hybrid``): a CD image that also carries an MBR or GPT partition table.

``xorriso -isohybrid-gpt-basdat`` / ``-isohybrid-mbr`` (libisoburn, the ``isohybrid`` scheme of syslinux) writes a
partition table into the 32 KiB system area in front of the ISO 9660 volume descriptors, with a partition for the
El Torito EFI image that lies *inside* the ISO file system. The partition table and the volume therefore describe the
same bytes: the files are in the ISO tree and the "partitions" are only windows onto some of them. The partition table
handlers see the table first (they have the higher priority), so the volume ends up as an unnamed gap with carved
streams. This handler is claimed first for an image whose boot sector ends in ``55 AA``, whose ISO 9660 primary volume
descriptor (``CD001`` at 0x8001) states a size (``blocks * 2048``) that covers the whole file except at most 512 KiB
(the GPT backup header and cylinder alignment), and which has an MBR or GPT partition table. It then opens the file
system exactly as ``iso9660`` does; the partition table is recorded in the metadata (``hybrid_table``).

Images with a partition appended after the ISO volume (a data partition larger than 512 KiB beyond ``blocks * 2048``)
are not claimed: the partition table handlers keep them, which keeps those partitions."""

from __future__ import annotations

from ..base import read_at
from .fs_b import Iso9660

MAX_TAIL = 512 << 10


def _table(f, offset: int) -> str | None:
    """``"gpt"``, ``"mbr"`` or None for the system area at ``offset``."""
    boot = read_at(f, offset, 1024)
    if len(boot) < 1024 or boot[510:512] != b"\x55\xaa":
        return None
    if boot[512:520] == b"EFI PART":
        return "gpt"
    kinds = [boot[446 + 16 * i + 4] for i in range(4)]
    return "mbr" if any(k for k in kinds) else None


class HybridIso(Iso9660):
    name = "iso9660-hybrid"
    priority = 80
    carvable = False  # only a whole image is offered: the table sits in front of the volume

    def probe(self, f, offset, size):
        m = super().probe(f, offset, size)
        if m is None or m.length is None or offset != 0:
            return None
        if size - m.length > MAX_TAIL:
            return None
        table = _table(f, offset)
        if table is None:
            return None
        m.info["hybrid_table"] = table
        return m

    def extract(self, src, offset, length, ctx, m):
        ctx.meta["hybrid_table"] = m.info.get("hybrid_table", "")
        super().extract(src, offset, length, ctx, m)
        if m.length is not None:
            ctx.consumed = m.length


HANDLERS = [HybridIso]
