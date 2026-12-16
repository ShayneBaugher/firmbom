"""VxWorks flash and RAM disk file systems.

dosFs (the FAT implementation of VxWorks; used on TrueFFS/flash disks, ATA and RAM disks) writes an ordinary FAT boot sector
with the OEM name ``VXDOS`` (dosFs 1.0/2.x, FAT12/16) or ``VXEXT`` (dosFs 2.0 "extended", FAT32 and long names) followed by a
version, e.g. ``VXDOS3.0``. The generic FAT handler already opens such volumes; this handler names them as VxWorks dosFs
(it outranks the FAT handler on the same offset) and reads them with the FAT reader of ``fs_b.py``, which validates the
BIOS parameter block itself. A volume whose boot sector has no ``FAT`` type string at offset 54 is rejected by that reader.

Not covered, because no public on-disk specification exists: TrueFFS (M-Systems/Wind River flash translation layer: the
sector map sits under the FAT volume it exposes, so only dumps taken above the translation layer, as a block device, open),
rawFs (a VxWorks raw block device without structure), and the VxWorks ROM file systems (``romfs`` / ``memfs`` images are
vendor build products without a documented layout).
"""

from __future__ import annotations

from pathlib import Path

from ..base import ExtractContext, Handler, Match, NotThisFormat
from .fs_b import Fat


class VxworksDosFs(Handler):
    name = "vxworks_dosfs"
    fmt = "vxworks_dosfs"
    magics = [(3, b"VXDOS"), (3, b"VXEXT")]
    is_filesystem = True
    priority = 70  # above the generic FAT handler

    def probe(self, f, offset, size):
        m = Fat().probe(f, offset, size)
        if m is None:
            return None
        return self.match(offset, m.length, kind=m.info.get("kind"), oem=_oem(f, offset))

    def extract(self, src: Path, offset: int, length: int | None, ctx: ExtractContext, m: Match) -> None:
        with open(src, "rb") as f:
            inner = Fat().probe(f, offset, (offset + length) if length is not None else src.stat().st_size)
        if inner is None:
            raise NotThisFormat("vxworks dosFs volume has no valid FAT parameters")
        ctx.meta["oem_name"] = m.info.get("oem")
        Fat().extract(src, offset, length, ctx, inner)


def _oem(f, offset: int) -> str:
    f.seek(offset + 3)
    return f.read(8).decode("ascii", "replace")


HANDLERS = [VxworksDosFs]
