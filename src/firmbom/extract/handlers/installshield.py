"""InstallShield cabinets (``data1.cab`` / ``data1.hdr``, magic ``ISc(``): recognised and reported, not unpacked.

The header carries a version word (``0x1000000 | major << 12`` style) and the offset of the common header; the
member table is compressed with a layout that differs per InstallShield version. The container is reported as
unread with the stated version so it is never silently dropped from the scan.
"""

from __future__ import annotations

import struct

from ..base import Handler, NotThisFormat, read_at

MAGIC = b"ISc("


class InstallShield(Handler):
    name = "installshield"
    magics = [(0, MAGIC)]
    is_filesystem = False
    carvable = False
    priority = 30

    @staticmethod
    def _version(f, offset: int) -> int | None:
        head = read_at(f, offset, 16)
        if len(head) < 16 or head[:4] != MAGIC:
            return None
        ver, _, cab_desc = struct.unpack_from("<III", head, 4)
        if ver >> 24 not in (0, 1) or cab_desc >= 1 << 31:
            return None
        return ver

    def probe(self, f, offset, size):
        ver = self._version(f, offset)
        return self.match(offset, size - offset, version=hex(ver)) if ver is not None else None

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            ver = self._version(f, offset)
            if ver is None:
                raise NotThisFormat("not an InstallShield cabinet")
        ctx.meta["installshield_version_word"] = hex(ver)
        ctx.meta["installer_format"] = "installshield"
        ctx.warn(f"InstallShield cabinet (version word {ver:#x}): member table not decoded, contents unread")
        ctx.add_other("members", "installshield-cabinet-unread")


HANDLERS = [InstallShield]
