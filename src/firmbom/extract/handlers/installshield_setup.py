"""InstallShield ``setup.exe`` launchers: the containers carried in the PE overlay.

An InstallShield setup launcher (InstallScript, Basic MSI, Suite/Advanced UI; version info naming InstallShield) is a
small PE with its payload appended: the ``.msi``, the cabinets (``data1.cab``, Microsoft ``MSCF`` or InstallShield
``ISc(``), ``setup.inx`` and the support files. IS 12 and later keep them in an ``ISSetupStream`` whose entries may be
obfuscated; older launchers append plain files.

This handler does not decode the stream's own entry table (no documented layout, and the entry names and encryption
differ between versions). It recognises the launcher by its version info and carves the self-delimiting containers
out of the overlay: Microsoft cabinets (length from their header), compound files such as MSI (length from the FAT),
zips (to their end record) and InstallShield cabinets (to the next container). Each becomes ``stream_<n>.<ext>`` for
the engine to identify. When the overlay holds none (the entries are obfuscated or the layout is unknown) the launcher
is reported as unread so it is never silently dropped. Only the carved files carry content; the stream's file names
are not recovered.
"""

from __future__ import annotations

import struct

from ..base import Handler, NotThisFormat, read_at
from ..cfb import MAGIC as CFB_MAGIC
from ..cfb import Cfb, CfbError
from ..pe_util import PeLayout
from .install4j import find_zip_regions

STUB_SEARCH = 8 << 20
MAX_REGIONS = 256
MIN_REGION = 512
WINDOW = 4 << 20
SIGS = (b"MSCF\0\0\0\0", CFB_MAGIC, b"ISc(", b"PK\x03\x04")


def is_installshield_stub(stub: bytes) -> bool:
    return (b"InstallShield" in stub or "InstallShield".encode("utf-16-le") in stub
            or b"ISSetupStream" in stub or "ISSetupStream".encode("utf-16-le") in stub)


def _next_sig(f, pos: int, end: int) -> tuple[int, bytes] | None:
    """The first container signature at or after ``pos``."""
    while pos < end:
        win = read_at(f, pos, min(WINDOW, end - pos))
        if not win:
            return None
        best = None
        for sig in SIGS:
            i = win.find(sig)
            if i >= 0 and (best is None or i < best[0]):
                best = (i, sig)
        if best is not None:
            return pos + best[0], best[1]
        pos += max(1, len(win) - 8)
    return None


def carve(f, start: int, end: int) -> list[tuple[int, int, str]]:
    """[(offset, length, extension)] of the containers in f[start:end]."""
    out: list[tuple[int, int, str]] = []
    pos = start
    while pos < end and len(out) < MAX_REGIONS:
        hit = _next_sig(f, pos, end)
        if hit is None:
            break
        at, sig = hit
        length, ext = 0, ""
        if sig == b"MSCF\0\0\0\0":
            hdr = read_at(f, at, 36)
            if len(hdr) == 36:
                total = struct.unpack_from("<I", hdr, 8)[0]
                if 36 < total <= end - at:
                    length, ext = total, "cab"
        elif sig == CFB_MAGIC:
            try:
                c = Cfb(f, at, end - at)
                used = [i for i, v in enumerate(c.fat) if v != 0xFFFFFFFF]
                if used:
                    length, ext = min((used[-1] + 2) * c.ssz, end - at), "msi"
            except (CfbError, struct.error, ValueError, MemoryError):
                pass
        elif sig == b"ISc(":
            head = read_at(f, at, 20)
            if len(head) == 20 and struct.unpack_from("<I", head, 4)[0] >> 24 in (0, 1, 2, 4):
                nxt = _next_sig(f, at + 20, end)
                length, ext = (nxt[0] if nxt else end) - at, "cab"
        else:  # zip
            for zat, zend in find_zip_regions(f, at, min(end, at + (1 << 30))):
                if zat == at:
                    length, ext = zend - at, "zip"
                break
        if length >= MIN_REGION:
            out.append((at, length, ext))
            pos = at + length
        else:
            pos = at + 4
    return out


class InstallShieldSetup(Handler):
    name = "installshield-setup"
    magics = []
    is_filesystem = False
    carvable = False
    appended = True
    priority = 45

    @staticmethod
    def _find(f, size):
        try:
            lay = PeLayout(f, size)
        except (ValueError, struct.error):
            return None
        if lay.overlay_end - lay.overlay_start < 4096:
            return None
        stub = read_at(f, 0, min(lay.overlay_start, STUB_SEARCH))
        if not is_installshield_stub(stub):
            return None
        return lay.overlay_start, lay.overlay_end

    def probe(self, f, offset, size):
        r = self._find(f, size)
        if r is None:
            return None
        return self.match(0, None, overlay=r[0])

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            r = self._find(f, size)
            if r is None:
                raise NotThisFormat("not an InstallShield launcher")
            regions = carve(f, r[0], r[1])
            ctx.meta["installer_format"] = "installshield-setup"
            if not regions:
                ctx.warn("InstallShield setup launcher: no recognisable container in the overlay; stream unread")
                ctx.add_other("stream", "installshield-stream-unread")
                return
            for n, (at, ln, ext) in enumerate(regions):
                ctx.check()
                f.seek(at)
                ctx.add_file(f"stream_{n:03d}.{ext}", f, length=ln)
            carved = sum(ln for _a, ln, _e in regions)
            ctx.meta["installshield_stream_containers"] = len(regions)
            if carved < (r[1] - r[0]) * 0.9:
                ctx.warn("InstallShield setup launcher: part of the overlay is not a recognisable container "
                         "(obfuscated stream entries are not decoded)")
                ctx.add_other("stream_remainder", "installshield-stream-unread")


HANDLERS = [InstallShieldSetup]
