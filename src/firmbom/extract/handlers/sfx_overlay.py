"""Self-extracting executables: an archive appended to a PE (7-Zip, WinRAR, Info-ZIP, IExpress and CAB SFX modules).

The data after the last PE section (minus an Authenticode signature) is searched, in its first 64 KiB, for the
signature of a known archive format; the archive from that point to the end of the overlay becomes the file
``payload.<ext>``, which the engine identifies and unpacks like any other file. Text before it (a 7-Zip SFX
configuration: ``;!@Install@!UTF-8!`` ... ``RunProgram``) is kept as ``sfx_config.txt``. The executable itself
stays a leaf: it is the application's own stub.
"""

from __future__ import annotations

import re

from ..base import Handler, NotThisFormat, read_at
from ..pe_util import PeLayout

SIGNATURES = [
    (b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!\x1a\x07", "rar"), (b"PK\x03\x04", "zip"), (b"MSCF\0\0\0\0", "cab"),
    (b"\xfd7zXZ\0", "xz"), (b"\x1f\x8b\x08", "gz"), (b"BZh", "bz2"), (b"\x5d\0\0", "lzma"),
    (b"\x28\xb5\x2f\xfd", "zst"), (b"!<arch>\n", "ar"), (b"\x04\x22\x4d\x18", "lz4"),
]
SEARCH = 64 << 10
MIN_PAYLOAD = 64
_STRICT = {"gz": re.compile(rb"\x1f\x8b\x08[\x00-\x1f]"), "bz2": re.compile(rb"BZh[1-9]1AY&SY"),
           "lzma": re.compile(rb"\x5d\x00\x00[\x00-\xff]{2}[\x00-\xff]{8}")}


def find_payload(window: bytes) -> tuple[int, str] | None:
    best: tuple[int, str] | None = None
    for sig, ext in SIGNATURES:
        pat = _STRICT.get(ext)
        if pat is not None:
            m = pat.search(window)
            i = m.start() if m else -1
        else:
            i = window.find(sig)
        if i >= 0 and (best is None or i < best[0]):
            best = (i, ext)
    # a short run of configuration text may precede it, nothing else is expected there
    if best and best[0] > 0 and best[1] in ("lzma", "gz", "bz2", "zst", "ar", "lz4"):
        head = window[:best[0]]
        if not re.fullmatch(rb"[\x09\x0a\x0d\x20-\x7e\xef\xbb\xbf]*", head):
            return None
    return best


class SfxOverlay(Handler):
    name = "sfx-overlay"
    magics = []
    is_filesystem = False
    carvable = False
    appended = True
    priority = 20

    def probe(self, f, offset, size):
        try:
            lay = PeLayout(f, size)
        except (ValueError, Exception):  # noqa: BLE001
            return None
        if lay.overlay_end - lay.overlay_start < MIN_PAYLOAD:
            return None
        hit = find_payload(read_at(f, lay.overlay_start, SEARCH))
        if hit is None:
            return None
        return self.match(0, None, payload_offset=lay.overlay_start + hit[0], payload_type=hit[1])

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            try:
                lay = PeLayout(f, size)
            except ValueError as e:
                raise NotThisFormat(str(e)) from e
            window = read_at(f, lay.overlay_start, SEARCH)
            hit = find_payload(window)
            if hit is None or lay.overlay_end - lay.overlay_start < MIN_PAYLOAD:
                raise NotThisFormat("no archive in the overlay")
            at, ext = hit
            start = lay.overlay_start + at
            if at:
                ctx.add_file("sfx_config.txt", window[:at])
            f.seek(start)
            ctx.add_file(f"payload.{ext}", f, length=lay.overlay_end - start)
            ctx.meta["sfx_payload"] = ext
            ctx.meta["sfx_stub_bytes"] = lay.overlay_start


HANDLERS = [SfxOverlay]
