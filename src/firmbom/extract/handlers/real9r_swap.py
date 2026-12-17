"""Linux swap area (``swap``): the header ``mkswap`` writes.

Layout (Linux ``include/linux/swap.h``, ``union swap_header``; ``mm/swapfile.c`` ``read_swap_header``; util-linux
``mkswap``): one page whose last ten bytes are ``SWAPSPACE2``. At byte 1024: ``version`` (u32, always 1),
``last_page`` (u32, the index of the last page the area uses), ``nr_badpages`` (u32), a 16-byte UUID, a 16-byte volume
label, 117 reserved words, then the bad-page list from byte 1536 (at most ``(page - 10 - 1536) / 4`` entries). The
integers are in the byte order of the machine that made the area; the page size is the page size of that machine (4,
8, 16 or 64 KiB). The remaining pages are the swap space itself (normally zeros, or whatever a running system paged
out), so the area opens empty: its header fields go to the metadata and its length is ``(last_page + 1)`` pages.

Not handled: the ``S1SUSPEND`` hibernation image signature (it overwrites the magic) and the old ``SWAP-SPACE``
version-0 area."""

from __future__ import annotations

import struct

from ..base import ExtractContext, Handler, NotThisFormat, read_at

PAGES = (4096, 8192, 16384, 65536)
MAGIC = b"SWAPSPACE2"


def _header(f, offset: int, size: int):
    """(page size, byte order, version, last_page, nr_badpages, uuid, label) of the header at ``offset``, or None."""
    for page in PAGES:
        if size - offset < page or read_at(f, offset + page - 10, 10) != MAGIC:
            continue
        head = read_at(f, offset + 1024, 12 + 32)
        if len(head) < 44:
            return None
        for order in ("<", ">"):
            version, last_page, bad = struct.unpack(order + "III", head[:12])
            if version != 1 or last_page < 1 or bad > (page - 10 - 1536) // 4:
                continue
            if (last_page + 1) * page > size - offset:
                continue
            return page, order, version, last_page, bad, head[12:28], head[28:44]
    return None


class SwapArea(Handler):
    name = "swap"
    fmt = "swap"
    # the magic ends the first page, whose size is not known before the probe
    magics = [(page - 10, MAGIC) for page in PAGES]
    carvable = False
    priority = 40
    # for bench/fuzz.py: a 16-page area as ``mkswap`` writes it (version 1, last page 15, a label)
    fuzz_seeds = (b"\0" * 1024 + struct.pack("<III", 1, 15, 0) + bytes(range(16)) + b"fuzz".ljust(16, b"\0")
                  + b"\0" * (4096 - 1024 - 44 - 10) + MAGIC + b"\0" * (15 * 4096),)

    def probe(self, f, offset, size):
        h = _header(f, offset, size)
        if h is None:
            return None
        return self.match(offset, (h[3] + 1) * h[0], page_size=h[0])

    def extract(self, src, offset, length, ctx: ExtractContext, m):
        with open(src, "rb") as f:
            size = f.seek(0, 2)
            h = _header(f, offset, size)
        if h is None:
            raise NotThisFormat("swap header")
        page, order, version, last_page, bad, uuid, label = h
        ctx.meta.update(
            opened_empty=True, swap_version=version, swap_page_size=page, swap_pages=last_page + 1,
            swap_bad_pages=bad, swap_byte_order="little" if order == "<" else "big",
            swap_uuid="-".join(x.hex() for x in (uuid[:4], uuid[4:6], uuid[6:8], uuid[8:10], uuid[10:])),
            swap_label=label.split(b"\0", 1)[0].decode("latin-1"))
        ctx.consumed = (last_page + 1) * page


HANDLERS = [SwapArea]
