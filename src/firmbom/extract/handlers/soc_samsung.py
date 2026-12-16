"""Samsung Exynos SPL (BL2) image with the byte-sum footer.

Source: the SPL of Debian ``u-boot-exynos`` (``arndale-spl.bin``, Exynos5250, GPL-2.0 U-Boot) and U-Boot's
``tools/mkexynosspl.c`` as documented by it: the boot ROM loads a fixed-size image (14 KiB on the Exynos5250) whose last
four bytes hold the 32-bit sum of all earlier bytes; the code is padded with 0xFF up to the footer. There is no magic: the
file starts with an ARM branch (``0xEA`` in byte 3) and is identified by the footer being exactly the byte sum of the
file, which a random file meets with probability 2^-32. Other Exynos generations (the 16-byte-header variants of the
Exynos4, Exynos5420's BL1 / BL2 pair, Exynos Auto) are **not** read: no samples were available and the layouts are not in
the sources used. Verified on that one real SPL.
"""

from __future__ import annotations

import struct

from ..base import Handler, NotThisFormat, read_at

MIN_SIZE = 4096
MAX_SIZE = 64 * 1024


def byte_sum_footer(f, offset: int, size: int) -> tuple[int, int]:
    """(file length, sum) when ``size - offset`` bytes of the file end in their own byte sum; NotThisFormat otherwise."""
    n = size - offset
    if not MIN_SIZE <= n <= MAX_SIZE or n % 1024:
        raise NotThisFormat("size")
    data = read_at(f, offset, n)
    if len(data) != n or data[3] != 0xEA:
        raise NotThisFormat("first instruction")
    total = sum(data[:-4]) & 0xFFFFFFFF
    if struct.unpack("<I", data[-4:])[0] != total:
        raise NotThisFormat("footer")
    return n, total


class ExynosSpl(Handler):
    name = "samsung-exynos-spl"
    fmt = "samsung-exynos-spl"
    magics = [(3, b"\xea")]
    carvable = False
    priority = 20

    def probe(self, f, offset, size):
        if offset != 0:  # the footer is relative to the whole file
            return None
        try:
            n, _sum = byte_sum_footer(f, offset, size)
        except NotThisFormat:
            return None
        return self.match(offset, n)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            n, total = byte_sum_footer(f, 0, f.seek(0, 2))
            data = read_at(f, 0, n)
        body = data[:-4]  # kept whole: trailing 0xFF may be padding or code, the footer cannot tell
        pad = len(body) - len(body.rstrip(b"\xff"))
        ctx.meta.update({"exynos_spl_size": n, "exynos_spl_checksum": f"{total:#x}",
                         "exynos_spl_checksum_check": "verified (byte sum of the whole file)",
                         "exynos_spl_trailing_ff": pad})
        ctx.add_file("spl_code.bin", body, meta={"trailing_ff_bytes": pad})
        ctx.consumed = n


HANDLERS = [ExynosSpl]
