"""Intel flash descriptor (the layout table at the start of x86 SPI flash images: descriptor, BIOS, ME, GbE, PDR, EC ...).

Layout, read from coreboot's ``util/ifdtool/ifdtool.c`` and ``ifdtool.h`` (not copied): the first 4 KiB are the descriptor.
The signature 0x0FF0A55A (little-endian) is at offset 0x10, or at 0 on the oldest descriptors; the descriptor map follows it:

- FLMAP0 (signature + 4): bits 0-7 FCBA / 16 (component section), bits 8-10 component count, bits 16-23 FRBA / 16 (region
  section), bits 24-26 region count.
- FLMAP1 (+ 8): bits 0-7 FMBA / 16 (master section), bits 16-23 FPSBA / 16 (PCH straps).
- The region section is an array of 32-bit FLREG words: bits 0-14 hold the base and bits 16-30 the limit, both in 4 KiB units
  (older chipsets use 12 bits; the extra bits are reserved zeros there). A region is used when base <= limit. The array runs to
  the next section that starts above FRBA (FCBA, FMBA, FPSBA or the upper map at 0xEFC); at most 16 regions.

Region indexes name the parts: 0 descriptor, 1 BIOS, 2 ME, 3 GbE, 4 platform data, 5 device expansion 1, 6 secondary BIOS,
8 EC, 9 device expansion 2, 10 IE, 11 and 12 10GbE, 15 PTT. Each used region is written as the file ``ifdtool -x`` would
write (``flashregion_<n>_<name>.bin``). Entries that do not look like regions (zero base for a non-descriptor region, a
range outside the image, a repeat of an earlier range) are ignored, because the table's length is only a bound.
"""

from __future__ import annotations

import struct
from pathlib import Path

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at

SIGNATURE = struct.pack("<I", 0x0FF0A55A)
IFD_SIZE = 0x1000
UPPER_MAP = IFD_SIZE - 256 - 4
MAX_REGIONS = 16
NAMES = {
    0: "flashdescriptor", 1: "bios", 2: "intel_me", 3: "gbe", 4: "platform_data", 5: "device_exp", 6: "bios2",
    7: "reserved", 8: "ec", 9: "device_exp", 10: "ie", 11: "10gbe0", 12: "10gbe1", 13: "reserved", 14: "reserved",
    15: "ptt",
}


def parse(desc: bytes, sig_at: int, image_size: int) -> list[tuple[int, int, int]] | None:
    """(region index, base, size) of the used regions of the descriptor ``desc`` (its first 4 KiB), or None."""
    if len(desc) < IFD_SIZE or desc[sig_at:sig_at + 4] != SIGNATURE:
        return None
    flmap0, flmap1 = struct.unpack_from("<II", desc, sig_at + 4)
    fcba, frba = (flmap0 & 0xFF) << 4, ((flmap0 >> 16) & 0xFF) << 4
    fmba, fpsba = (flmap1 & 0xFF) << 4, ((flmap1 >> 16) & 0xFF) << 4
    if not (0x14 <= frba < UPPER_MAP) or fcba >= IFD_SIZE or fmba >= IFD_SIZE or frba % 4:
        return None
    above = [x for x in (fcba, fmba, fpsba, UPPER_MAP) if x > frba]
    count = min((min(above) - frba) // 4, MAX_REGIONS)
    if count < 2:
        return None
    out: list[tuple[int, int, int]] = []
    seen: set[tuple[int, int]] = set()
    for i in range(count):
        flreg = struct.unpack_from("<I", desc, frba + 4 * i)[0]
        base, limit = (flreg & 0x7FFF) << 12, (((flreg >> 16) & 0x7FFF) << 12) | 0xFFF
        if base > limit:
            continue
        if i and (base == 0 or (base, limit) in seen or base >= image_size):
            continue
        seen.add((base, limit))
        out.append((i, base, limit - base + 1))
    if not out or out[0][:2] != (0, 0):
        return None
    return out


def _regions(f, offset: int, size: int) -> tuple[list[tuple[int, int, int]], int] | None:
    desc = read_at(f, offset, IFD_SIZE)
    for sig_at in (0x10, 0):
        got = parse(desc, sig_at, size - offset)
        if got is not None:
            return got, sig_at
    return None


class IntelFlashDescriptor(Handler):
    name = "intel_ifd"
    fmt = "intel_ifd"
    magics = [(0x10, SIGNATURE), (0, SIGNATURE)]
    is_filesystem = True
    priority = 55

    def probe(self, f, offset, size):
        got = _regions(f, offset, size)
        if got is None:
            return None
        regions, sig_at = got
        if len(regions) < 2:  # a descriptor with only itself is not a layout
            return None
        end = max(base + length for _i, base, length in regions)
        return self.match(offset, min(end, size - offset), regions=len(regions), signature_at=sig_at)

    def extract(self, src: Path, offset: int, length: int | None, ctx: ExtractContext, m: Match) -> None:
        with open(src, "rb") as f:
            f.seek(0, 2)
            end = f.tell() if length is None else min(f.tell(), offset + length)
            got = _regions(f, offset, end - offset)
            if got is None:
                raise NotThisFormat("intel flash descriptor")
            regions, sig_at = got
            ctx.meta["signature_at"] = sig_at
            ctx.meta["regions"] = {str(i): {"name": NAMES[i], "base": base, "size": size} for i, base, size in regions}
            room = ctx.budget.file_room()[0]
            for i, base, size in regions:
                ctx.check()
                if offset + base >= end:
                    ctx.warn(f"intel ifd: region {i} ({NAMES[i]}) lies beyond the end of the image")
                    continue
                n = min(size, end - offset - base)
                if n < size:
                    ctx.warn(f"intel ifd: region {i} ({NAMES[i]}) is cut short by the image's end ({n} of {size} bytes)")
                if n > room:
                    ctx.warn(f"intel ifd: region {i} ({NAMES[i]}) is larger than the extraction limit; skipped")
                    continue
                ctx.add_file(f"flashregion_{i}_{NAMES[i]}.bin", read_at(f, offset + base, n),
                             meta={"region": i, "base": base})


HANDLERS = [IntelFlashDescriptor]
