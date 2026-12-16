"""Renesas R-Car (Gen3) boot parameter blocks: SA0 (``bootparam_sa0``) and SA6 (``cert_header_sa6``).

Source: Arm Trusted Firmware-A ``tools/renesas/rcar_layout_create`` (``sa0.c``, ``sa0.ld.S``, ``sa6.c``, ``sa6.ld.S``,
BSD-3-Clause, https://github.com/ARM-software/arm-trusted-firmware). The tool lays out two nearly empty tables that the
boot ROM and the loader read next to the BL2 image:

* SA0, 0xE68 bytes: word 0 is the boot-ROM parameter ``0x00000100``; the BL2 destination address and size sit twice,
  at 0x1D4 / 0x2E4 (map type 3, eMMC boot) and 0xD54 / 0xE64 (map type 1, HyperFlash / QSPI boot). The size is in 32-bit
  words (170 KiB / 4 for H3/M3/M3N, 80 KiB / 4 for E3/D3).
* SA6, 0x4E68 bytes: the number of BL33x content certificates (u64 at 0), then nine pairs of u64 {source address on
  the flash, source partition} for BL31, BL32, BL33 and BL332 .. BL338 at 8 + 16 * n, and nine triples of u32
  {destination, high destination, size} at 0x554 + 0x800 * n (destination), +4 (high), +0x110 (size).

Both tables are all zero outside those fields; that, the repeated values and the exact length are what the probe checks
(random data does not pass). The tables are not signed and carry no checksum, so there is nothing else to verify.
Verified on the four files built with the tool itself (``aarch64-linux-gnu`` toolchain, both SA0 sizes and both SA6
types); no vendor-supplied loader package was available (not verified on a real vendor sample). The BL2 / BL31 images they
describe, and the signed content certificates, are not read here.
"""

from __future__ import annotations

import struct

from ..base import Handler, NotThisFormat, read_at

SA0_SIZE = 0xE68
SA6_SIZE = 0x4E68
SA0_WORDS = (0x000, 0x1D4, 0x2E4, 0xD54, 0xE64)
BL_NAMES = ("bl31", "bl32", "bl33", "bl332", "bl333", "bl334", "bl335", "bl336", "bl337", "bl338")


def _only_known(data: bytes, spans: list[tuple[int, int]]) -> bool:
    """True when every byte outside ``spans`` ((offset, length) pairs) is zero."""
    pos = 0
    for off, ln in sorted(spans):
        if any(data[pos:off]):
            return False
        pos = off + ln
    return not any(data[pos:])


def parse_sa0(data: bytes) -> dict:
    if len(data) != SA0_SIZE:
        raise NotThisFormat("size")
    w = {o: struct.unpack_from("<I", data, o)[0] for o in SA0_WORDS}
    if w[0] != 0x100 or w[0x1D4] != w[0xD54] or w[0x2E4] != w[0xE64]:
        raise NotThisFormat("fields")
    if not w[0x1D4] or w[0x1D4] & 3 or not 0 < w[0x2E4] <= 0x20000 or not _only_known(data, [(o, 4) for o in SA0_WORDS]):
        raise NotThisFormat("fields")
    return {"bl2_address": w[0x1D4], "bl2_size": w[0x2E4] * 4}


def parse_sa6(data: bytes) -> dict:
    if len(data) != SA6_SIZE:
        raise NotThisFormat("size")
    num = struct.unpack_from("<Q", data, 0)[0]
    if not 1 <= num <= 9:
        raise NotThisFormat("image count")
    spans = [(0, 8)] + [(8 + 8 * i, 8) for i in range(20)]
    for n in range(10):
        spans += [(0x554 + 0x800 * n, 12), (0x664 + 0x800 * n, 4)]
    if not _only_known(data, spans):
        raise NotThisFormat("fields")
    images = {}
    for n, name in enumerate(BL_NAMES):
        src, part = struct.unpack_from("<QQ", data, 8 + 16 * n)
        dst, dsth, size = (struct.unpack_from("<I", data, o)[0] for o in (0x554 + 0x800 * n, 0x558 + 0x800 * n, 0x664 + 0x800 * n))
        if src or part or dst or size:
            if src > 0xFFFFFFFF or part > 8 or not size:
                raise NotThisFormat("image fields")
            images[name] = {"source": src, "partition": part, "destination": dst | dsth << 32, "size": size}
    if not images:
        raise NotThisFormat("no images")
    return {"content_certs": num, "images": images}


class RcarSa0(Handler):
    name = "soc3-rcar-sa0"
    fmt = "renesas-rcar-sa0"
    magics = [(0, b"\x00\x01\x00\x00")]
    carvable = False
    priority = 30

    def probe(self, f, offset, size):
        if offset != 0 or size < SA0_SIZE:
            return None
        try:
            info = parse_sa0(read_at(f, 0, SA0_SIZE))
        except NotThisFormat:
            return None
        return self.match(0, SA0_SIZE, bl2_address=hex(info["bl2_address"]))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            info = parse_sa0(read_at(f, 0, SA0_SIZE))
            ctx.meta.update({"rcar_sa0_bl2_address": f"{info['bl2_address']:#x}", "rcar_sa0_bl2_size": info["bl2_size"],
                             "rcar_sa0_boot_rom_param": "0x100"})
            f.seek(0)
            ctx.add_file("bootparam_sa0.bin", f, length=SA0_SIZE)
        ctx.consumed = SA0_SIZE


class RcarSa6(Handler):
    name = "soc3-rcar-sa6"
    fmt = "renesas-rcar-sa6"
    magics = [(0, b"\x01\x00\x00\x00\x00\x00\x00\x00")]
    carvable = False
    priority = 30

    def probe(self, f, offset, size):
        if offset != 0 or size < SA6_SIZE:
            return None
        try:
            info = parse_sa6(read_at(f, 0, SA6_SIZE))
        except NotThisFormat:
            return None
        return self.match(0, SA6_SIZE, images=len(info["images"]))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            info = parse_sa6(read_at(f, 0, SA6_SIZE))
            ctx.meta["rcar_sa6_content_certs"] = info["content_certs"]
            for name, im in info["images"].items():
                ctx.meta[f"rcar_sa6_{name}"] = (f"flash {im['source']:#x} partition {im['partition']} -> "
                                                f"{im['destination']:#x} ({im['size']:#x} bytes)")
            f.seek(0)
            ctx.add_file("cert_header_sa6.bin", f, length=SA6_SIZE)
        ctx.consumed = SA6_SIZE


HANDLERS = [RcarSa0, RcarSa6]
