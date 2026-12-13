"""Ambarella camera SoC firmware (GoPro HERO, DJI Phantom/Osmo camera, Xiaomi Yi, SJCAM and others).

An Ambarella image is a sequence of partitions, each preceded by a 256-byte header (layout from the public
dji-firmware-tools ``amba_fwpak.py``, little endian):

    0   u32 CRC-32 (zlib) of the partition data
    4   u32 version (major << 16 | minor)
    8   u32 build date (year << 16 | month << 8 | day)
    12  u32 data length
    16  u32 load / memory address
    20  u32 flag 1
    24  u32 magic 0xA324EB90 (bytes 90 EB 24 A3)
    28  u32 flag 2
    32  224 bytes of zero

The data follows the header directly and the next header starts at the next 0x800 boundary (checked on a real
GoPro HERO 3.20 image, where the headers sit at 0x1c000, 0x1e800, 0x41000, 0x50800, 0x66b000 and 0x912800). Images
shipped for DJI cameras additionally begin with a main header (32-byte model name, version, cumulative CRC and a table
of partition CRCs and lengths); that wrapper is not needed to reach the partitions and is not parsed.

The handler is found by the magic at header offset 24, so every partition in a flash image is carved out on its own
(the bytes before the first header, the boot loader, stay in the gap). It emits the partition data as ``data.bin``
(bootloader, DSP microcode, the Linux kernel, the root file system image ... which the engine then identifies) and
records the version, build date, load address and whether the data CRC matches (a mismatch is a warning).
"""

from __future__ import annotations

import struct
import zlib

from ..base import Handler, NotThisFormat, read_at

MAGIC = struct.pack("<I", 0xA324EB90)
HDR = 256
MIN_DATA = 16
MAX_DATA = 128 << 20
MAX_DIRTY_PAD_DATA = 1 << 20


def _parse(hdr: bytes, avail: int):
    if len(hdr) < HDR or hdr[24:28] != MAGIC:
        return None
    if any(hdr[32:HDR]) and struct.unpack_from("<I", hdr, 12)[0] > MAX_DIRTY_PAD_DATA:
        return None  # a header with non-zero padding (some boot loaders) is accepted only for small partitions
    crc, ver, date, ln, addr, f1, _m, f2 = struct.unpack_from("<8I", hdr, 0)
    year, month, day = date >> 16, date >> 8 & 0xFF, date & 0xFF
    if not (2004 <= year <= 2060 and 1 <= month <= 12 and 1 <= day <= 31):
        return None
    if not MIN_DATA <= ln <= MAX_DATA or HDR + ln > avail:
        return None
    return dict(crc=crc, version=ver, date=(year, month, day), length=ln, load=addr, flag1=f1, flag2=f2)


class AmbarellaPartition(Handler):
    name = "ambarella-partition"
    magics = [(24, MAGIC)]
    is_filesystem = False
    priority = 55

    def probe(self, f, offset, size):
        info = _parse(read_at(f, offset, HDR), size - offset)
        if info is None:
            return None
        return self.match(offset, HDR + info["length"], load=hex(info["load"]))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            hdr = read_at(f, offset, HDR)
            info = _parse(hdr, length if length is not None else src.stat().st_size - offset)
            if info is None:
                raise NotThisFormat("ambarella header")
            f.seek(offset + HDR)
            crc = 0
            left = info["length"]
            while left:
                b = f.read(min(left, 1 << 20))
                if not b:
                    break
                crc = zlib.crc32(b, crc)
                left -= len(b)
            ok = (crc & 0xFFFFFFFF) == info["crc"]
            v = info["version"]
            y, mo, d = info["date"]
            ctx.meta.update({"format": "ambarella-partition", "version": f"{v >> 16}.{v & 0xFFFF}",
                             "build_date": f"{y:04d}-{mo:02d}-{d:02d}", "load_address": hex(info["load"]),
                             "flags": [info["flag1"], info["flag2"]], "data_crc_ok": ok})
            if not ok:
                ctx.warn("ambarella partition data CRC-32 mismatch")
            f.seek(offset + HDR)
            ctx.add_file("data.bin", f, length=info["length"])


HANDLERS = [AmbarellaPartition]
