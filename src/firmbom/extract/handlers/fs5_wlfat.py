"""A raw ESP-IDF wear-levelled FAT partition dump (no partition table around it).

The layout and the unwrapping are mcu_wl.py's (ESP-IDF ``components/wear_levelling``: ``WL_Flash.cpp``, ``WL_State.h``,
``WL_Config.h``; written by ``components/fatfs/wl_fatfsgen.py``). Inside a flash image the partition table says where such
a partition is (mcu_images.py). A dump of the partition alone has no magic number; its identification is the two
checksummed structures at its end: the configuration (CRC-32 over its first 32 bytes, with the partition size, page and
sector size of 4096 and the 16-byte position record) and a state copy (CRC-32 over its first 60 bytes, with the page size
and position count that must fit the size). A region that satisfies all of them is not noise. The probe reads only the
last few sectors; ``extract`` unwraps the whole partition and opens the FAT volume inside, as for a partition.
"""

from __future__ import annotations

import struct

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from . import mcu_wl
from .fs_b import Fat


class WearLevelledFat(Handler):
    name = "wl-fat"
    fmt = "wl-fat"
    magics: list = []
    zero_probe = True  # no magic: the configuration and state checksums are the identification
    carvable = False
    is_filesystem = True  # the FAT volume's files are the children
    priority = 30
    isolate = True

    def probe(self, f, offset, size):
        n = size - offset
        sector = mcu_wl.SECTOR
        if n < 8 * sector or n % sector or n > mcu_wl.MAX_PARTITION:
            return None
        cfg = read_at(f, offset + n - sector, 36)
        if len(cfg) < 36:
            return None
        start, full, page, sect, _rate, rec, version, _tmp, crc = struct.unpack("<9I", cfg)
        if full != n or page != sector or sect != sector or rec != mcu_wl.RECORD or mcu_wl._crc(cfg[:32]) != crc:
            return None
        state_size = max(sector, -(-(mcu_wl.STATE_HDR + (n // sector) * mcu_wl.RECORD) // sector) * sector)
        for addr in (n - 2 * state_size - sector, n - state_size - sector):
            st = read_at(f, offset + addr, mcu_wl.STATE_HDR)
            if len(st) == mcu_wl.STATE_HDR and mcu_wl._crc(st[:60]) == struct.unpack_from("<I", st, 60)[0]:
                flash = ((n - 2 * state_size - sector) // sector - 1) * sector
                _pos, max_pos, _mv, _acc, _maxc, block, _ver, _dev = struct.unpack_from("<8I", st)
                if block == sector and flash > 0 and max_pos == flash // sector + 1:
                    return self.match(offset, n, partition_bytes=n, logical_bytes=flash, config_version=version)
        return None

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match) -> None:
        ctx.consumed = length
        with open(src, "rb") as f:
            got = mcu_wl.unwrap(read_at(f, offset, length or 0))
        if got is None:
            raise NotThisFormat("not an ESP-IDF wear-levelling partition")
        image, info = got
        ctx.meta["wl_fat"] = {**m.info, **info}
        tmp = ctx.tempdir() / "wl-volume.img"
        tmp.write_bytes(image)
        fat = Fat()
        with open(tmp, "rb") as fh:
            fm = fat.probe(fh, 0, len(image))
        try:
            if fm is None:
                raise NotThisFormat("no FAT boot sector")
            fat.extract(tmp, 0, len(image), ctx, fm)  # the volume's files are this file's files
        except NotThisFormat as ex:
            if ctx.entries:
                raise
            # the layer is intact but no FAT volume can be read: keep the logical image for the next identification
            ctx.add_file("wl-volume.img", image, meta=info)
            ctx.warn(f"wear-levelled partition holds no readable FAT volume: {ex}")


HANDLERS = [WearLevelledFat]
