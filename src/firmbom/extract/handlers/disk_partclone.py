"""Partclone images (partclone-image, format version 0002): the used blocks of one file system, expanded to the raw
partition image so the file system inside (ext, NTFS, FAT, XFS...) is unpacked by its own reader.

Layout from the partclone source's image format description (partclone.org, src/partclone.h, GPL: layout read, no
code copied): "partclone-image\\0", partclone version (14 bytes), image version "0002", endianness 0xC0DE (u16),
then the file-system info (name[16], device size, total blocks, used blocks, used bitmap bits, block size), a feature
block (size 18: image version, CPU bits, checksum mode and size, blocks per checksum, reseed flag, bitmap mode, CRC),
the header CRC, a bitmap (bitmap mode 1: one bit per block, least significant bit first) with its CRC, then every
used block in order with a CRC after each group of ``blocks_per_checksum`` blocks. All CRCs are CRC-32 as
``~zlib.crc32`` (partclone keeps the raw register). A group whose CRC disagrees is emitted as zeros and reported:
checked data or nothing. Images are normally compressed on the outside (gzip, zstd, xz...); the generic
decompressors unpack that first. Older image versions (0001) and other bitmap modes are named, not read.
"""

from __future__ import annotations

import struct
import zlib
from typing import Iterator

from ..base import Handler, Match, NotThisFormat, read_at
from .fs_util import emit_raw, zeros
from .partitions import file_end

MAGIC = b"partclone-image\0"
HEADER = 110
MAX_GROUP = 64 << 20


def _crc(data: bytes) -> int:
    return ~zlib.crc32(data) & 0xFFFFFFFF


def header(h: bytes) -> dict:
    """Fields of a version-0002 header; NotThisFormat when it is not one."""
    if len(h) < HEADER or h[:16] != MAGIC or h[30:34] != b"0002":
        raise NotThisFormat("not a partclone 0002 header")
    endian = struct.unpack_from("<H", h, 34)[0]
    fs, device, total, used, used_bm, bs = struct.unpack_from("<16sQQQQI", h, 36)
    feat, ver, cpu, cmode, csize, per, reseed, bmode, hcrc = struct.unpack_from("<IHHHHIBBI", h, 88)
    if endian != 0xC0DE or feat != 18 or ver != 2 or _crc(h[:106]) != hcrc:
        raise NotThisFormat("partclone header failed its checks")
    if bs < 512 or bs & (bs - 1) or bs > 1 << 20 or total == 0 or used > total or device != total * bs:
        raise NotThisFormat("implausible partclone geometry")
    if csize not in (0, 4) or per == 0 or per * bs > MAX_GROUP:
        raise NotThisFormat("implausible partclone checksum settings")
    return {"fs": fs.split(b"\0", 1)[0].decode("latin-1"), "device_size": device, "total_blocks": total,
            "used_blocks": used, "block_size": bs, "checksum_size": csize, "blocks_per_checksum": per,
            "bitmap_mode": bmode, "version": h[16:30].split(b"\0", 1)[0].decode("latin-1")}


class Partclone(Handler):
    name = "partclone"
    fmt = "partclone"
    magics = [(0, MAGIC)]
    priority = 60

    def probe(self, f, offset, size):
        try:
            h = header(read_at(f, offset, HEADER))
        except (NotThisFormat, struct.error):
            return None
        if h["total_blocks"] // 8 + HEADER > size - offset:
            return None
        return self.match(offset, None, **{k: h[k] for k in ("fs", "device_size", "used_blocks")})

    def extract(self, src, offset, length, ctx, m: Match) -> None:
        f = open(src, "rb")
        end = file_end(f, offset, length)
        try:
            h = header(read_at(f, offset, HEADER))
        except (NotThisFormat, struct.error) as ex:
            f.close()
            raise NotThisFormat(str(ex)) from ex
        if h["bitmap_mode"] != 1:
            f.close()
            ctx.add_other("partclone-volume", "partclone-unsupported")
            ctx.warn(f"partclone: bitmap mode {h['bitmap_mode']} is not read (only the bit bitmap is)")
            ctx.meta["partclone"] = h
            return
        total, bs, per = h["total_blocks"], h["block_size"], h["blocks_per_checksum"]
        bm_len = (total + 7) // 8
        pos = offset + HEADER
        bitmap = read_at(f, pos, bm_len)
        crc_at = pos + bm_len
        if len(bitmap) != bm_len or _crc(bitmap) != struct.unpack(
                "<I", read_at(f, crc_at, 4).ljust(4, b"\xff"))[0]:
            f.close()
            raise NotThisFormat("partclone bitmap is truncated or fails its CRC")
        data_at = crc_at + 4
        used = sum(bin(b).count("1") for b in bitmap)
        if used != h["used_blocks"]:
            f.close()
            raise NotThisFormat("partclone bitmap disagrees with the used block count")

        bad = [0]

        def blocks() -> Iterator[bytes]:
            try:
                p = data_at
                block = 0
                while block < total:
                    ctx.check()
                    if not bitmap[block >> 3] >> (block & 7) & 1:
                        run = 1
                        while block + run < total and not bitmap[(block + run) >> 3] >> ((block + run) & 7) & 1:
                            run += 1
                        yield from zeros(run * bs)
                        block += run
                        continue
                    # a group: up to `per` used blocks (the bitmap's next used blocks, with gaps between them)
                    group: list[int] = []
                    b = block
                    while b < total and len(group) < per:
                        if bitmap[b >> 3] >> (b & 7) & 1:
                            group.append(b)
                        b += 1
                    raw = read_at(f, p, len(group) * bs + 4)
                    p += len(group) * bs + 4
                    ok = len(raw) == len(group) * bs + 4 and _crc(raw[:-4]) == struct.unpack("<I", raw[-4:])[0]
                    if not ok:
                        bad[0] += 1
                        if bad[0] <= 3:
                            ctx.warn(f"partclone: blocks {group[0]}..{group[-1]} fail their CRC or are cut off; "
                                     f"emitted as zeros")
                    nxt = block
                    for i, g in enumerate(group):
                        if g > nxt:
                            yield from zeros((g - nxt) * bs)
                        yield raw[i * bs:(i + 1) * bs] if ok else bytes(bs)
                        nxt = g + 1
                    block = group[-1] + 1
            finally:
                f.close()
                if bad[0] > 3:
                    ctx.warn(f"partclone: {bad[0]} block groups in all failed their CRC or were cut off")

        ctx.consumed = end - offset
        emit_raw(ctx, "partition.raw", h["device_size"], blocks(), {"partclone": h})


HANDLERS = [Partclone]
