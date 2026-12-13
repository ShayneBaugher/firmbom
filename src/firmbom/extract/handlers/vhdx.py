"""Hyper-V VHDX virtual disks (dynamic and fixed), expanded to a raw disk like the VHD/VMDK/QCOW2 handlers.

Layout (little-endian): the "vhdxfile" identifier, two headers at 64 KiB and 128 KiB, two region tables at 192 KiB
and 256 KiB naming the BAT and metadata regions. The metadata region holds the block size, the virtual disk
size and the sector sizes. The BAT is an array of 64-bit entries: bits 0-2 the block state, bits 20-63 the file
offset in MiB; a sector-bitmap entry follows every ``chunk_ratio`` payload entries. Fully present blocks are
copied; every other state reads as zeros. Differencing disks are reported (their parent is not available), and
the log is not replayed.
"""

from __future__ import annotations

import struct
import uuid
from typing import Iterator

from ..base import CHUNK, Handler, LimitExceeded, NotThisFormat, read_at
from .partitions import GenReader, budget, file_end

MAX_BAT = 64 << 20
G_BAT = uuid.UUID("2DC27766-F623-4200-9D64-115E9BFD4A08")
G_META = uuid.UUID("8B7CA206-4790-4B9A-B8FE-575F050F886E")
G_PARAMS = uuid.UUID("CAA16737-FA36-4D43-B3B6-33F0AA44E76B")
G_SIZE = uuid.UUID("2FA54224-CD1B-4876-B211-5DBED83BF4B8")
G_LSECT = uuid.UUID("8141BF1D-A96F-4709-BA47-F233A8FAAB5F")
PRESENT, PARTIAL = 6, 7


def _zeros(n: int) -> Iterator[bytes]:
    while n > 0:
        k = min(CHUNK, n)
        yield bytes(k)
        n -= k


def vhdx_info(f, offset: int, end: int) -> dict:
    if read_at(f, offset, 8) != b"vhdxfile":
        raise NotThisFormat("no VHDX identifier")
    if read_at(f, offset + 64 * 1024, 4) != b"head" and read_at(f, offset + 128 * 1024, 4) != b"head":
        raise NotThisFormat("no VHDX header")
    regions = {}
    for rt in (192 * 1024, 256 * 1024):
        t = read_at(f, offset + rt, 65536)
        if len(t) >= 16 and t[:4] == b"regi":
            cnt = struct.unpack_from("<I", t, 8)[0]
            if cnt > 2047:
                continue
            for i in range(cnt):
                guid = uuid.UUID(bytes_le=t[16 + 32 * i:32 + 32 * i])
                off, ln = struct.unpack_from("<QI", t, 32 + 32 * i)
                regions[guid] = (off, ln)
            break
    if G_BAT not in regions or G_META not in regions:
        raise NotThisFormat("VHDX region table lacks the BAT or metadata region")
    moff, mlen = regions[G_META]
    meta = read_at(f, offset + moff, min(mlen, 1 << 20))
    if meta[:8] != b"metadata":
        raise NotThisFormat("no VHDX metadata table")
    items = {}
    for i in range(min(struct.unpack_from("<H", meta, 10)[0], 2047)):
        e = 32 + 32 * i
        if e + 32 > len(meta):
            break
        guid = uuid.UUID(bytes_le=meta[e:e + 16])
        o, ln = struct.unpack_from("<II", meta, e + 16)
        items[guid] = meta[o:o + ln]
    try:
        block, flags = struct.unpack("<II", items[G_PARAMS][:8])
        vsize = struct.unpack("<Q", items[G_SIZE][:8])[0]
        lsect = struct.unpack("<I", items.get(G_LSECT, b"\0\2\0\0")[:4])[0]
    except (KeyError, struct.error):
        raise NotThisFormat("VHDX metadata lacks the file parameters") from None
    if block < (1 << 20) or block > (256 << 20) or block & (block - 1) or lsect not in (512, 4096) \
            or vsize == 0 or vsize > (1 << 50):
        raise NotThisFormat("implausible VHDX parameters")
    boff, blen = regions[G_BAT]
    if boff + min(blen, 1) > end - offset:
        raise NotThisFormat("VHDX BAT lies outside the file")
    return {"block": block, "fixed": bool(flags & 1), "parent": bool(flags & 2), "size": vsize, "lsect": lsect,
            "bat": (boff, blen)}


class Vhdx(Handler):
    name = "vhdx"
    magics = [(0, b"vhdxfile")]
    carvable = False
    priority = 60

    def probe(self, f, offset, size):
        try:
            vhdx_info(f, offset, size)
        except (NotThisFormat, struct.error, ValueError):
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        f = open(src, "rb")
        try:
            end = file_end(f, offset, length)
            h = vhdx_info(f, offset, end)
            block, size = h["block"], h["size"]
            ratio = (1 << 23) * h["lsect"] // block
            pblocks = (size + block - 1) // block
            nent = pblocks + (pblocks - 1) // ratio
            if nent * 8 > MAX_BAT or nent * 8 > h["bat"][1] + 8 or size > budget(ctx):
                if size > budget(ctx):
                    raise LimitExceeded(f"virtual disk of {size} bytes exceeds the output budget")
                raise NotThisFormat("VHDX BAT too large for the region")
            bat = struct.unpack(f"<{nent}Q", read_at(f, offset + h["bat"][0], nent * 8))
            if h["parent"]:
                ctx.warn("VHDX differencing disk: blocks held by the parent disk read as zeros")
        except BaseException:
            f.close()
            raise

        def gen() -> Iterator[bytes]:
            try:
                guest = 0
                for i in range(pblocks):
                    ctx.check()
                    n = min(block, size - guest)
                    e = bat[i + i // ratio]
                    state, pos = e & 7, (e >> 20) << 20
                    if state == PRESENT and offset + pos < end:
                        d = read_at(f, offset + pos, n)
                        yield d + bytes(n - len(d))
                    else:
                        yield from _zeros(n)
                    guest += n
            finally:
                f.close()

        ctx.consumed = end - offset
        ctx.meta["vhdx"] = {"size": size, "block_size": block, "fixed": h["fixed"], "differencing": h["parent"]}
        ctx.add_file("disk.raw", GenReader(gen()))


HANDLERS = [Vhdx]
