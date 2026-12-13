"""Apple disk containers around the file systems: Apple Partition Map, ".sparseimage" files, and reports for
volumes recognised but not read (classic HFS).

Apple Partition Map: block 0 "ER" (driver descriptor, block size at +2), then one "PM" entry per partition from
block 1 (start block, block count, name, type). Each partition is copied out like an MBR/GPT partition.

Sparse image ("sprs"): a 4 KiB header holding the band size and a table of band numbers; band k (1-based) of the
file holds logical band i. Absent bands read as zeros. The result is one raw disk.
"""

from __future__ import annotations

import struct
from typing import Iterator

from ..base import CHUNK, Handler, LimitExceeded, NotThisFormat, read_at
from .partitions import GenReader, budget, copy_region, file_end, safe_name

MAX_PARTS = 128


def _apm_entries(f, offset: int, end: int) -> tuple[int, list[dict]]:
    b0 = read_at(f, offset, 8)
    if len(b0) < 8 or b0[:2] != b"ER":
        raise NotThisFormat("no driver descriptor map")
    bs = struct.unpack_from(">H", b0, 2)[0]
    if bs not in (512, 1024, 2048, 4096):
        raise NotThisFormat("implausible APM block size")
    first = read_at(f, offset + bs, 128)
    if len(first) < 128 or first[:2] != b"PM":
        # some images keep 512-byte map blocks whatever the descriptor says
        first = read_at(f, offset + 512, 128)
        if first[:2] != b"PM":
            raise NotThisFormat("no partition map entry")
        bs = 512
    n = struct.unpack_from(">I", first, 4)[0]
    if not 1 <= n <= MAX_PARTS:
        raise NotThisFormat("implausible APM entry count")
    out = []
    for i in range(n):
        e = read_at(f, offset + bs * (1 + i), 128)
        if len(e) < 128 or e[:2] != b"PM":
            break
        start, cnt = struct.unpack_from(">II", e, 8)
        out.append({"index": i + 1, "start": start, "blocks": cnt,
                    "name": e[16:48].split(b"\0")[0].decode("mac_roman", "replace"),
                    "type": e[48:80].split(b"\0")[0].decode("ascii", "replace")})
    if not out:
        raise NotThisFormat("empty partition map")
    return bs, out


class ApplePartitionMap(Handler):
    name = "apm"
    magics = [(0, b"ER")]
    carvable = False
    priority = 45

    def probe(self, f, offset, size):
        try:
            _apm_entries(f, offset, size)
        except (NotThisFormat, struct.error):
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = file_end(f, offset, length)
            bs, parts = _apm_entries(f, offset, end)
            meta = []
            for p in parts:
                ctx.check()
                if p["type"] in ("Apple_partition_map", "Apple_Free", "Apple_Void") or p["blocks"] == 0:
                    continue
                fn = f"p{p['index']}-{safe_name(p['type'], 'part')}.img"
                meta.append({"index": p["index"], "type": p["type"], "name": p["name"], "start_block": p["start"],
                             "blocks": p["blocks"], "file": fn})
                copy_region(ctx, f, offset + p["start"] * bs, p["blocks"] * bs, fn, end)
            if not meta:
                raise NotThisFormat("no data partitions in the map")
            ctx.meta["table"] = "apm"
            ctx.meta["partitions"] = meta


class AppleSparse(Handler):
    name = "apple-sparse"
    magics = [(0, b"sprs")]
    carvable = False
    priority = 60

    @staticmethod
    def _head(f, offset: int, end: int) -> dict:
        h = read_at(f, offset, 4096)
        if len(h) < 64 or h[:4] != b"sprs":
            raise NotThisFormat("no sparse image header")
        ver, spb, _x, total = struct.unpack_from(">IIII", h, 4)
        if ver != 3 or not 1 <= spb <= (1 << 22) or total == 0 or total > (1 << 40) // 512:
            raise NotThisFormat("implausible sparse image header")
        nb = (total + spb - 1) // spb
        if nb > (1 << 22):
            raise NotThisFormat("too many bands")
        hdr = max(4096, (64 + 4 * nb + 4095) // 4096 * 4096)
        table = struct.unpack(f">{nb}I", read_at(f, offset + 0x40, 4 * nb))
        return {"spb": spb, "total": total, "nb": nb, "hdr": hdr, "table": table}

    def probe(self, f, offset, size):
        try:
            self._head(f, offset, size)
        except (NotThisFormat, struct.error):
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        f = open(src, "rb")
        try:
            end = file_end(f, offset, length)
            h = self._head(f, offset, end)
            size = h["total"] * 512
            if size > budget(ctx):
                raise LimitExceeded(f"sparse image of {size} bytes exceeds the output budget")
        except BaseException:
            f.close()
            raise
        band = h["spb"] * 512

        def gen() -> Iterator[bytes]:
            try:
                done = 0
                for k in h["table"]:
                    ctx.check()
                    n = min(band, size - done)
                    pos = offset + h["hdr"] + (k - 1) * band if k else None
                    if pos is None or pos >= end:
                        got = b""
                    else:
                        got = read_at(f, pos, n)
                    yield got + bytes(n - len(got))
                    done += n
            finally:
                f.close()

        ctx.consumed = end - offset
        ctx.meta["apple_sparse"] = {"sectors": h["total"], "band_sectors": h["spb"]}
        ctx.add_file("disk.raw", GenReader(gen()))


class HfsClassic(Handler):
    """A classic HFS (not HFS+) volume: recognised and reported, not read."""
    name = "hfs-classic"
    magics = [(1024, b"BD")]
    carvable = False
    priority = 40

    def probe(self, f, offset, size):
        mdb = read_at(f, offset + 1024, 162)
        if len(mdb) < 162 or mdb[:2] != b"BD":
            return None
        blocks, blk = struct.unpack_from(">HI", mdb, 18)
        if blk == 0 or blk % 512 or blocks == 0 or mdb[0x7C:0x7E] == b"H+" or not 1 <= mdb[36] <= 27:
            return None
        return self.match(offset, min(offset + 0 + (blocks * blk), size - offset))

    def extract(self, src, offset, length, ctx, m):
        ctx.add_other("hfs-classic", "hfs-classic")
        ctx.warn("hfs: classic HFS volume (pre HFS+) is not read")
        ctx.meta["hfs_classic"] = True


HANDLERS = [ApplePartitionMap, AppleSparse, HfsClassic]
