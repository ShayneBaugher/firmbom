"""QED (QEMU Enhanced Disk) images, expanded to the raw guest disk.

Layout from QEMU's QED specification (docs/interop/qed_spec.txt): "QED\\0" magic, then little-endian cluster size,
table size (in clusters), header size (in clusters), feature flags (incompatible, compatible, autoclear), the L1
table offset, the image size and the optional backing file name. The L1 table (``table_size`` clusters of 64-bit
offsets) points to L2 tables of the same size, whose entries point to data clusters. Offset 0 is unallocated; 1 is a
cluster that reads as zeros. A backing file is reported (what it would supply reads as zeros); the dirty "need check"
flag is reported; unknown incompatible features end as named but closed.
"""

from __future__ import annotations

import struct
from typing import Iterator

from ..base import Handler, NotThisFormat, read_at
from .fs_util import emit_raw, zeros
from .partitions import file_end

MAGIC = b"QED\0"
F_BACKING, F_NEED_CHECK, F_NO_PROBE = 1, 2, 4
MAX_TABLE = 64 << 20


def header(f, offset: int, end: int) -> dict:
    h = read_at(f, offset, 64)
    if len(h) < 64 or h[:4] != MAGIC:
        raise NotThisFormat("no QED magic")
    csize, tsize, hsize, feat, compat, auto, l1, size, bf_off, bf_len = struct.unpack_from("<IIIQQQQQII", h, 4)
    if csize & (csize - 1) or not 4096 <= csize <= 65536 or not 1 <= tsize <= 16 or hsize < 1 or size == 0:
        raise NotThisFormat("implausible QED header")
    if size > 1 << 50 or l1 % csize or l1 < hsize * csize or offset + l1 + tsize * csize > end:
        raise NotThisFormat("QED L1 table out of range")
    if tsize * csize > MAX_TABLE:
        raise NotThisFormat("QED tables too large")
    return {"cluster_size": csize, "table_size": tsize, "features": feat, "compat": compat, "autoclear": auto,
            "l1_offset": l1, "size": size, "backing": bf_len != 0, "backing_offset": bf_off, "backing_size": bf_len}


class Qed(Handler):
    name = "qed"
    fmt = "qed"
    magics = [(0, MAGIC)]
    priority = 60

    def probe(self, f, offset, size):
        try:
            h = header(f, offset, size)
        except (NotThisFormat, struct.error):
            return None
        return self.match(offset, None, size=h["size"])

    def extract(self, src, offset, length, ctx, m):
        f = open(src, "rb")
        end = file_end(f, offset, length)
        try:
            h = header(f, offset, end)
        except (NotThisFormat, struct.error) as ex:
            f.close()
            raise NotThisFormat(str(ex)) from ex
        if h["features"] & ~(F_BACKING | F_NEED_CHECK | F_NO_PROBE):
            f.close()
            ctx.add_other("qed-volume", "qed-unsupported")
            ctx.warn(f"qed: incompatible feature bits {h['features']:#x} are not read")
            return
        if h["backing"]:
            ctx.warn("qed: image has a backing file; the clusters it would supply read as zeros")
        if h["features"] & F_NEED_CHECK:
            ctx.warn("qed: image was not closed cleanly (needs check); tables are read as they are")
        csize, tsize, size = h["cluster_size"], h["table_size"], h["size"]
        entries = tsize * csize // 8
        l1 = struct.unpack(f"<{entries}Q", read_at(f, offset + h["l1_offset"], tsize * csize))
        bad = [0]

        def gen() -> Iterator[bytes]:
            try:
                guest = 0
                for l1e in l1:
                    if guest >= size:
                        return
                    span = min(entries * csize, size - guest)
                    if l1e <= 1 or l1e % csize or offset + l1e + tsize * csize > end:
                        if l1e > 1:
                            bad[0] += 1
                        yield from zeros(span)
                        guest += span
                        continue
                    l2 = struct.unpack(f"<{entries}Q", read_at(f, offset + l1e, tsize * csize))
                    for e in l2:
                        if guest >= size:
                            return
                        ctx.check()
                        n = min(csize, size - guest)
                        if e <= 1:
                            yield bytes(n)
                        elif e % csize or offset + e + csize > end:
                            bad[0] += 1
                            yield bytes(n)
                        else:
                            yield read_at(f, offset + e, n)
                        guest += n
                yield from zeros(size - guest)
            finally:
                f.close()
                if bad[0]:
                    ctx.warn(f"qed: {bad[0]} table entries point outside the file; those clusters read as zeros")

        ctx.consumed = end - offset
        emit_raw(ctx, "disk.raw", size, gen(), {"qed": {"cluster_size": csize, "virtual_size": size,
                                                         "backing_file": h["backing"]}})


HANDLERS = [Qed]
