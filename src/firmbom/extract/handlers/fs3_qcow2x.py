"""QCOW2 version 3 images the plain reader declines: zstd-compressed clusters (compression type 1) and extended L2
entries (subclusters, ``-o extended_l2=on``).

Extended L2: every L2 entry is 16 bytes, the cluster descriptor followed by a 64-bit subcluster bitmap. A cluster is
32 subclusters; bit i of the low half says subcluster i is allocated (data at host + i * subcluster size), bit i of the
high half says it reads as zeros. Both clear means unallocated, which reads as zeros here (a backing file is not
followed, and says so). Compressed clusters carry no bitmap and cover the whole cluster.

An image with an external data file, or an incompatible feature outside these two, is left to ``vmdisk.Qcow2``
(which names it as unsupported). Priority is one above ``vmdisk.Qcow2`` so the match here wins only when this reader
can handle the image.
"""

from __future__ import annotations

import struct
from typing import Iterator

import zstandard

from ..base import Handler, NotThisFormat, read_at
from .partitions import file_end
from .vmdisk import MAX_TABLE_BYTES, QCOW_MAGIC, SECTOR, _emit, _zeros, qcow2_header

_EXTENDED_L2 = 1 << 4
_KNOWN = 0x3 | 0x8 | _EXTENDED_L2  # dirty, corrupt, compression type, extended L2
_OFFSET = 0x00FFFFFFFFFFFE00
_COMPRESSED = 1 << 62
_SUBCLUSTERS = 32


def _wanted(h: dict) -> bool:
    if h["version"] != 3 or h["crypt"] or h["incompat"] & ~_KNOWN:
        return False
    if h["compression"] not in (0, 1):
        return False
    return bool(h["incompat"] & _EXTENDED_L2) or h["compression"] == 1


class Qcow2Ext(Handler):
    name = "qcow2x"
    fmt = "qcow2"
    magics = [(0, QCOW_MAGIC)]
    priority = 61

    def probe(self, f, offset, size):
        try:
            h = qcow2_header(f, offset, size)
        except (NotThisFormat, struct.error):
            return None
        return self.match(offset, None) if _wanted(h) else None

    def extract(self, src, offset, length, ctx, m):
        f = open(src, "rb")
        end = file_end(f, offset, length)
        try:
            h = qcow2_header(f, offset, end)
            if not _wanted(h):
                raise NotThisFormat("not a zstd or extended-L2 QCOW2")
            cbits = h["cluster_bits"]
            csize = 1 << cbits
            ext = bool(h["incompat"] & _EXTENDED_L2)
            esz = 16 if ext else 8
            l2n = csize // esz
            sub = csize // _SUBCLUSTERS
            if ext and cbits < 14:
                raise NotThisFormat("extended L2 needs clusters of 16 KiB or more")
            l1_n = h["l1_size"]
            if l1_n * 8 > MAX_TABLE_BYTES:
                raise NotThisFormat("QCOW2 L1 table too large")
            l1 = struct.unpack(f">{l1_n}Q", read_at(f, offset + h["l1_offset"], l1_n * 8))
        except BaseException:
            f.close()
            raise
        size = h["size"]
        zs = h["compression"] == 1
        x = 62 - (cbits - 8)
        if h["backing"]:
            ctx.warn("QCOW2 image has a backing file: clusters it does not hold read as zeros")

        def comp(e: int) -> bytes:
            coff = e & ((1 << x) - 1)
            nsec = ((e >> x) & ((1 << (cbits - 8)) - 1)) + 1
            clen = nsec * SECTOR - (coff & (SECTOR - 1))
            raw = read_at(f, offset + coff, min(clen, max(0, end - offset - coff))) if offset + coff < end else b""
            try:
                if zs:
                    data = zstandard.ZstdDecompressor().decompressobj().decompress(raw)
                else:
                    import zlib
                    data = zlib.decompressobj(-15).decompress(raw, csize)
            except (zstandard.ZstdError, Exception):  # noqa: BLE001 - a bad cluster reads as zeros
                data = b""
            return data[:csize]

        def cluster(e: int, bitmap: int, n: int) -> bytes:
            if e & _COMPRESSED:
                data = comp(e)
                return (data + bytes(csize))[:n]
            host = e & _OFFSET
            if not host or offset + host >= end:
                return bytes(n)
            if not ext:
                if e & 1:
                    return bytes(n)
                data = read_at(f, offset + host, n)
                return data + bytes(n - len(data))
            out = bytearray()
            for i in range(_SUBCLUSTERS):
                if len(out) >= n:
                    break
                if (bitmap >> (32 + i)) & 1 or not (bitmap >> i) & 1:
                    out += bytes(sub)
                else:
                    d = read_at(f, offset + host + i * sub, sub)
                    out += d + bytes(sub - len(d))
            return bytes(out[:n])

        def gen() -> Iterator[bytes]:
            try:
                guest = 0
                for l1e in l1:
                    if guest >= size:
                        return
                    l2_off = l1e & _OFFSET
                    span = min(l2n * csize, size - guest)
                    if not l2_off or offset + l2_off + l2n * esz > end:
                        yield from _zeros(span)
                        guest += span
                        continue
                    raw = read_at(f, offset + l2_off, l2n * esz)
                    for k in range(l2n):
                        if guest >= size:
                            return
                        ctx.check()
                        n = min(csize, size - guest)
                        e, bitmap = struct.unpack_from(">QQ" if ext else ">Q", raw, k * esz) if ext else \
                            (struct.unpack_from(">Q", raw, k * esz)[0], 0)
                        yield cluster(e, bitmap, n)
                        guest += n
                if guest < size:
                    yield from _zeros(size - guest)
            finally:
                f.close()

        ctx.consumed = end - offset
        _emit(ctx, "disk.raw", size, gen(), {"qcow2": {"version": 3, "cluster_size": csize, "virtual_size": size,
                                                        "backing_file": h["backing"], "extended_l2": ext,
                                                        "compression": "zstd" if zs else "zlib"}})


HANDLERS = [Qcow2Ext]
