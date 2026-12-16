"""Android snapshot COW images (virtual A/B with compression, ``.cow``), named with their operation statistics.

Layout (AOSP ``system/core/fs_mgr/libsnapshot/include/libsnapshot/cow_format.h``, little-endian, packed): the 8-byte
magic ``0x436f77634f572121`` (bytes ``21 21 57 4f 63 77 6f 43``), major and minor version (u16 each), the header size
(u16), then footer size (u16), operation size (u16), block size (u32), cluster ops (u32), merged-op count (u64) and the
scratch buffer size (u32): 38 bytes for versions 1 and 2. Version 3 adds the sequence-data count (u64), resume point
count and maximum (u32 each), the operation count and its maximum (u64 each), the compression algorithm (u32; 0 none, 1
gzip, 2 brotli, 3 lz4, 4 zstd) and the largest compression unit (u32): 78 bytes. After the header and the scratch buffer
a version 3 file holds the sequence data, the resume points, the operation table (``op_count_max`` 16-byte entries:
data length u32, new block u32, source word u64 whose top 4 bits are the type) and the data; a version 1/2 file holds
20-byte operations interleaved with their data in clusters and ends in an 84-byte footer.

A COW is an update for a base image: copy operations name blocks of the old partition and xor operations patch them, so
the image cannot be rebuilt without the base. The replace operations carry new blocks (compressed with the file's
algorithm) and are not unpacked here: no reference reader or real COW file was available to check the output against.
The file is named with its version, block size, compression and the counts of operations per type (version 3: from the
table; version 1/2: the footer's operation count). Not verified on a real sample (layout checks on files built from the
header above).
"""

from __future__ import annotations

import struct

from ..base import ExtractContext, Handler, Match, read_at

MAGIC = struct.pack("<Q", 0x436F77634F572121)
H2, H3 = 38, 78
OP2, OP3 = 20, 16
OPS = {1: "copy", 2: "replace", 3: "zero", 4: "label", 5: "cluster", 6: "xor", 7: "sequence"}
COMP = {0: "none", 1: "gzip", 2: "brotli", 3: "lz4", 4: "zstd"}
MAX_OPS = 1 << 26


def _header(f, offset: int, size: int):
    h = read_at(f, offset, H3)
    if len(h) < H2 or h[:8] != MAGIC:
        return None
    major, minor, hsize, fsize, opsize, bsize, cluster, merged, buf = struct.unpack_from("<HHHHHIIQI", h, 8)
    if major not in (1, 2, 3) or hsize != (H3 if major == 3 else H2) or len(h) < hsize:
        return None
    if opsize != (OP3 if major == 3 else OP2) or bsize < 512 or bsize & (bsize - 1) or bsize > 1 << 24:
        return None
    info = dict(version=major, minor=minor, block_size=bsize, cluster_ops=cluster, merged_ops=merged, buffer_size=buf,
                header_size=hsize)
    if major == 3:
        seq, rcount, rmax, opc, opmax, comp, maxcomp = struct.unpack_from("<QIIQQII", h, H2)
        if opc > opmax or opmax > MAX_OPS or seq > MAX_OPS or rmax > 1 << 16:
            return None
        table = hsize + buf + 4 * seq + 16 * rmax
        if table + OP3 * opmax > size:
            return None
        info.update(op_count=opc, op_count_max=opmax, compression=COMP.get(comp, f"unknown {comp}"), table=table,
                    max_compression_size=maxcomp)
    return info


class Cod4Cow(Handler):
    name = "cow"
    fmt = "android-cow"
    magics = [(0, MAGIC)]
    carvable = False
    priority = 55

    def probe(self, f, offset, size):
        info = _header(f, offset, size - offset)
        if info is None:
            return None
        return self.match(offset, None, **info)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        i = dict(m.info)
        counts: dict[str, int] = {}
        with open(src, "rb") as f:
            if i["version"] == 3:
                raw = read_at(f, offset + i["table"], OP3 * i["op_count"])
                for k in range(0, len(raw) - OP3 + 1, OP3):
                    kind = (struct.unpack_from("<Q", raw, k + 8)[0] >> 60) & 15
                    counts[OPS.get(kind, f"type {kind}")] = counts.get(OPS.get(kind, f"type {kind}"), 0) + 1
            else:
                f.seek(0, 2)
                tail = read_at(f, f.tell() - 84, 84) if f.tell() >= offset + i["header_size"] + 84 else b""
                if len(tail) == 84 and tail[0] == 255:
                    counts["ops (footer)"] = struct.unpack_from("<Q", tail, 12)[0]
        ctx.add_other("cow-image", "android-cow")
        ctx.meta.update(cow_version=i["version"], cow_block_size=i["block_size"], cow_ops=counts,
                        cow_compression=i.get("compression", "per operation"))
        ctx.warn(f"Android COW v{i['version']} (block size {i['block_size']}, compression {i.get('compression', 'per operation')}, "
                 f"operations {counts or 'not counted'}): an update for a base image, so it cannot be rebuilt here; "
                 "named, not unpacked")


HANDLERS = [Cod4Cow]
