"""exFAT volumes (SD cards, camera and action-cam storage, large USB media, some embedded recorders).

The main boot region (little-endian) gives the sector and cluster sizes, the FAT, the cluster heap and the root
directory cluster. A directory is a run of 32-byte entries; a file or directory is an entry *set*: a File entry
(0x85) with its attributes and secondary count, a Stream Extension (0xC0) with the first cluster, data length,
valid data length and the NoFatChain flag, and one or more File Name entries (0xC1, 15 UTF-16 units each).
Data follows the FAT chain, or is contiguous when NoFatChain is set. Bytes past the valid data length read as
zeros. Deleted entry sets (type bit 7 clear) and the bitmap, upcase and label entries are skipped.
"""

from __future__ import annotations

import struct
from typing import Iterator

from ..base import CHUNK, Handler, NotThisFormat, read_at
from ._fsio import MAX_DEPTH, add_stream, fit
from .partitions import file_end

MAX_DIR = 64 << 20
MAX_ITEMS = 2_000_000


class _Vol:
    def __init__(self, f, base: int, end: int, b: bytes):
        self.f, self.base, self.end = f, base, end
        self.bps = 1 << b[108]
        self.cs = self.bps << b[109]
        self.fat_off = struct.unpack_from("<I", b, 80)[0] * self.bps
        self.fat_len = struct.unpack_from("<I", b, 84)[0] * self.bps
        self.heap_off = struct.unpack_from("<I", b, 88)[0] * self.bps
        self.clusters = struct.unpack_from("<I", b, 92)[0]
        self.root = struct.unpack_from("<I", b, 96)[0]

    def cluster_pos(self, c: int) -> int:
        return self.base + self.heap_off + (c - 2) * self.cs

    def chain(self, first: int, nofat: bool, nbytes: int) -> Iterator[int]:
        need = (nbytes + self.cs - 1) // self.cs
        c = first
        for _ in range(need):
            if c < 2 or c >= self.clusters + 2:
                return
            yield c
            if nofat:
                c += 1
            else:
                e = read_at(self.f, self.base + self.fat_off + 4 * c, 4)
                if len(e) < 4:
                    return
                c = struct.unpack("<I", e)[0]

    def stream(self, first: int, nofat: bool, size: int, valid: int | None = None) -> Iterator[bytes]:
        left = size if valid is None else min(size, valid)
        for c in self.chain(first, nofat, left):
            n = min(self.cs, left)
            pos = self.cluster_pos(c)
            if pos >= self.end:
                return
            b = read_at(self.f, pos, min(n, self.end - pos))
            yield b + bytes(n - len(b))
            left -= n
            if left <= 0:
                return


def _boot(f, base: int, end: int) -> bytes:
    b = read_at(f, base, 512)
    if len(b) < 512 or b[3:11] != b"EXFAT   " or b[510:512] != b"\x55\xaa" or any(b[11:64]):
        raise NotThisFormat("no exFAT boot sector")
    if not 9 <= b[108] <= 12 or b[109] > 25 - b[108] or struct.unpack_from("<I", b, 92)[0] == 0 \
            or struct.unpack_from("<I", b, 96)[0] < 2:
        raise NotThisFormat("implausible exFAT boot sector")
    return b


class ExFat(Handler):
    name = "exfat"
    magics = [(3, b"EXFAT   ")]
    is_filesystem = True
    carvable = False
    priority = 55

    def probe(self, f, offset, size):
        try:
            b = _boot(f, offset, size)
        except (NotThisFormat, struct.error):
            return None
        return self.match(offset, min(struct.unpack_from("<Q", b, 72)[0] * (1 << b[108]), size - offset))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = file_end(f, offset, length)
            b = _boot(f, offset, end)
            vol = _Vol(f, offset, end, b)
            ctx.meta["exfat"] = {"bytes_per_sector": vol.bps, "cluster_size": vol.cs, "clusters": vol.clusters}
            stack = [(vol.root, False, MAX_DIR, "", 0)]
            seen = {vol.root}
            items = 0
            while stack:
                ctx.check()
                first, nofat, dlen, prefix, depth = stack.pop()
                if depth > MAX_DEPTH:
                    ctx.warn("exfat: directory depth limit")
                    continue
                data = b"".join(vol.stream(first, nofat, min(dlen, MAX_DIR)))
                i, n = 0, len(data) // 32
                while i < n:
                    e = data[i * 32:(i + 1) * 32]
                    t = e[0]
                    if t == 0:
                        break
                    if t != 0x85:
                        i += 1
                        continue
                    sec = e[1]
                    attrs = struct.unpack_from("<H", e, 4)[0]
                    group = data[(i + 1) * 32:(i + 1 + sec) * 32]
                    i += 1 + sec
                    if len(group) < 64 or group[0] != 0xC0:
                        continue
                    items += 1
                    if items > MAX_ITEMS:
                        ctx.warn("exfat: entry limit reached")
                        return
                    flags, nlen = group[1], group[3]
                    valid = struct.unpack_from("<Q", group, 8)[0]
                    c0 = struct.unpack_from("<I", group, 20)[0]
                    size = struct.unpack_from("<Q", group, 24)[0]
                    name = ""
                    for k in range(1, len(group) // 32):
                        ent = group[k * 32:(k + 1) * 32]
                        if ent[0] == 0xC1:
                            name += ent[2:32].decode("utf-16-le", "replace")
                    name = name[:nlen].replace("/", "_") or "_unnamed"
                    rel = f"{prefix}/{name}" if prefix else name
                    nofat_f = bool(flags & 2)
                    if attrs & 0x10:
                        ctx.add_dir(rel)
                        if c0 >= 2 and c0 not in seen:
                            seen.add(c0)
                            stack.append((c0, nofat_f, size or vol.cs, rel, depth + 1))
                        continue
                    if size == 0 or c0 < 2:
                        ctx.add_file(rel, b"")
                        continue
                    add_stream(ctx, rel, size, fit(vol.stream(c0, nofat_f, size, valid), size))


HANDLERS = [ExFat]
