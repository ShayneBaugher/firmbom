"""LittleFS version 1 (the 1.x on-disk format of ARM's littlefs, ESP8266/Mbed OS 5/early Arduino and Zephyr data partitions;
specification: ``SPEC.md`` of https://github.com/littlefs-project/littlefs at tag v1.7.2, reference implementation ``lfs.c``).

``handlers/littlefs.py`` reads version 2. Version 1 differs: a metadata block is ``{u32 revision, u32 dir size (bit 31:
the directory continues in the tail pair), u32 tail[2]}`` followed by entries ``{u8 type, u8 entry length, u8 attribute
length, u8 name length, data, attributes, name}`` and a CRC-32 as the last four bytes of the ``dir size`` bytes (the CRC of
the whole block part, so that the CRC over it including the stored value is 0; initial value 0xFFFFFFFF, no final xor).
The superblock pair is blocks {0, 1} and holds one entry of type 0x2E: root pair, block size, block count, version
(0x0001000x) and the name ``littlefs``, found at offset 0x28 of the first block. File entries (0x11) carry the head block
and size of a CTZ skip list; directory entries (0x22) a pair. An entry whose type has bit 7 set was moved and is ignored.
Version 1 has no inline files.
"""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at

MAGIC = b"littlefs"
MAGIC_OFFSET = 0x28
MAX_DEPTH = 32
MAX_ENTRIES = 200_000
MAX_PAIRS = 20_000
T_FILE, T_DIR, T_SUPER = 0x11, 0x22, 0x2E


def _crc_ok(block: bytes, size: int) -> bool:
    """littlefs's CRC (zlib's CRC-32 without the final inversion) over the dir bytes including the stored CRC is 0,
    which for zlib's inverted result is 0xFFFFFFFF."""
    return zlib.crc32(block[:size]) == 0xFFFFFFFF


def _newer(a: int, b: int) -> bool:
    return a != b and ((a - b) & 0xFFFFFFFF) < 0x80000000


def _ctz(i: int) -> int:
    return (i & -i).bit_length() - 1


class _Dir:
    __slots__ = ("rev", "size", "more", "tail", "block")

    def __init__(self, block: bytes):
        self.block = block
        self.rev, size, t0, t1 = struct.unpack_from("<4I", block)
        self.more = bool(size & 0x80000000)
        self.size = size & 0x7FFFFFFF
        self.tail = (t0, t1)

    def entries(self):
        pos = 16
        end = self.size - 4
        while pos + 4 <= end:
            typ, elen, alen, nlen = self.block[pos:pos + 4]
            total = 4 + elen + alen + nlen
            if pos + total > end:
                return
            data = self.block[pos + 4:pos + 4 + elen]
            name = self.block[pos + 4 + elen + alen:pos + total]
            yield typ, data, name
            pos += total


class _Fs:
    def __init__(self, f, base: int, bs: int, count: int, end: int):
        self.f, self.base, self.bs, self.count, self.end = f, base, bs, count, end
        self.pairs = 0

    def block(self, n: int) -> bytes | None:
        if not 0 <= n < self.count:
            return None
        pos = self.base + n * self.bs
        if pos + self.bs > self.end:
            return None
        return read_at(self.f, pos, self.bs)

    def fetch(self, pair: tuple[int, int]) -> _Dir | None:
        best: _Dir | None = None
        for n in pair:
            blk = self.block(n)
            if blk is None or len(blk) < 20:
                continue
            d = _Dir(blk)
            if d.size < 20 or d.size > self.bs or not _crc_ok(blk, d.size):
                continue
            if best is None or _newer(d.rev, best.rev):
                best = d
        return best

    def walk(self, pair: tuple[int, int]):
        """Entries of a directory, following the tail pairs it continues into."""
        seen: set[tuple[int, int]] = set()
        cur: tuple[int, int] | None = pair
        while cur is not None and cur not in seen and cur != (0xFFFFFFFF, 0xFFFFFFFF):
            seen.add(cur)
            self.pairs += 1
            if self.pairs > MAX_PAIRS:
                return
            d = self.fetch(cur)
            if d is None:
                return
            yield from d.entries()
            cur = d.tail if d.more else None

    def read_file(self, head: int, size: int) -> bytes | None:
        """The bytes of a CTZ skip list file, or None when a block is unreadable."""
        if size == 0:
            return b""
        bs = self.bs
        n, left = 0, size - bs
        while left > 0:  # block 0 holds bs bytes, block i > 0 holds bs - 4 * (ctz(i) + 1)
            n += 1
            left -= bs - 4 * (_ctz(n) + 1)
            if n > self.count:
                return None
        blocks = [head]
        cur = head
        for _i in range(n, 0, -1):
            blk = self.block(cur)
            if blk is None:
                return None
            cur = struct.unpack_from("<I", blk, 0)[0]
            blocks.append(cur)
        blocks.reverse()
        out = bytearray()
        for i, b in enumerate(blocks):
            blk = self.block(b)
            if blk is None:
                return None
            out += blk if i == 0 else blk[4 * (_ctz(i) + 1):]
        return bytes(out[:size])


def superblock(f, offset: int, end: int) -> tuple[tuple[int, int], int, int, int] | None:
    """(root pair, block size, block count, version) of a version 1 superblock at ``offset``, or None."""
    head = read_at(f, offset, 0x40)
    if len(head) < 0x40 or head[16] != T_SUPER or head[17] != 20 or head[19] != 8:
        return None
    alen = head[18]
    if alen > 0x20 or read_at(f, offset + 0x28 + alen, 8) != MAGIC:
        return None
    root0, root1, bs, count, version = struct.unpack_from("<5I", head, 20)
    if version >> 16 != 1 or bs < 104 or bs > 1 << 22 or bs & (bs - 1) or count < 2:
        return None
    blk = read_at(f, offset, bs)
    other = read_at(f, offset + bs, bs)
    ok = False
    for b in (blk, other):
        if len(b) == bs and len(b) >= 20:
            d = _Dir(b)
            if 20 <= d.size <= bs and _crc_ok(b, d.size):
                ok = True
    if not ok:
        return None
    return (root0, root1), bs, count, version


class LittleFsV1(Handler):
    name = "littlefs1"
    fmt = "littlefs1"
    magics = [(MAGIC_OFFSET, MAGIC)]
    is_filesystem = True
    priority = 60

    def probe(self, f, offset, size):
        sb = superblock(f, offset, size)
        if sb is None:
            return None
        _root, bs, count, version = sb
        return self.match(offset, min(bs * count, size - offset), block_size=bs, block_count=count,
                          version=f"{version >> 16}.{version & 0xFFFF}")

    def extract(self, src: Path, offset: int, length: int | None, ctx: ExtractContext, m: Match) -> None:
        with open(src, "rb") as f:
            f.seek(0, 2)
            end = f.tell() if length is None else min(f.tell(), offset + length)
            sb = superblock(f, offset, end)
            if sb is None:
                raise NotThisFormat("littlefs 1 superblock")
            root, bs, count, _v = sb
            fs = _Fs(f, offset, bs, count, end)
            ctx.meta["block_size"], ctx.meta["block_count"] = bs, count
            if fs.fetch(root) is None:
                raise NotThisFormat("littlefs 1 root directory is unreadable")
            self._tree(ctx, fs, root)

    @staticmethod
    def _tree(ctx: ExtractContext, fs: _Fs, root: tuple[int, int]) -> None:
        stack: list[tuple[str, tuple[int, int], int]] = [("", root, 0)]
        seen_dirs: set[tuple[int, int]] = {root, (root[1], root[0])}
        entries = 0
        while stack:
            ctx.check()
            prefix, pair, depth = stack.pop()
            for typ, data, name in fs.walk(pair):
                if typ & 0x80 or typ not in (T_FILE, T_DIR) or len(data) < 8:
                    continue
                entries += 1
                if entries > MAX_ENTRIES:
                    ctx.warn("littlefs 1: too many entries; stopped")
                    return
                nm = name.decode("utf-8", "surrogateescape").replace("/", "_")
                if not nm or nm in (".", ".."):
                    continue
                rel = f"{prefix}/{nm}" if prefix else nm
                if typ == T_DIR:
                    ctx.add_dir(rel)
                    child = struct.unpack_from("<II", data)
                    if child not in seen_dirs and depth < MAX_DEPTH:
                        seen_dirs.update({child, (child[1], child[0])})
                        stack.append((rel, child, depth + 1))
                    continue
                head, size = struct.unpack_from("<II", data)
                body = fs.read_file(head, size) if size <= ctx.budget.file_room()[0] else None
                if body is None or len(body) < size:
                    ctx.warn(f"littlefs 1: {rel} has an unreadable block list")
                    ctx.add_other(rel, "damaged")
                    continue
                ctx.add_file(rel, body)


HANDLERS = [LittleFsV1]
