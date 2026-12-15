"""CSO / ZSO compressed ISO images (PSP and PS2 disc dumps: "CISO" deflate, "ZISO" LZ4), expanded to the raw ISO.

Layout from the CISO format as used by ciso, maxcso and PPSSPP (little endian): magic, header size (24), total
uncompressed bytes u64, block size u32 (2048 typically), version u8 (0 or 1), index shift ``align`` u8, two reserved
bytes; then ``blocks + 1`` u32 index entries. Bit 31 of an entry marks a block stored as is (CSO v1 and ZSO use the same
bit); otherwise the block is raw deflate (CSO) or an LZ4 block (ZSO). The data of block i starts at
``(entry & 0x7fffffff) << align`` and ends where the next block's data starts. No third-party reference writer is
available here, so the tests use a writer in ``tests/fixtures/fs2/build/mkcso.py`` written from the same description:
NOT verified against a CSO or ZSO produced by another tool.
"""

from __future__ import annotations

import struct
import zlib
from typing import Iterator

from ..base import Handler, NotThisFormat, read_at
from .fs_util import emit_raw
from .partitions import file_end

HDR = 24
MAX_BLOCKS = 1 << 26


def lz4_block(src: bytes, size: int) -> bytes:
    """Decode one LZ4 block into exactly ``size`` bytes (ValueError when it does not fit)."""
    out = bytearray()
    i, n = 0, len(src)
    while i < n:
        tok = src[i]
        i += 1
        lit = tok >> 4
        if lit == 15:
            while True:
                if i >= n:
                    raise ValueError("lz4 literal length is cut off")
                b = src[i]
                i += 1
                lit += b
                if b != 255:
                    break
        if i + lit > n:
            raise ValueError("lz4 literals are cut off")
        out += src[i:i + lit]
        i += lit
        if len(out) > size:
            raise ValueError("lz4 block is too long")
        if i >= n:
            break
        if i + 2 > n:
            raise ValueError("lz4 offset is cut off")
        off = src[i] | src[i + 1] << 8
        i += 2
        if off == 0 or off > len(out):
            raise ValueError("lz4 offset is out of range")
        ln = tok & 15
        if ln == 15:
            while True:
                if i >= n:
                    raise ValueError("lz4 match length is cut off")
                b = src[i]
                i += 1
                ln += b
                if b != 255:
                    break
        ln += 4
        if len(out) + ln > size:
            raise ValueError("lz4 block is too long")
        for _ in range(ln):
            out.append(out[-off])
    if len(out) != size:
        raise ValueError("lz4 block is short")
    return bytes(out)


def header(f, offset: int, end: int) -> dict:
    h = read_at(f, offset, HDR)
    if len(h) < HDR or h[:4] not in (b"CISO", b"ZISO"):
        raise NotThisFormat("no CISO/ZISO magic")
    hsize, total, bsize, ver, align = struct.unpack_from("<IQIBB", h, 4)
    if hsize != HDR or ver > 2 or align > 12 or bsize < 512 or bsize & (bsize - 1) or bsize > 1 << 20:
        raise NotThisFormat("implausible CISO header")
    if total == 0 or total > 1 << 40:
        raise NotThisFormat("implausible CISO size")
    nblocks = -(-total // bsize)
    if nblocks > MAX_BLOCKS or offset + HDR + 4 * (nblocks + 1) > end:
        raise NotThisFormat("CISO index out of range")
    return {"zso": h[:4] == b"ZISO", "total": total, "block": bsize, "align": align, "nblocks": nblocks,
            "version": ver}


class Cso(Handler):
    name = "cso"
    fmt = "cso"
    magics = [(0, b"CISO"), (0, b"ZISO")]
    priority = 60

    def probe(self, f, offset, size):
        try:
            h = header(f, offset, size)
            idx = struct.unpack("<2I", read_at(f, offset + HDR, 8))
        except (NotThisFormat, struct.error):
            return None
        if (idx[0] & 0x7FFFFFFF) << h["align"] < HDR + 4 * (h["nblocks"] + 1) or (idx[0] & 0x7FFFFFFF) << h["align"] > size:
            return None
        return self.match(offset, None, size=h["total"], zso=h["zso"])

    def extract(self, src, offset, length, ctx, m):
        f = open(src, "rb")
        end = file_end(f, offset, length)
        try:
            h = header(f, offset, end)
        except NotThisFormat as ex:
            f.close()
            raise NotThisFormat(str(ex)) from ex
        n, bs, al = h["nblocks"], h["block"], h["align"]
        index = struct.unpack(f"<{n + 1}I", read_at(f, offset + HDR, 4 * (n + 1)))
        bad = [0]

        def gen() -> Iterator[bytes]:
            try:
                left = h["total"]
                for i in range(n):
                    ctx.check()
                    want = min(bs, left)
                    pos = (index[i] & 0x7FFFFFFF) << al
                    nxt = (index[i + 1] & 0x7FFFFFFF) << al
                    data = None
                    if nxt >= pos and offset + nxt <= end + (1 << al):
                        raw = read_at(f, offset + pos, nxt - pos)
                        try:
                            if index[i] >> 31:
                                data = raw[:bs] if len(raw) >= want else None
                            elif h["zso"]:
                                data = lz4_block(raw, bs)
                            else:
                                d = zlib.decompressobj(-15)
                                data = d.decompress(raw, bs)
                                if len(data) != bs:
                                    data = None
                        except (ValueError, zlib.error):
                            data = None
                    if data is None:
                        bad[0] += 1
                        if bad[0] <= 3:
                            ctx.warn(f"cso: block {i} is damaged or out of the file; emitted as zeros")
                        data = bytes(want)
                    left -= want
                    yield data[:want]
            finally:
                f.close()
                if bad[0] > 3:
                    ctx.warn(f"cso: {bad[0]} blocks in all were damaged")

        ctx.consumed = end - offset
        emit_raw(ctx, "disc.iso", h["total"], gen(), {"cso": {"codec": "lz4" if h["zso"] else "deflate",
                                                               "block_size": bs, "virtual_size": h["total"]}})


HANDLERS = [Cso]
