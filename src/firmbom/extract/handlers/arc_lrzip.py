"""lrzip archives (``.lrz``): rzip long-range matching in front of LZMA, bzip2, gzip or stored back ends.

Layout from the lrzip project's own format document (``doc/magic.header.txt``) and the decoder's structure (read for the
layout, not copied): a 24-byte magic (``LRZI``, major, minor, expected size, LZMA properties at 16..20, flags at 21 (MD5
trailer) and 22 (encryption)), then rzip chunks: ``{u8 width, u8 eof, size[width]}``, two stream headers (type NONE,
lengths 0, offset of the first block), and for each stream a chain of blocks ``{type, c_len, u_len, next}`` + data. Stream
0 holds the control tokens ``{u8 kind, u16 length}`` (kind 0: a literal of that length, taken from stream 1; otherwise a
match of that length whose offset follows in stream 0), ended by a zero token; stream 1 holds the literals.

**Opened** (v0.6 layout, LZMA, LZO, bzip2, gzip and stored back ends): the output must be exactly the stated size and equal
the MD5 stored at the end of the archive. **Named, closed**: encrypted archives and the ZPAQ back end (no decoder
available), the v0.7 streaming/filter layouts, archives without an MD5 (their CRC form is not verified here).
"""

from __future__ import annotations

import bz2
import hashlib
import lzma
import struct
import zlib

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from .compression import _out_name

MAGIC = b"LRZI"
CT_NONE, CT_BZIP2, CT_LZO, CT_LZMA, CT_GZIP, CT_ZPAQ = 3, 4, 5, 6, 7, 8
MAX_IN_MEMORY = 1 << 30
MAX_BLOCKS = 1_000_000


class LrzError(Exception):
    pass


def _le(b: bytes) -> int:
    return int.from_bytes(b, "little")


def parse_magic(h: bytes) -> dict | None:
    if len(h) < 24 or h[:4] != MAGIC or h[4] != 0 or not 5 <= h[5] <= 8:
        return None
    size = _le(h[6:14])
    enc = h[22]
    if enc not in (0, 1, 3) or h[21] not in (0, 1):
        return None
    if h[5] >= 7 and (h[14] > 1 or h[23] > 1 or h[15]):
        return None
    if enc == 0 and size >= 1 << 56:
        return None
    return {"major": h[4], "minor": h[5], "size": size if enc == 0 else None, "md5": bool(h[21]), "encryption": enc,
            "lzma_props": h[16:21]}


class _Stream:
    """One stream's chain of blocks, decoded lazily."""

    def __init__(self, data: bytes, base: int, width: int, first: int, props: bytes, limit: int):
        self.data, self.base, self.w = data, base, width
        self.next = first
        self.props, self.limit = props, limit
        self.buf = b""
        self.pos = 0
        self.blocks = 0
        self.end = base  # furthest byte any block of this stream occupies

    def _decode(self, ctype: int, raw: bytes, ulen: int) -> bytes:
        if ctype == CT_NONE:
            if len(raw) != ulen:
                raise LrzError("stored block length mismatch")
            return raw
        if ctype == CT_BZIP2:
            out = bz2.BZ2Decompressor().decompress(raw, ulen + 1)
        elif ctype == CT_GZIP:
            d = zlib.decompressobj()
            out = d.decompress(raw, ulen + 1)
        elif ctype == CT_LZMA:
            p = self.props[0]
            if p >= 9 * 5 * 5:
                raise LrzError("bad LZMA properties")
            lc, lp, pb = p % 9, (p // 9) % 5, p // 45
            dsize = max(struct.unpack_from("<I", self.props, 1)[0], 4096)
            filt = [{"id": lzma.FILTER_LZMA1, "dict_size": dsize, "lc": lc, "lp": lp, "pb": pb}]
            out = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filt).decompress(raw, ulen)
        elif ctype == CT_LZO:
            try:
                from lzallright import LZOCompressor
            except ImportError as e:
                raise LrzError("LZO") from e
            try:
                out = LZOCompressor().decompress(raw, output_size_hint=ulen)
            except Exception as e:  # noqa: BLE001 - the LZO decoder reports damage as its own exception type
                raise LrzError(f"LZO block: {e}") from e
        elif ctype == CT_ZPAQ:
            raise LrzError("ZPAQ")
        else:
            raise LrzError(f"unknown block type {ctype}")
        if len(out) != ulen:
            raise LrzError("decoded block has the wrong length")
        return out

    def _fill(self) -> bool:
        if self.next == 0 or self.blocks >= MAX_BLOCKS:
            return False
        w, d = self.w, self.data
        at = self.base + self.next
        if at + 1 + 3 * w > len(d):
            raise LrzError("block header past the end")
        ctype = d[at]
        clen = _le(d[at + 1:at + 1 + w])
        ulen = _le(d[at + 1 + w:at + 1 + 2 * w])
        nxt = _le(d[at + 1 + 2 * w:at + 1 + 3 * w])
        start = at + 1 + 3 * w
        if clen == 0 and ulen == 0 and nxt == 0:
            self.next = 0
            self.end = max(self.end, start)
            return False
        if clen < 1 or ulen < 1 or start + clen > len(d) or ulen > self.limit or (nxt and nxt <= self.next):
            raise LrzError("bad block header")
        self.end = max(self.end, start + clen)
        self.buf = self._decode(ctype, d[start:start + clen], ulen)
        self.pos = 0
        self.next = nxt
        self.blocks += 1
        return True

    def read(self, n: int) -> bytes:
        out = []
        while n > 0:
            if self.pos >= len(self.buf) and not self._fill():
                raise LrzError("stream ended early")
            take = self.buf[self.pos:self.pos + n]
            self.pos += len(take)
            n -= len(take)
            out.append(take)
        return b"".join(out)

    def exhausted(self) -> bool:
        while self.pos >= len(self.buf):
            if not self._fill():
                return True
        return False


def decode_chunk(data: bytes, pos: int, props: bytes, out: bytearray, ctx: ExtractContext | None,
                 limit: int) -> tuple[int, bool]:
    """Decode the rzip chunk at ``pos``; append to ``out``. Returns (end position of the chunk, eof flag)."""
    if pos + 4 > len(data):
        raise LrzError("truncated chunk header")
    w, eof = data[pos], data[pos + 1]
    if not 1 <= w <= 8 or eof > 1 or pos + 2 + w > len(data):
        raise LrzError("bad chunk header")
    size = _le(data[pos + 2:pos + 2 + w])
    if size > limit:
        raise LrzError(f"chunk of {size} bytes is over the in-memory limit")
    base = pos + 2 + w
    heads = []
    p = base
    for _ in range(2):
        if p + 1 + 3 * w > len(data):
            raise LrzError("truncated stream header")
        ctype = data[p]
        c, u, nxt = (_le(data[p + 1 + i * w:p + 1 + (i + 1) * w]) for i in range(3))
        if ctype != CT_NONE or c or u:
            raise LrzError("unexpected initial stream header")
        heads.append(nxt)
        p += 1 + 3 * w
    s0 = _Stream(data, base, w, heads[0], props, limit)
    s1 = _Stream(data, base, w, heads[1], props, limit)
    s0.end = s1.end = p
    start = len(out)
    while True:
        if ctx is not None:
            ctx.check()
        tok = s0.read(3)
        kind, length = tok[0], tok[1] | tok[2] << 8
        if kind == 0:
            if length == 0:
                break
            out += s1.read(length)
        else:
            off = _le(s0.read(w))
            if off < 1 or off > len(out) - start or length < 1:
                raise LrzError("match outside the chunk history")
            period = min(length, off)
            src = len(out) - off
            piece = bytes(out[src:src + period])
            out += (piece * (length // period + 1))[:length]
        if len(out) - start > size:
            raise LrzError("chunk output exceeds its stated size")
    if len(out) - start != size:
        raise LrzError(f"chunk decoded to {len(out) - start} bytes, header says {size}")
    return max(s0.end, s1.end), bool(eof)


class Lrzip(Handler):
    name = "lrzip"
    fmt = "lrzip"
    uses_source_name = True
    magics = [(0, MAGIC)]
    priority = 60

    def probe(self, f, offset, size):
        info = parse_magic(read_at(f, offset, 32))
        if info is None or size - offset < 24 + 4:
            return None
        info["lzma_props"] = info["lzma_props"].hex()
        return self.match(offset, None, **info)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        i = m.info
        name = _out_name(m, (".lrz",))
        if i["encryption"]:
            ctx.add_other(name + ".enc", "lrzip-encrypted")
            ctx.warn(f"lrzip {i['major']}.{i['minor']} archive is encrypted: password needed, not extracted")
            return
        if i["minor"] != 6 or not i["md5"]:
            why = "its version layout" if i["minor"] != 6 else "no stored MD5 to verify against"
            ctx.add_other(name, "lrzip")
            ctx.warn(f"lrzip 0.{i['minor']} archive named, not opened ({why}; only 0.6 archives with an MD5 trailer "
                     "are verified)")
            return
        with open(src, "rb") as f:
            f.seek(offset)
            data = f.read(length) if length is not None else f.read()
        props = bytes.fromhex(i["lzma_props"])
        room = min(ctx.budget.file_room()[0], MAX_IN_MEMORY)
        out = bytearray()
        pos = 24
        try:
            while True:
                pos, eof = decode_chunk(data, pos, props, out, ctx, room)
                if len(out) > room:
                    raise ctx.budget.overrun(*ctx.budget.file_room()[1:])
                if eof:
                    break
            if len(data) - pos != 16:
                raise LrzError("the MD5 trailer does not follow the last chunk")
            if hashlib.md5(out).digest() != data[pos:pos + 16]:
                raise LrzError("MD5 of the decoded data differs from the stored MD5")
            if i["size"] and i["size"] != len(out):
                raise LrzError("decoded size differs from the size in the header")
        except (LrzError, lzma.LZMAError, OSError, EOFError, ValueError) as e:
            if str(e) in ("LZO", "ZPAQ"):
                ctx.add_other(name, "lrzip")
                ctx.warn(f"lrzip archive uses the {e} back end, which is not decoded here: not extracted")
                return
            ctx.add_other(name, "lrzip")
            ctx.warn(f"lrzip archive not extracted (unverified): {e}")
            return
        ctx.add_file(name, bytes(out))
        ctx.consumed = len(data)


HANDLERS = [Lrzip]
