"""MAME CHD (Compressed Hunks of Data) version 5 hard-disk images, expanded to the raw disk.

Layout from MAME's ``chd.h`` / libchdr documentation (big endian): "MComprHD", header length 124, version 5, four codec
FourCCs, logical size, map offset, metadata offset, hunk size, unit size, SHA-1 of the raw data, SHA-1 with metadata,
parent SHA-1. With no codec the map is a plain array of u32 hunk numbers. With codecs the map is compressed: a 16-byte
header (compressed length, data start u48, CRC-16, bits for lengths / hunk numbers / parent units), then a canonical
Huffman bit stream (16 symbols, at most 8 bits, MSB first) of one compression type per hunk with run-length codes,
followed by each hunk's length, and the CRC-16 of its data. Hunks are stored raw, as raw deflate (``zlib``), raw LZMA
(``lzma``, lc3 lp0 pb2) or CHD Huffman (``huff``); a hunk may also repeat an earlier one. The rebuilt disk is checked
against the SHA-1 in the header. Other codecs (flac, zstd, the cd* family for CD images) and parent CHDs are named,
not read; a hunk that cannot be decoded is emitted as zeros and reported.
"""

from __future__ import annotations

import hashlib
import lzma
import struct
import zlib
from typing import Iterator

from ..base import Handler, NotThisFormat, read_at
from .fs_util import emit_raw
from .partitions import file_end

MAGIC = b"MComprHD"
HDR = 124
MAX_HUNKS = 1 << 24
CODECS = {b"zlib", b"lzma", b"huff"}
NONE, SELF, PARENT, RLE_SMALL, RLE_LARGE, SELF_0, SELF_1, PARENT_SELF, PARENT_0, PARENT_1 = range(4, 14)


class Bits:
    """MSB-first bit reader; reads past the end return zeros and set ``over``."""

    def __init__(self, data: bytes):
        self.d, self.pos, self.over = data, 0, False

    def read(self, n: int) -> int:
        v = 0
        for _ in range(n):
            i = self.pos >> 3
            if i >= len(self.d):
                self.over = True
                bit = 0
            else:
                bit = self.d[i] >> (7 - (self.pos & 7)) & 1
            v = v << 1 | bit
            self.pos += 1
        return v


class Huff:
    """Canonical Huffman decoder as CHD builds it (codes assigned from the longest length down)."""

    def __init__(self, lengths: list[int]):
        histo = [0] * 33
        for b in lengths:
            histo[b] += 1
        start = 0
        for ln in range(32, 0, -1):
            nxt = (start + histo[ln]) >> 1
            histo[ln] = start
            start = nxt
        self.table: dict[tuple[int, int], int] = {}
        for sym, b in enumerate(lengths):
            if b:
                self.table[(b, histo[b])] = sym
                histo[b] += 1
        self.maxbits = max(lengths, default=0)

    def decode(self, bits: Bits) -> int:
        code = 0
        for ln in range(1, self.maxbits + 1):
            code = code << 1 | bits.read(1)
            hit = self.table.get((ln, code))
            if hit is not None:
                return hit
        raise ValueError("bad huffman code")


def tree_rle(bits: Bits, ncodes: int, maxbits: int) -> list[int]:
    nb = 5 if maxbits >= 16 else 4 if maxbits >= 8 else 3
    out: list[int] = []
    while len(out) < ncodes:
        v = bits.read(nb)
        if v != 1:
            out.append(v)
        else:
            v = bits.read(nb)
            if v == 1:
                out.append(1)
            else:
                out.extend([v] * (bits.read(nb) + 3))
        if bits.over:
            raise ValueError("huffman tree cut off")
    return out[:ncodes]


def tree_huffman(bits: Bits, ncodes: int) -> list[int]:
    """Tree of the ``huff`` hunk codec: lengths coded with a small Huffman tree of 24 symbols."""
    small = [0] * 24
    small[0] = bits.read(3)
    start = bits.read(3) + 1
    count = 0
    for i in range(1, 24):
        if i < start or count == 7:
            small[i] = 0
        else:
            count = bits.read(3)
            small[i] = 0 if count == 7 else count
    sh = Huff(small)
    out: list[int] = []
    last = 0
    while len(out) < ncodes:
        v = sh.decode(bits)
        if v:
            last = v - 1
            out.append(last)
        else:
            n = bits.read(3) + 2
            if n == 9:
                n += bits.read(8)
            out.extend([last] * n)
        if bits.over:
            raise ValueError("huffman tree cut off")
    return out[:ncodes]


def huff_hunk(data: bytes, size: int) -> bytes:
    bits = Bits(data)
    h = Huff(tree_huffman(bits, 256))
    out = bytes(h.decode(bits) for _ in range(size))
    if bits.over:
        raise ValueError("huff hunk cut off")
    return out


def lzma_hunk(data: bytes, size: int) -> bytes:
    dict_size = max(1 << 16, 1 << (size - 1).bit_length())
    d = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA1, "dict_size": dict_size,
                                                          "lc": 3, "lp": 0, "pb": 2}])
    out = d.decompress(data, size)
    if len(out) != size:
        raise ValueError("lzma hunk is short")
    return out


def zlib_hunk(data: bytes, size: int) -> bytes:
    d = zlib.decompressobj(-15)
    out = d.decompress(data, size)
    if len(out) != size:
        raise ValueError("zlib hunk is short")
    return out


def header(f, offset: int, end: int) -> dict:
    h = read_at(f, offset, HDR)
    if len(h) < HDR or h[:8] != MAGIC:
        raise NotThisFormat("no CHD magic")
    length, version = struct.unpack_from(">II", h, 8)
    if length != HDR or version != 5:
        raise NotThisFormat("not a CHD version 5 header")
    comps = list(struct.unpack_from(">4I", h, 16))
    logical, mapoff, metaoff, hunk, unit = struct.unpack_from(">QQQII", h, 32)
    if hunk < 512 or hunk > 16 << 20 or unit == 0 or hunk % unit or logical == 0 or logical > 1 << 50:
        raise NotThisFormat("implausible CHD geometry")
    nhunks = -(-logical // hunk)
    if nhunks > MAX_HUNKS or mapoff < HDR or offset + mapoff >= end:
        raise NotThisFormat("CHD map out of range")
    return {"comps": [c.to_bytes(4, "big") for c in comps], "logical": logical, "map": mapoff, "hunk": hunk,
            "unit": unit, "nhunks": nhunks, "sha1": h[64:84], "parent": h[104:124]}


def read_map(f, offset: int, end: int, h: dict) -> list[tuple[int, int, int]]:
    """(type, file offset or hunk number, length) per hunk. Types 0-3 index the codec list."""
    n, hunk = h["nhunks"], h["hunk"]
    if not any(any(c) for c in h["comps"]):
        raw = read_at(f, offset + h["map"], 4 * n)
        if len(raw) != 4 * n:
            raise NotThisFormat("CHD map is cut off")
        return [(NONE, e * hunk if e else -1, hunk) for e in struct.unpack(f">{n}I", raw)]
    mh = read_at(f, offset + h["map"], 16)
    if len(mh) < 16:
        raise NotThisFormat("CHD map is cut off")
    clen = struct.unpack_from(">I", mh, 0)[0]
    dstart = int.from_bytes(mh[4:10], "big")
    lenbits, hunkbits, pbits = mh[12], mh[13], mh[14]
    if clen > 1 << 28 or lenbits > 32 or hunkbits > 40 or pbits > 40:
        raise NotThisFormat("implausible CHD map header")
    data = read_at(f, offset + h["map"] + 16, clen)
    if len(data) != clen:
        raise NotThisFormat("CHD map is cut off")
    bits = Bits(data)
    try:
        dec = Huff(tree_rle(bits, 16, 8))
        types: list[int] = []
        last = rep = 0
        while len(types) < n:
            if rep:
                types.append(last)
                rep -= 1
                continue
            v = dec.decode(bits)
            if v == RLE_SMALL:
                types.append(last)
                rep = 2 + dec.decode(bits)
            elif v == RLE_LARGE:
                types.append(last)
                rep = 2 + 16 + (dec.decode(bits) << 4)
                rep += dec.decode(bits)
            else:
                types.append(last := v)
        out: list[tuple[int, int, int]] = []
        cur, lastself, lastparent = dstart, 0, 0
        for t in types:
            if t <= 3:
                ln = bits.read(lenbits)
                out.append((t, cur, ln))
                cur += ln
                bits.read(16)
            elif t == NONE:
                out.append((NONE, cur, hunk))
                cur += hunk
                bits.read(16)
            elif t == SELF:
                lastself = bits.read(hunkbits)
                out.append((SELF, lastself, 0))
            elif t == PARENT:
                lastparent = bits.read(pbits)
                out.append((PARENT, lastparent, 0))
            elif t in (SELF_0, SELF_1):
                lastself += t == SELF_1
                out.append((SELF, lastself, 0))
            else:
                out.append((PARENT, 0, 0))
    except ValueError as ex:
        raise NotThisFormat(f"CHD map does not decode: {ex}") from ex
    if bits.over:
        raise NotThisFormat("CHD map is cut off")
    return out


class Chd(Handler):
    name = "chd"
    fmt = "chd"
    magics = [(0, MAGIC)]
    priority = 60

    def probe(self, f, offset, size):
        try:
            h = header(f, offset, size)
        except (NotThisFormat, struct.error):
            return None
        return self.match(offset, None, size=h["logical"])

    def extract(self, src, offset, length, ctx, m):
        f = open(src, "rb")
        end = file_end(f, offset, length)
        try:
            h = header(f, offset, end)
            codecs = [c for c in h["comps"] if any(c)]
            unknown = [c.decode("latin-1") for c in codecs if c not in CODECS]
            if unknown or any(h["parent"]):
                f.close()
                ctx.add_other("chd-volume", "chd-unsupported")
                ctx.warn("chd: " + (f"codec(s) {', '.join(unknown)} are not read" if unknown
                                    else "the image needs its parent CHD"))
                ctx.meta["chd"] = {"codecs": [c.decode("latin-1") for c in codecs], "virtual_size": h["logical"]}
                return
            hmap = read_map(f, offset, end, h)
        except (NotThisFormat, struct.error) as ex:
            f.close()
            raise NotThisFormat(str(ex)) from ex
        hunk, size = h["hunk"], h["logical"]
        sha = hashlib.sha1()
        bad = [0]
        done: dict[int, bytes] = {}

        def gen() -> Iterator[bytes]:
            try:
                left = size
                for i, (t, off, ln) in enumerate(hmap):
                    ctx.check()
                    want = min(hunk, left)
                    data = None
                    try:
                        if t == NONE:
                            data = read_at(f, offset + off, hunk) if off >= 0 else bytes(hunk)
                        elif t <= 3:
                            raw = read_at(f, offset + off, ln)
                            c = h["comps"][t]
                            fn = {b"zlib": zlib_hunk, b"lzma": lzma_hunk, b"huff": huff_hunk}.get(c)
                            data = fn(raw, hunk) if fn and len(raw) == ln else None
                        elif t == SELF:
                            data = done.get(off) if off < i else None
                    except (ValueError, lzma.LZMAError, zlib.error, IndexError):
                        data = None
                    if data is None or len(data) != hunk:
                        bad[0] += 1
                        if bad[0] <= 3:
                            ctx.warn(f"chd: hunk {i} could not be decoded; emitted as zeros")
                        data = bytes(hunk)
                    if (len(done) + 1) * hunk <= 64 << 20:
                        done[i] = data
                    sha.update(data[:want])
                    left -= want
                    yield data[:want]
            finally:
                f.close()
                if bad[0] > 3:
                    ctx.warn(f"chd: {bad[0]} hunks in all could not be decoded")
                stored = any(h["sha1"])
                ok = stored and not bad[0] and sha.digest() == h["sha1"]
                ctx.meta.setdefault("chd", {})["sha1_verified"] = ok
                if stored and not bad[0] and not ok:
                    ctx.warn("chd: the rebuilt disk's SHA-1 differs from the one in the header")

        ctx.consumed = end - offset
        emit_raw(ctx, "disk.raw", size, gen(), {"chd": {"codecs": [c.decode("latin-1") for c in codecs],
                                                         "hunk_size": hunk, "virtual_size": size}})


HANDLERS = [Chd]
