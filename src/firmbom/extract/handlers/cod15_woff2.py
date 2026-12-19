"""WOFF2 web fonts: the table directory read, the Brotli block decoded, the tables written as members.

Layout: the W3C WOFF2 specification (https://www.w3.org/TR/WOFF2/): a 48-byte header (``wOF2``, flavor, length, numTables,
totalSfntSize, totalCompressedSize, version, metadata and private block offsets), the table directory (a flags byte whose low
six bits index the 63 known tags or say "a 4-byte tag follows", whose top two bits are the transform version; ``origLength`` and,
for a transformed table, ``transformLength`` as UIntBase128), and one Brotli stream (RFC 7932) of ``totalCompressedSize`` bytes
holding the tables back to back. A table with no transform is the original table, byte for byte; the ``glyf``, ``loca`` and ``hmtx``
tables are usually stored in the spec's transformed form (version 0 for glyf/loca, 1 for hmtx), which is kept as it is under the name
``<tag>.transformed`` (the font itself is not rebuilt). The ``name`` table, whose strings carry a font's name, version and licence, is
normally untransformed. Collections (flavor ``ttcf``) are named and left closed. The metadata block is decoded to ``metadata.xml``.

Checks: the header length equals the data used, every directory field is bounded, the Brotli stream has exactly the stated compressed
length and its output length equals the sum of the directory's lengths. Anything else is not opened.
"""

from __future__ import annotations

import re
import struct

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from .eng3_blind import _brotli, brotli_decode

HANDLERS: list = []

KNOWN_TAGS = (
    "cmap", "head", "hhea", "hmtx", "maxp", "name", "OS/2", "post", "cvt ", "fpgm", "glyf", "loca", "prep", "CFF ", "VORG", "EBDT",
    "EBLC", "gasp", "hdmx", "kern", "LTSH", "PCLT", "VDMX", "vhea", "vmtx", "BASE", "GDEF", "GPOS", "GSUB", "EBSC", "JSTF", "MATH",
    "CBDT", "CBLC", "COLR", "CPAL", "SVG ", "sbix", "acnt", "avar", "bdat", "bloc", "bsln", "cvar", "fdsc", "feat", "fmtx", "fvar",
    "gvar", "hsty", "just", "lcar", "mort", "morx", "opbd", "prop", "trak", "Zapf", "Silf", "Glat", "Gloc", "Feat", "Sill")
MAX_TABLES = 4096
MAX_OUT = 1 << 30
HEADER = 48


class Woff2Error(ValueError):
    pass


def base128(buf: bytes, pos: int) -> tuple[int, int]:
    """A UIntBase128: at most 5 bytes, no leading zero byte, the value fits 32 bits."""
    v = 0
    for i in range(5):
        if pos + i >= len(buf):
            raise Woff2Error("directory ends inside a number")
        b = buf[pos + i]
        if i == 0 and b == 0x80:
            raise Woff2Error("number with a leading zero")
        if v & 0xFE000000:
            raise Woff2Error("number over 32 bits")
        v = (v << 7) | (b & 0x7F)
        if not b & 0x80:
            return v, pos + i + 1
    raise Woff2Error("number longer than 5 bytes")


def parse(head: bytes) -> dict:
    """The header and the table directory of ``head`` (the first bytes of the file): {tables, dir_end, ...}."""
    if len(head) < HEADER or head[:4] != b"wOF2":
        raise Woff2Error("no WOFF2 header")
    (flavor, length, ntab, reserved, sfnt, csize, _maj, _min, meta_off, meta_len, meta_orig, priv_off,
     priv_len) = struct.unpack_from(">IIHHIIHHIIIII", head, 4)
    if reserved or not 1 <= ntab <= MAX_TABLES or length < HEADER or csize == 0 or csize > length:
        raise Woff2Error("header fields out of range")
    pos = HEADER
    tables = []
    for _ in range(ntab):
        if pos >= len(head):
            raise Woff2Error("directory ends early")
        flags = head[pos]
        pos += 1
        idx = flags & 0x3F
        if idx == 63:
            if pos + 4 > len(head):
                raise Woff2Error("directory ends early")
            tag = head[pos:pos + 4].decode("latin-1")
            pos += 4
        else:
            tag = KNOWN_TAGS[idx]
        version = flags >> 6
        orig, pos = base128(head, pos)
        transformed = version != 3 if tag in ("glyf", "loca") else version != 0
        tlen = orig
        if transformed:
            tlen, pos = base128(head, pos)
        tables.append((tag, version, transformed, orig, tlen))
    return {"flavor": flavor, "length": length, "sfnt": sfnt, "csize": csize, "tables": tables, "dir_end": pos,
            "meta": (meta_off, meta_len, meta_orig), "priv": (priv_off, priv_len)}


def _safe(tag: str) -> str:
    s = re.sub(r"[^A-Za-z0-9_-]", "_", tag.rstrip())
    return s or "table"


class Woff2(Handler):
    name = "woff2"
    magics = [(0, b"wOF2")]
    priority = 50

    def probe(self, f, offset, size):
        head = read_at(f, offset, HEADER)
        if len(head) < HEADER or head[:4] != b"wOF2":
            return None
        length = struct.unpack_from(">I", head, 8)[0]
        if length < HEADER or length > size - offset:
            return None
        try:
            info = parse(read_at(f, offset, min(length, HEADER + MAX_TABLES * 20)))
        except Woff2Error:
            return None
        if info["dir_end"] + info["csize"] > length:
            return None
        return self.match(offset, length)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        if _brotli() is None:
            raise NotThisFormat("the brotli module is missing")
        with open(src, "rb") as f:
            try:
                info = parse(read_at(f, offset, min(length or 0, HEADER + MAX_TABLES * 20)))
            except Woff2Error as e:
                raise NotThisFormat(str(e)) from None
            total = sum(t[4] for t in info["tables"])
            if total > min(MAX_OUT, ctx.budget.file_room()[0]) or info["dir_end"] + info["csize"] > info["length"]:
                raise NotThisFormat("table sizes out of range")
            ctx.meta.update(woff2_flavor=struct.pack(">I", info["flavor"]).decode("latin-1"), woff2_tables=len(info["tables"]))
            if info["flavor"] == 0x74746366:  # a font collection: the directory is followed by a collection header
                ctx.add_other("woff2-collection", "woff2")
                ctx.warn("WOFF2 font collection: the tables are not split per font")
                ctx.consumed = info["length"]
                return
            work = ctx.tempdir() / "tables.bin"
            start = offset + info["dir_end"]
            with open(work, "wb") as out:
                n = brotli_decode(f, start, start + info["csize"], out.write, total + 1)
            if n != total:
                raise NotThisFormat("the Brotli stream does not decode to the sizes the directory lists")
            pos = 0
            with open(work, "rb") as data:
                for tag, _version, transformed, _orig, tlen in info["tables"]:
                    ctx.check()
                    name = _safe(tag) + (".transformed" if transformed else "")
                    data.seek(pos)
                    ctx.add_file(name, data.read(tlen))
                    pos += tlen
                    if transformed:
                        ctx.meta.setdefault("woff2_transformed", []).append(tag.rstrip())
            meta_off, meta_len, meta_orig = info["meta"]
            if meta_len and meta_off + meta_len <= info["length"] and meta_orig <= (16 << 20):
                mpath = ctx.tempdir() / "meta.xml"
                with open(mpath, "wb") as out:
                    got = brotli_decode(f, offset + meta_off, offset + meta_off + meta_len, out.write, meta_orig + 1)
                if got == meta_orig:
                    ctx.add_file("metadata.xml", mpath)
                else:
                    ctx.warn("the WOFF2 metadata block does not decode to its stated length")
            ctx.consumed = info["length"]


HANDLERS = [Woff2]
