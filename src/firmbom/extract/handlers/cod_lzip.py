"""lzip (``.lz``): an LZMA stream with its own tiny container.

Layout (the lzip manual, "File format", https://www.nongnu.org/lzip/manual/lzip_manual.html): a member is a 6-byte header
(``LZIP``, version 1, a dictionary-size byte: bits 4..0 are the base-2 logarithm 12..29, bits 7..5 count sixteenths of
that power subtracted), a raw LZMA stream (lc=3, lp=0, pb=2, always ended by an end marker), and a 20-byte trailer (CRC-32
of the data, data size, member size, little endian). A file is one or more members back to back; plzip writes many.

The decoder is the standard library's raw LZMA1 decoder. Every member is accepted only when its CRC-32, data size and member
size agree with the trailer; the output of a member that fails is dropped with a warning. Version 0 members (before lzip 1.4,
a 12-byte trailer) are not decoded. Bytes after the last member are reported, never decoded.
"""

from __future__ import annotations

import io
import lzma
import struct
import zlib

from ..base import ExtractContext, Handler, Match, NotThisFormat, Window, read_at
from .compression import PROBE_IN, PROBE_OUT, _out_name
from .cod_stream import Feed, GenReader

MAGIC = b"LZIP\x01"
DICT_CAP = 256 << 20  # the largest dictionary allocated (liblzma allocates it up front)


def dict_size(code: int) -> int | None:
    log = code & 0x1F
    if not 12 <= log <= 29:
        return None
    size = 1 << log
    size -= (size >> 4) * (code >> 5)
    return size if size <= DICT_CAP else None


def _decoder(dsize: int):
    return lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[
        {"id": lzma.FILTER_LZMA1, "dict_size": dsize, "lc": 3, "lp": 0, "pb": 2}])


class Lzip(Handler):
    uses_source_name = True
    name = "lzip"
    magics = [(0, MAGIC)]
    priority = 60

    def probe(self, f, offset, size):
        hdr = read_at(f, offset, 6)
        if len(hdr) < 6 or hdr[:5] != MAGIC:
            return None
        ds = dict_size(hdr[5])
        if ds is None:
            return None
        try:
            d = _decoder(ds)
            out = d.decompress(read_at(f, offset + 6, PROBE_IN), PROBE_OUT)
        except (lzma.LZMAError, EOFError, MemoryError):
            return None
        if not out and not d.eof:
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        total = {"consumed": 0, "members": 0, "failed": ""}

        def members(f):
            end = None if length is None else offset + length
            pos = offset
            while True:
                f.seek(pos)
                hdr = f.read(6)
                if len(hdr) < 6 or hdr[:5] != MAGIC or dict_size(hdr[5]) is None:
                    return
                feed = Feed(_decoder(dict_size(hdr[5])), f, pos + 6, end)
                crc = size = 0
                try:
                    for piece in feed.pieces():
                        crc = zlib.crc32(piece, crc)
                        size += len(piece)
                        yield piece
                except (lzma.LZMAError, EOFError) as e:
                    total["failed"] = f"member {total['members'] + 1}: {e}"
                    return
                f.seek(feed.end)
                tr = f.read(20)
                if len(tr) < 20:
                    total["failed"] = f"member {total['members'] + 1}: trailer cut short"
                    return
                want_crc, want_size, want_member = struct.unpack("<IQQ", tr)
                if want_crc != crc or want_size != size or want_member != feed.end + 20 - pos:
                    raise ValueError(f"lzip member {total['members'] + 1}: trailer does not match the decoded data")
                total["members"] += 1
                pos = feed.end + 20
                total["consumed"] = pos - offset

        with open(src, "rb") as f:
            ctx.add_file(_out_name(m, (".lz", ".tlz")), io.BufferedReader(GenReader(members(f)), 1 << 20))
        if total["failed"]:
            ctx.warn(f"lzip stream damaged: {total['failed']}")
        if total["members"] == 0:
            raise NotThisFormat("no lzip member decoded")
        ctx.consumed = total["consumed"]
        if length is not None and total["consumed"] < length:
            ctx.warn(f"{length - total['consumed']} bytes after the last lzip member are not decoded")


HANDLERS = [Lzip]
