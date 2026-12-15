"""ZOO archives (Rahul Dhesi's ``zoo``, 1986-91; ``.zoo``).

Layout (the ``zoo`` 2.10 header ``zoo.h``, as implemented by The Unarchiver's XADZooParser and described on the format
pages; written here from that layout): a 34-byte header (20 bytes of text, tag ``0xFDC4A7DC`` at 20, offset of the first directory
entry at 24, its two's complement at 28, version at 32), then a chain of directory entries (tag, type 1 or 2, method,
offset of the next entry, offset of the data, MS-DOS date and time, CRC-16 of the data, original and stored size, deleted
flag, comment, 13-byte short name; type 2 adds variable fields: long name, directory, time zone, permissions, generation).
The chain ends with an entry whose next offset is 0.

Methods: 0 stored, 2 LZH (the -lh5- static-Huffman decoder shared with LHA, window 8 KiB). Method 1 (LZW with 13-bit codes)
is **not decoded** (no sample or reference writer was available to check it): the member is recorded as unread. Every
member is accepted only when its CRC-16 (the ARC/IBM polynomial) matches; a mismatch is reported and nothing is emitted.
"""

from __future__ import annotations

import struct

from ..base import ExtractContext, Handler, Match, read_at
from .legacy_archives import LH_PARAMS, RarError, crc16, lh_decode

TAG = 0xFDC4A7DC
MAX_ENTRIES = 1_000_000
ENTRY_FIXED = 51


def _entry(f, pos: int, end: int) -> dict | None:
    h = read_at(f, pos, 56)
    if len(h) < ENTRY_FIXED or struct.unpack_from("<I", h)[0] != TAG:
        return None
    typ, method, nxt, doff, date, tm, crc, orig, size, cver, minver, deleted, struc, coff, clen = \
        struct.unpack_from("<BBIIHHHIIBBBBIH", h, 4)
    if typ not in (1, 2) or method > 9:
        return None
    ent = {"type": typ, "method": method, "next": nxt, "data": doff, "date": date, "time": tm, "crc": crc, "orig": orig,
           "size": size, "deleted": deleted, "short": h[38:51].split(b"\x00")[0].decode("latin-1"), "name": None,
           "dir": ""}
    if typ == 2:
        if len(h) < 56:
            return None
        varlen = struct.unpack_from("<H", h, 51)[0]
        var = read_at(f, pos + 56, varlen) if varlen else b""
        if len(var) < varlen:
            return None
        if varlen >= 1:
            nl = var[0]
            dl = var[1] if varlen >= 2 else 0
            if varlen >= 2 + nl + dl:
                if nl:
                    ent["name"] = var[2:2 + nl].rstrip(b"\x00").decode("latin-1")
                if dl:
                    ent["dir"] = var[2 + nl:2 + nl + dl].rstrip(b"\x00").decode("latin-1")
            gen_at = 2 + nl + dl + 6
            ent["generation"] = var[gen_at] if varlen > gen_at else 0
    return ent


def zoo_entries(f, base: int, end: int) -> tuple[list[dict], bool]:
    """Directory entries of the archive; the flag says the chain ended properly (a final zero ``next``)."""
    h = read_at(f, base, 34)
    start = struct.unpack_from("<I", h, 24)[0]
    out: list[dict] = []
    pos = base + start
    seen = set()
    for _ in range(MAX_ENTRIES):
        if pos in seen or pos + ENTRY_FIXED > end:
            return out, False
        seen.add(pos)
        e = _entry(f, pos, end)
        if e is None:
            return out, False
        if e["next"] == 0:
            return out, True
        out.append(e)
        if e["next"] <= pos - base:
            return out, False
        pos = base + e["next"]
    return out, False


class Zoo(Handler):
    name = "zoo"
    fmt = "zoo"
    magics = [(20, struct.pack("<I", TAG))]
    carvable = False
    priority = 55

    def probe(self, f, offset, size):
        h = read_at(f, offset, 34)
        if len(h) < 34 or not h.startswith(b"ZOO "):
            return None
        tag, start, minus = struct.unpack_from("<III", h, 20)
        if tag != TAG or start < 34 or start >= size - offset or (start + minus) & 0xFFFFFFFF:
            return None
        e = _entry(f, offset + start, offset + size)
        if e is None:
            return None
        return self.match(offset, None, major=h[32], minor=h[33], first_entry=start)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            f.seek(0, 2)
            end = f.tell() if length is None else min(f.tell(), offset + length)
            ents, clean = zoo_entries(f, offset, end)
            if not clean:
                ctx.warn("ZOO directory chain is damaged or truncated: entries after it are not listed")
            room = ctx.budget.file_room()[0]
            skipped = 0
            for e in ents:
                ctx.check()
                name = e["name"] or e["short"]
                if e["dir"]:
                    name = e["dir"].replace("\\", "/").strip("/") + "/" + name
                if e["deleted"]:
                    skipped += 1
                    continue
                if e["data"] + e["size"] > end - offset or e["orig"] > room:
                    ctx.add_other(name, "zoo-unread")
                    ctx.warn(f"{name}: data outside the archive or over the extraction budget")
                    continue
                raw = read_at(f, offset + e["data"], e["size"])
                try:
                    if e["method"] == 0:
                        data = raw[:e["orig"]]
                        if len(data) != e["orig"]:
                            raise RarError("stored data is shorter than the original size")
                    elif e["method"] == 2:
                        np_, pbit = LH_PARAMS[b"-lh5-"]
                        data = lh_decode(raw, e["orig"], np_, pbit)
                    else:
                        raise RarError("method 1 (LZW) is not decoded")
                except (RarError, struct.error, IndexError) as ex:
                    ctx.add_other(name, "zoo-unread")
                    ctx.warn(f"{name}: not extracted: {ex}")
                    continue
                if crc16(data) != e["crc"]:
                    ctx.add_other(name, "zoo-bad-crc")
                    ctx.warn(f"{name}: CRC-16 mismatch: not extracted")
                    continue
                ctx.add_file(name, data)
            if skipped:
                ctx.warn(f"{skipped} deleted entries not extracted")
        ctx.meta["zoo_version"] = f"{m.info['major']}.{m.info['minor']}"


HANDLERS = [Zoo]
