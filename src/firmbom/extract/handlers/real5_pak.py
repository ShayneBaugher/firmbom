"""Chromium data packs (``.pak``): the resource bundles of Chromium, Chromium Embedded Framework, Electron and
QtWebEngine (``qtwebengine_resources.pak``, ``resources.pak``, ``chrome_100_percent.pak``), found in Android Automotive,
Chrome OS and Qt-based head units.

Layout (Chromium ``ui/base/resource/data_pack.cc`` and the reader/writer in ``tools/grit/grit/format/data_pack.py``,
https://chromium.googlesource.com/chromium/src/+/main/tools/grit/grit/format/data_pack.py), all little-endian:

    version 4: u32 4, u32 resource_count, u8 encoding                                    (9 bytes)
    version 5: u32 5, u8 encoding, 3 zero bytes, u16 resource_count, u16 alias_count     (12 bytes)
    then (resource_count + 1) entries {u16 id, u32 offset}, the last a sentinel whose offset is the end of the data,
    then (version 5) alias_count entries {u16 id, u16 index of the resource it repeats}, then the data.

A resource is the bytes from its offset to the next entry's offset. Entries are in ascending id order and the first
offset is the end of the tables. The encoding byte (0 binary, 1 UTF-8, 2 UTF-16) describes text resources only.
A resource may be stored compressed: gzip (``1f 8b``) is kept as a ``.gz`` member, which the engine opens, and Brotli
(Chromium's marker ``1e 9b`` and a 6-byte little-endian decoded size, then one Brotli stream) is decoded when the
``brotli`` module is installed and the result has exactly the declared size; otherwise the stored bytes are kept as
``<id>.br`` with a warning. Aliases are emitted as links to the member they repeat.

Checked against the grit reader on the paks of a public Chrome OS recovery image (see ``docs/lanes/real5.md``).
"""

from __future__ import annotations

import struct

from ..base import ExtractContext, Handler, NotThisFormat, read_at

V4_HEADER = 9
V5_HEADER = 12
ENTRY = 6
MAX_RESOURCES = 1 << 16  # ids are u16
BROTLI_MARK = b"\x1e\x9b"
BROTLI_HEADER = 8
MAX_DECODED = 1 << 26
SNIFF = ((b"\x89PNG\r\n\x1a\n", ".png"), (b"GIF8", ".gif"), (b"\xff\xd8\xff", ".jpg"), (b"wOF2", ".woff2"),
         (b"wOFF", ".woff"), (b"<!doctype html", ".html"), (b"<!DOCTYPE html", ".html"), (b"<html", ".html"),
         (b"<svg", ".svg"), (b"<?xml", ".xml"), (b"\x00asm", ".wasm"))


def _header(head: bytes):
    """(version, encoding, resource_count, alias_count, header size) of a data pack header, or None."""
    if len(head) < V4_HEADER:
        return None
    version = struct.unpack_from("<I", head, 0)[0]
    if version == 4:
        count, enc = struct.unpack_from("<IB", head, 4)
        return 4, enc, count, 0, V4_HEADER
    if version == 5 and len(head) >= V5_HEADER and head[5:8] == b"\x00\x00\x00":
        enc, count, aliases = struct.unpack_from("<BxxxHH", head, 4)
        return 5, enc, count, aliases, V5_HEADER
    return None


def _parse(f, offset: int, end: int):
    """(header, [(id, start, stop)], [(alias id, entry index)], data end) of a well-formed pack, or None."""
    h = _header(read_at(f, offset, V5_HEADER))
    if h is None:
        return None
    version, enc, count, nalias, hsize = h
    if enc > 2 or not 1 <= count < MAX_RESOURCES:
        return None
    table_len = (count + 1) * ENTRY
    first_data = hsize + table_len + nalias * 4
    if offset + first_data > end:
        return None
    raw = read_at(f, offset + hsize, table_len + nalias * 4)
    if len(raw) < table_len + nalias * 4:
        return None
    ent = [struct.unpack_from("<HI", raw, i * ENTRY) for i in range(count + 1)]
    if ent[0][1] != first_data or ent[-1][1] > end - offset or ent[-1][1] < first_data:
        return None
    ids = [e[0] for e in ent[:-1]]
    if any(b <= a for a, b in zip(ids, ids[1:])):
        return None
    if any(b[1] < a[1] for a, b in zip(ent, ent[1:])):
        return None
    aliases = [struct.unpack_from("<HH", raw, table_len + i * 4) for i in range(nalias)]
    if any(idx >= count or rid in ids for rid, idx in aliases):
        return None
    res = [(ent[i][0], ent[i][1], ent[i + 1][1]) for i in range(count)]
    return h, res, aliases, ent[-1][1]


def _unbrotli(data: bytes, want: int) -> bytes | None:
    """The Brotli stream decoded, only when it ends cleanly at exactly ``want`` bytes."""
    try:
        import brotli  # type: ignore[import-not-found]
    except ImportError:
        return None
    d = brotli.Decompressor()
    out = bytearray()
    try:
        out += d.process(data, output_buffer_limit=1 << 20)
        idle = 0
        while not d.is_finished():
            if len(out) > want or idle > 8:
                return None
            more = d.process(b"", output_buffer_limit=1 << 20)  # the limit holds output back: ask until it is done
            idle = 0 if more else idle + 1
            if not more and d.can_accept_more_data():
                return None  # it wants input the resource does not have
            out += more
    except brotli.error:
        return None
    if not d.is_finished() or len(out) != want:
        return None
    return bytes(out)


def _suffix(data: bytes) -> str:
    head = data[:16].lstrip() if data[:1] in b" \t\r\n" else data[:16]
    for magic, ext in SNIFF:
        if head.startswith(magic):
            return ext
    return ""


class ChromiumPak(Handler):
    name = "chromium-pak"
    fmt = "chromium-pak"
    magics = [(0, b"\x05\x00\x00\x00"), (0, b"\x04\x00\x00\x00")]
    priority = 30
    isolate = True  # the optional brotli decoder is a native module
    carvable = False  # a four-byte magic: recognised at the start of a file only

    def probe(self, f, offset, size):
        if offset != 0:
            return None
        got = _parse(f, 0, size)
        if got is None:
            return None
        h, res, aliases, data_end = got
        return self.match(0, data_end, version=h[0], resources=len(res), aliases=len(aliases))

    def extract(self, src, offset, length, ctx: ExtractContext, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            end = f.tell() if length is None else min(f.tell(), offset + length)
            got = _parse(f, offset, end)
            if got is None:
                raise NotThisFormat("not a Chromium data pack")
            h, res, aliases, data_end = got
            ctx.meta.update(version=h[0], encoding=("binary", "utf-8", "utf-16")[h[1]], resources=len(res),
                            aliases=len(aliases))
            names: dict[int, str] = {}
            warned = False
            for rid, start, stop in res:
                ctx.check()
                data = read_at(f, offset + start, stop - start)
                if len(data) != stop - start:
                    raise NotThisFormat("data pack is truncated")
                name = str(rid)
                if data[:2] == b"\x1f\x8b":
                    name += ".gz"
                elif data[:2] == BROTLI_MARK and len(data) > BROTLI_HEADER:
                    want = int.from_bytes(data[2:BROTLI_HEADER], "little")
                    dec = _unbrotli(data[BROTLI_HEADER:], want) if want <= MAX_DECODED else None
                    if dec is not None:
                        data = dec
                        name += _suffix(data)
                    else:
                        name += ".br"
                        if not warned:
                            ctx.warn("chromium-pak: a Brotli resource could not be decoded (module missing or the "
                                     "stream disagrees with its size); kept as .br")
                            warned = True
                else:
                    name += _suffix(data)
                names[rid] = name
                ctx.add_file(name, data)
            by_index = {i: res[i][0] for i in range(len(res))}
            for rid, idx in aliases:
                ctx.add_symlink(f"alias-{rid}", names[by_index[idx]])
            ctx.consumed = data_end


HANDLERS = [ChromiumPak]
