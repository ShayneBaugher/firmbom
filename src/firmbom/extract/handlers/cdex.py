"""Compact DEX (``cdex001``): the file ART's ``dex2oat`` writes into ``.vdex`` / ``.odex`` / ``.oat`` (Android 9+).

A compact dex has the plain dex id tables (string, type, proto, field, method, class_def) behind a 0x88-byte
header, but its string data lives in a *data section* that the dex files of one vdex share: ``data_off`` (header
offset 108, relative to the file's own start, and usually past the end of the file) locates it and every
``string_data_off`` is relative to it. Cut out on its own, a compact file therefore has no strings.

This handler reads the data section from the source next to the file and writes one plain dex with the string pool,
type ids and class_defs of the compact file (``analyze.dex.compact_to_plain``). The Java-package detector reads
that like any ``classes.dex``. Method bodies (compact code items) and the 2-byte debug-info offsets table are not
decoded: they hold no names. A compact file whose data section is not in the source (a lone cdex cut out of a
vdex) is reported as unread, with the reason, as before.
"""

from __future__ import annotations

import re
import struct

from ...analyze import dex as dexlib
from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at

HEADER = dexlib.HEADER
ENDIAN = dexlib.ENDIAN
MAX_CDEX = 256 << 20
MAX_DATA = dexlib.MAX_DATA
MAX_FILES = 256
_VERSION = re.compile(rb"cdex(\d{3})\x00")


def _header(f, offset: int, size: int):
    """(version, file_size, data_off, data_size) of a compact dex header that validates at ``offset``, else None."""
    hdr = read_at(f, offset, HEADER)
    if len(hdr) < HEADER:
        return None
    v = _VERSION.match(hdr)
    if v is None:
        return None
    file_size, header_size, endian = struct.unpack_from("<III", hdr, 32)
    if endian != ENDIAN or header_size < HEADER or not header_size < file_size <= min(MAX_CDEX, size - offset):
        return None
    data_size, data_off = struct.unpack_from("<II", hdr, 104)
    return v.group(1).decode(), file_size, data_off, data_size


class Cdex(Handler):
    name = "cdex"
    fmt = "cdex"
    magics = [(0, b"cdex")]
    is_filesystem = False
    priority = 40

    def probe(self, f, offset, size):
        h = _header(f, offset, size)
        if h is None:
            return None
        version, file_size, data_off, data_size = h
        length = file_size
        if data_off >= file_size and data_off < size - offset:
            # the data section of a vdex follows its last dex file: the format spans up to its end, so that one
            # match covers every compact dex that shares it
            length = min(data_off + min(data_size, MAX_DATA), size - offset)
        return self.match(offset, length, version=version, file_size=file_size)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        info = m.info
        if not info.get("version"):
            raise NotThisFormat("no compact dex header to report")
        with open(src, "rb") as f:
            f.seek(0, 2)
            total = f.tell()
            first = _header(f, offset, total)
            if first is None:
                raise NotThisFormat("not a compact dex header")
            data_begin = offset + first[2]
            end = offset if length is None else offset + length
            pos = offset
            n_done = 0
            while pos is not None and n_done < MAX_FILES:
                h = _header(f, pos, total)
                if h is None or pos + h[2] != data_begin:  # another dex file shares the same data section
                    break
                version, size, data_off, data_size = h
                buf = read_at(f, pos, size)
                if len(buf) < size:
                    break
                if pos == offset and data_off < size:  # a standalone file: its data section is its own tail
                    data = buf[data_off:data_off + min(data_size, MAX_DATA)]
                else:
                    data = read_at(f, pos + data_off, min(data_size, MAX_DATA, max(0, total - pos - data_off)))
                plain = dexlib.compact_to_plain(buf, data) if data else None
                if plain is None:
                    ctx.meta.setdefault("cdex_unread", []).append({"version": version, "size": size})
                    ctx.add_other(f"cdex-unread-{pos:x}", "cdex-unread")
                    ctx.warn(f"compact dex {version} ({size} bytes) is not decoded: its data section (data_off "
                             f"{data_off}, {data_size} bytes) is not in the file, so its classes are not listed and "
                             "the libraries compiled into it are not reported")
                else:
                    ctx.meta.setdefault("cdex", []).append({"version": version, "size": size,
                                                            "data_size": len(data)})
                    ctx.add_file(f"cdex_{pos:x}.dex", plain)
                n_done += 1
                if data_off < size:
                    break
                # the next compact dex of the vdex follows, 4-byte aligned
                nxt = (pos + size + 3) & ~3
                head = read_at(f, nxt, 4)
                pos = nxt if head == b"cdex" and nxt < data_begin and nxt < end else None
        ctx.consumed = length if length is not None else first[1]


HANDLERS = [Cdex]
