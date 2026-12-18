"""Microsoft SZDD compressed files (``COMPRESS.EXE``; ``.ex_``, ``.dl_``, ``.in_`` in DOS/Windows installers).

Layout and codec: ``codecs/szdd.py`` (libmspack and ``mscompress`` documentation). Header: ``SZDD`` 88 F0 27 33, mode
``A``, the file name's dropped last character, the 32-bit little-endian size. A file opens when the LZSS stream decodes to
exactly the stated size and uses every input byte. The older ``SZ`` (QBasic) and ``KWAJ`` variants are not handled.
"""

from __future__ import annotations

import struct
from pathlib import Path

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from ..codecs import CodecError, szdd

MAGIC = b"SZDD\x88\xf0\x27\x33"
HEADER = 14
MAX_OUT = 64 << 20
MAX_IN = 64 << 20


def _header(f, offset: int, size: int):
    h = read_at(f, offset, HEADER)
    if len(h) < HEADER or h[:8] != MAGIC or h[8] != 0x41:
        return None
    out = struct.unpack_from("<I", h, 10)[0]
    if not 1 <= out <= MAX_OUT or size - offset < HEADER + 1:
        return None
    # the smallest stream is one flag byte per 8 literals; a match covers at most 18 bytes for 2 bytes
    if out > (size - offset - HEADER) * 9:
        return None
    return h[9], out


class Szdd(Handler):
    name = "szdd"
    fmt = "szdd"
    uses_source_name = True
    magics = [(0, MAGIC)]
    priority = 40

    def probe(self, f, offset, size):
        h = _header(f, offset, size)
        if h is None:
            return None
        return self.match(offset, size - offset, unpacked_size=h[1])

    def extract(self, src: Path, offset: int, length: int | None, ctx: ExtractContext, m: Match) -> None:
        with open(src, "rb") as f:
            f.seek(0, 2)
            fsize = f.tell()
            end = fsize if length is None else min(fsize, offset + length)
            h = _header(f, offset, end)
            if h is None:
                raise NotThisFormat("no valid SZDD header")
            last, osize = h
            if osize > ctx.budget.file_room()[0]:
                raise ctx.budget.overrun(*ctx.budget.file_room()[1:])
            if end - offset > MAX_IN:
                raise NotThisFormat("SZDD stream too large")
            body = read_at(f, offset + HEADER, end - offset - HEADER)
        ctx.check()
        try:
            out, used = szdd.decompress(body, osize, progress=ctx.check)
        except CodecError as e:
            raise NotThisFormat(f"szdd: {e}") from e
        if used != len(body):
            raise NotThisFormat(f"szdd: {len(body) - used} input bytes left after the stated size")
        ctx.consumed = HEADER + used
        ctx.meta["szdd"] = {"unpacked_size": osize, "dropped_char": chr(last) if last else None}
        name = (m.info.get("inner_name") or m.info.get("src_name") or "").split("/")[-1]
        if not name or name.startswith("@0x"):
            ctx.add_file("decompressed", out)
            return
        if name.endswith("_") and 32 < last < 127:
            ctx.add_file(name[:-1] + chr(last), out)  # EXPAND.EXE restores the dropped character
        else:
            ctx.add_file(name + ".out", out)


HANDLERS = [Szdd]
