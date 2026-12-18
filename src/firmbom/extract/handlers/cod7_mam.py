"""Windows ``MAM`` compressed files: Prefetch (``.pf``) and SuperFetch/SysMain databases (Windows 8.1 and later).

Layout: ``MAM``, a format byte, the 32-bit little-endian uncompressed size, then (format ``0x84`` only) four more bytes whose
meaning is not documented (the one sample has a value that reads as a Unix time; it is reported as ``extra``), then an
Xpress-Huffman stream (``codecs/msxca.py``, MS-XCA 2.2). Format ``0x04`` is the common one (Prefetch); ``0x84`` was seen
in a SuperFetch database. Written from the layout described by the libscca and libfwnt documentation
(https://github.com/libyal/libscca) and checked on two Windows-written files from the MIT-licensed SysMainView
sample set (https://github.com/MathildeVenault/SysMainView): a 61,166-byte Prefetch file and a 592,924-byte database of
ten blocks, which decodes to its stated size and uses every input byte.

The probe checks the first block's code-length table (``msxca.check_huffman_header``: a complete prefix code) before
claiming, so a stray ``MAM\\x04`` inside other binaries (Raspberry Pi ``start*.elf``) is not taken.

A file opens when the decoded size equals the stated one (multi-block streams must also use all of the input). The older
``MAM\\x03`` format (plain Xpress, Windows 8) has no sample here and is not recognised.
"""

from __future__ import annotations

import struct
from pathlib import Path

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from ..codecs import CodecError, msxca
MAX_OUT = 256 << 20
MAX_IN = 256 << 20
HEADERS = {0x04: 8, 0x84: 12}


def _header(f, offset: int, size: int):
    h = read_at(f, offset, 12)
    if len(h) < 8 or h[:3] != b"MAM" or h[3] not in HEADERS:
        return None
    hl = HEADERS[h[3]]
    out = struct.unpack_from("<I", h, 4)[0]
    if len(h) < hl or not 1 <= out <= MAX_OUT or size - offset < hl + 260:
        return None
    return hl, out, (struct.unpack_from("<I", h, 8)[0] if hl == 12 else None)


class Mam(Handler):
    name = "windows-mam"
    fmt = "mam"
    uses_source_name = True
    magics = [(0, b"MAM\x04"), (0, b"MAM\x84")]
    priority = 40

    def probe(self, f, offset, size):
        h = _header(f, offset, size)
        if h is None:
            return None
        try:
            msxca.check_huffman_header(read_at(f, offset + h[0], 256))
        except CodecError:
            return None
        return self.match(offset, size - offset, unpacked_size=h[1])

    def extract(self, src: Path, offset: int, length: int | None, ctx: ExtractContext, m: Match) -> None:
        with open(src, "rb") as f:
            f.seek(0, 2)
            fsize = f.tell()
            end = fsize if length is None else min(fsize, offset + length)
            h = _header(f, offset, end)
            if h is None:
                raise NotThisFormat("no valid MAM header")
            hl, osize, extra = h
            if osize > ctx.budget.file_room()[0]:
                raise ctx.budget.overrun(*ctx.budget.file_room()[1:])
            if end - offset > MAX_IN:
                raise NotThisFormat("MAM stream too large")
            body = read_at(f, offset + hl, end - offset - hl)
        ctx.check()
        try:
            out = msxca.xpress_huffman(body, osize, ctx.check)
        except CodecError as e:
            raise NotThisFormat(f"mam: {e}") from e
        ctx.consumed = hl + len(body)
        info = {"format_byte": 0x84 if hl == 12 else 0x04, "unpacked_size": osize}
        if extra is not None:
            info["extra"] = extra
        ctx.meta["mam"] = info
        name = (m.info.get("inner_name") or m.info.get("src_name") or "data").split("/")[-1]
        ctx.add_file(name + ".out" if not name.startswith("@0x") else "decompressed", out)


HANDLERS = [Mam]
