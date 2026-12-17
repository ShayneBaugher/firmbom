"""aPLib packed file with the ``AP32`` header (aPLib's "safe" packing, ``aP_pack`` + header; Jorgen Ibsen,
http://ibsensoftware.com/products_aPLib.html, and the ``apultra`` source, https://github.com/emmanuel-marty/apultra).

Layout (little endian): ``AP32``, header size (24), packed size, CRC-32 of the packed data, original size, CRC-32 of the
original data, then the raw aPLib stream (``codecs/aplib.py``), which ends with its own end code, a zero byte.

A file is accepted when the stream decodes to exactly the stated original size and uses exactly the stated packed size.
The two CRC-32 values (zlib polynomial) are compared too; aPLib's own CRC routine is not documented in what we could
read, so a difference is reported as a warning and does not drop the output. Raw aPLib streams (no header) have no
signature and are only reachable from formats that name the codec.
"""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from ..codecs import CodecError, aplib

MAGIC = b"AP32"
HEADER = 24
MAX_PACKED = 256 << 20


def _header(f, offset: int, size: int):
    hdr = read_at(f, offset, HEADER)
    if len(hdr) < HEADER or hdr[:4] != MAGIC:
        return None
    _tag, hsize, psize, pcrc, osize, ocrc = struct.unpack("<6I", hdr)
    if hsize != HEADER or not 2 <= psize <= MAX_PACKED or osize < 1 or offset + HEADER + psize > size:
        return None
    if read_at(f, offset + HEADER + psize - 1, 1) != b"\x00":  # the end code's byte is the last byte of the stream
        return None
    return psize, pcrc, osize, ocrc


class Ap32(Handler):
    name = "aplib-ap32"
    fmt = "aplib"
    uses_source_name = True
    magics = [(0, MAGIC)]
    priority = 40
    # three whole files (apultra streams of 2, 5200 and 7700 bytes of input) for ``bench fuzz``
    fuzz_seeds = tuple(bytes.fromhex(h) for h in (
        "415033321800000004000000e306748802000000074c693041604200",
        "415033321800000015000000ee9e8e86501400002fdd3cf86100626364656667680e0a89b018080d757556c000",
        "415033321800000014000000e95f4ed1141e0000c112620d00a501fd576178797a4b03bbef29ff01775b0000"))

    def probe(self, f, offset, size):
        h = _header(f, offset, size)
        if h is None:
            return None
        return self.match(offset, HEADER + h[0], unpacked_size=h[2])

    def extract(self, src: Path, offset: int, length: int | None, ctx: ExtractContext, m: Match) -> None:
        with open(src, "rb") as f:
            f.seek(0, 2)
            fsize = f.tell()
            end = fsize if length is None else min(fsize, offset + length)
            h = _header(f, offset, end)
            if h is None:
                raise NotThisFormat("no valid AP32 header")
            psize, pcrc, osize, ocrc = h
            if osize > ctx.budget.file_room()[0]:
                raise ctx.budget.overrun(*ctx.budget.file_room()[1:])
            packed = read_at(f, offset + HEADER, psize)
        try:
            out, used = aplib.decompress_ex(packed, osize)
        except CodecError as e:
            raise NotThisFormat(f"aplib: {e}") from e
        if used != psize or len(out) != osize:
            raise NotThisFormat(f"aplib: stream is {used} bytes and {len(out)} decoded, header says {psize} and {osize}")
        ctx.consumed = HEADER + psize
        if zlib.crc32(packed) != pcrc or zlib.crc32(out) != ocrc:
            ctx.warn("aplib: the stored CRC-32 values differ from the zlib CRC-32 of the data "
                     "(aPLib's CRC variant is not verified; the sizes and the end code agree)")
        name = (m.info.get("inner_name") or m.info.get("src_name") or "data").split("/")[-1]
        ctx.add_file(name + ".out" if not name.startswith("@0x") else "decompressed", out)


HANDLERS = [Ap32]
