"""LZHAM files written by the reference ``lzhamtest`` tool (``LZH0``), https://github.com/richgel999/lzham_codec_devel.

Layout: ``LZH0``, one byte log2 of the dictionary size (15 to 29), the 8-byte little-endian original size, then the raw
LZHAM stream (``codecs/lzham.py``), which ends with its own Adler-32 of the output. A file opens when the stream decodes to
exactly the stated size and its Adler-32 agrees. The table update rate is not stored in the file; the default (8) is tried
first and, for outputs up to ``MAX_RETRY_OUT`` bytes, every other rate after it. A file that no rate decodes, one whose
output is larger than ``MAX_OUT`` (pure Python runs at about 1 to 3 MB/s), or one that uses a preset dictionary is named and
left closed with the reason. Streams inside other containers (zlib-style LZHAM streams, game archives) are reached through
``codecs.lzham`` by the formats that hold them.
"""

from __future__ import annotations

import struct
from pathlib import Path

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from ..codecs import CodecError, OutputLimit, lzham

MAGIC = b"LZH0"
HEADER = 13
MAX_OUT = 48 << 20
MAX_RETRY_OUT = 2 << 20
MAX_PACKED = 512 << 20


def _header(f, offset: int, size: int):
    hdr = read_at(f, offset, HEADER + 1)
    if len(hdr) < HEADER + 1 or hdr[:4] != MAGIC or not lzham.MIN_DICT <= hdr[4] <= lzham.MAX_DICT:
        return None
    osize = struct.unpack_from("<Q", hdr, 5)[0]
    kind = hdr[HEADER] >> 6
    if (osize == 0) != (kind == 3) or osize > 1 << 40:
        return None
    return hdr[4], osize


class Lzh0(Handler):
    name = "lzham-lzh0"
    fmt = "lzham"
    uses_source_name = True
    magics = [(0, MAGIC)]
    priority = 40
    # three whole files written by lzhamtest 1.1: one byte, 100000 zero bytes, 700 bytes of text (dictionary 16)
    fuzz_seeds = tuple(bytes.fromhex(h) for h in (
        (
            "4c5a4830140100000000000000800000000061c000620062"),
        (
            "4c5a483014a0860100000000005deeeb57c00fd66fdfdfd3efdfd06fdfdfcfdfdfd37fdfdfde6fdfdfd09e00003c0000e600"
            "0000eb0000000c40000000007d000000000010000000000000000050000000000000000000000000000000000b9000000000"
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000008c6300c086af00"
            "01"),
        (
            "4c5a483010bc020000000000005c3ef7f70200f674e55e02605a722a920a65e90282aa12624a1906a33a308b220500711276"
            "616ee96f656b6a00645600c4e0024b8e5b5309b0125e6c1526bc0c6d6d8eadccac6c8e13a10844b2a92a5480304273ee308b"
            "5c666958368d4fa1d56e015866735fe5ec7b14b45401c77ab62a31b29b1595ae32ae69150b022bc83a04004681031ac5b3d9"
            "6c3d9406336c504ab18b0aad80cc2c05a67fa94a2c0a3d040092a3b0c12b2cecc091533f46c2c409394404329f032d0f82f8"
            "3a904f0e095a1029944268200cb4cec4020743230880ab2c1d8480620f6fb0c03b1747862e8d847c7e232c86a855e4424151"
            "e701c338aea7f10c41569d15838476402863a403dff103fa9b48ffbe9b6c17c0f01d79f88418e7b0386c245dd8205ce22508"
            "8504b9c0f8592ac19ba4fc0403532e68fe060a308ca0b1a55a94ee94ac8d5f7475315c58030f8e702241eb31cdd54cf6a2cf"
            "a827c27d142e1aa147673f0388bf04bd0a028100c7cf47697a7e32bbbd40cad5cb6f3c9a03ec0e8d63118135033e7048891c"
            "e110e322d4e849b040736c0fe102afd27ce7c8307a815944ec461618effe8cb00112a8f0107861bed55000883e8f44377d6d"
            "1e007b8f8ebe603d40c010aee1ad")))

    def probe(self, f, offset, size):
        h = _header(f, offset, size)
        if h is None or size - offset < HEADER + 5:
            return None
        return self.match(offset, size - offset, unpacked_size=h[1], dict_log2=h[0])

    def extract(self, src: Path, offset: int, length: int | None, ctx: ExtractContext, m: Match) -> None:
        with open(src, "rb") as f:
            f.seek(0, 2)
            fsize = f.tell()
            end = fsize if length is None else min(fsize, offset + length)
            h = _header(f, offset, end)
            if h is None:
                raise NotThisFormat("no valid LZH0 header")
            dict_log2, osize = h
            if end - offset - HEADER > MAX_PACKED:
                raise NotThisFormat("LZH0 stream too large")
            body = read_at(f, offset + HEADER, end - offset - HEADER)
        room = ctx.budget.file_room()
        reason = None
        if osize > min(MAX_OUT, room[0]):
            reason = (f"output of {osize} bytes is over the {min(MAX_OUT, room[0])}-byte limit of the pure Python "
                      f"decoder (too large)")
        else:
            rates = [lzham.DEFAULT_RATE]
            if osize <= MAX_RETRY_OUT:
                rates += [r for r in range(1, 21) if r != lzham.DEFAULT_RATE]
            out = None
            for rate in rates:
                ctx.check()
                try:
                    out, used = lzham.decompress_ex(body, dict_log2, osize, rate)
                except OutputLimit:
                    continue
                except CodecError:
                    continue
                if len(out) == osize:
                    break
                out = None
            if out is None:
                reason = ("no table update rate decodes the stream to the stated size with a matching Adler-32 "
                          "(corrupt, truncated, or made with a preset dictionary)")
        if reason is not None:
            ctx.meta["lzham_unread"] = {"dict_log2": dict_log2, "unpacked_size": osize, "reason": reason}
            ctx.add_other("lzham-unread", "lzham-unread")
            ctx.warn(f"lzham: {reason}")
            ctx.consumed = HEADER + len(body)
            return
        ctx.consumed = HEADER + used
        ctx.meta["lzham"] = {"dict_log2": dict_log2, "table_update_rate": rate}
        name = (m.info.get("inner_name") or m.info.get("src_name") or "data").split("/")[-1]
        ctx.add_file(name + ".out" if not name.startswith("@0x") else "decompressed", out)


HANDLERS = [Lzh0]
