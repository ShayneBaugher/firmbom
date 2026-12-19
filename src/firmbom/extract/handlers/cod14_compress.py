"""The empty Unix ``compress`` (.Z) file: only the 3-byte header.

``compress`` writes just ``1f 9d`` and the flags byte for an empty input (``uncompress`` and ``gzip -d`` give an empty
file). The round-1 handler (``compress_extra.py``) wants two bytes of codes, so the file fell through to the text
fallback and no member was recorded. This handler takes exactly that case and stores the empty member; every other ``.Z`` file
is left to ``UnixCompress``.

Checked on ncompress 4.2 output (``compress -f`` of an empty file). ``compress -b 9`` is not handled on purpose: ncompress
4.2 writes a stream that its own ``uncompress`` and ``gzip -d`` reject ("corrupt input" after 316 bytes of output), so the
round-1 decoder's refusal agrees with the producer's readers.
"""

from __future__ import annotations

from ..base import ExtractContext, Match, NotThisFormat, read_at
from .compress_extra import UnixCompress
from .compression import _out_name


class EmptyCompress(UnixCompress):
    name = "compress-empty"
    priority = 59  # above the round-1 handler (58)

    def probe(self, f, offset, size):
        hdr = read_at(f, offset, 3)
        if size != 3 or len(hdr) < 3 or hdr[2] & 0x60 or not 9 <= (hdr[2] & 0x1F) <= 16:
            return None
        return self.match(offset, 3)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            hdr = read_at(f, offset, 3)
        if hdr[:2] != b"\x1f\x9d" or len(hdr) < 3:
            raise NotThisFormat("not a .Z stream")
        ctx.add_file(_out_name(m, (".taz", ".z")), b"")
        ctx.consumed = 3


HANDLERS = [EmptyCompress]
