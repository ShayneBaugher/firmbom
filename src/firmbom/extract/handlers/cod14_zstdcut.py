"""A zstd file that ends inside its first block: named as truncated instead of left as ``data``.

``cod_frames.Zstd`` opens a stream when its first block decodes (a stream reader yields nothing before a whole block is
in). A file that was cut inside that block has a valid zstd frame header and a valid first block header and then ends:
nothing can be decoded, and the round-1 probe returned nothing, so the file became unexplained ``data``. This handler
names it (leaf ``zstd-truncated``, warning with the frame's facts) and stores nothing, because no byte of output can be
proved without a whole block.

The probe is strict because the 4-byte magic is the only signature: the frame header (reserved bit clear, window within
the decoder's cap, dictionary id and content size fields in range) and the first block header (type not reserved, size
within the 128 KiB block limit) must be valid, and the file must end inside that block; a frame that holds one whole block or
more is the round-1 handler's. Not carved from inside other data.
Layout: RFC 8878 (https://www.rfc-editor.org/rfc/rfc8878) section 3.1.1. Checked on frames written by ``zstd`` 1.5.5
and cut at several offsets.
"""

from __future__ import annotations

import struct

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from .cod_frames import ZSTD_MAGIC, _first_real
from .compression import ZSTD_MAX_WINDOW

MIN_SIZE = 12  # magic + descriptor + (window) + first block header


class ZstdTruncated(Handler):
    name = "zstd-truncated"
    fmt = "zstd-truncated"
    priority = 59  # below the zstd handler (60): only the files it does not take
    magics = [(0, struct.pack("<I", ZSTD_MAGIC))]
    carvable = False

    def probe(self, f, offset, size):
        if size < MIN_SIZE or size > (1 << 30):
            return None
        fr = _first_real(f, offset, offset + size, ZSTD_MAGIC)
        if fr is None or fr.kind != "zstd" or fr.length is not None or fr.pos != offset:
            return None
        if fr.window > ZSTD_MAX_WINDOW:
            return None
        return self.match(offset, size, window=fr.window, content=fr.content, checksum=fr.checksum, dict_id=fr.dict_id)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        if read_at_head(src, offset) != struct.pack("<I", ZSTD_MAGIC):
            raise NotThisFormat("not a zstd frame")
        facts = [f"window {m.info['window']} bytes"]
        if m.info.get("content") is not None:
            facts.append(f"{m.info['content']} bytes of content stated")
        if m.info.get("dict_id"):
            facts.append(f"dictionary id {m.info['dict_id']}")
        ctx.warn(f"zstd stream is cut short inside its first block ({', '.join(facts)}); nothing can be decoded")
        ctx.add_other("zstd-stream", "zstd-truncated")
        ctx.consumed = length


def read_at_head(src, offset: int) -> bytes:
    with open(src, "rb") as f:
        return read_at(f, offset, 4)


HANDLERS = [ZstdTruncated]
