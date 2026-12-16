"""Compression formats recognised and named, not decoded (round 3): bzip3.

* **bzip3** (``.bz3``): the frame is public (https://github.com/kspalaiologos/bzip3/blob/master/doc/file_format.md): the
  marker ``BZ3v1``, the maximum block size as u32 (65 KiB to 511 MiB), then blocks, each ``u32 compressed size, u32
  original size, data``. The probe walks the whole chain of block headers (every original size within the maximum block
  size, every compressed size within the codec's bound and the chain ending exactly at the end of the data, or at a cut
  inside the last block, which is reported). The blocks themselves hold a Burrows-Wheeler transform fed through a
  context-mixing arithmetic coder, with optional LZP and run-length stages: the only implementation is the LGPL-3.0 C
  library, whose coder is defined by its source, not by a written specification; no independent decoder is written
  here, so the content is not opened. Verified on streams written by bzip3 1.4.0 (block sizes 1 and 2 MiB, one or
  several blocks, empty input, a block under 64 bytes).
"""

from __future__ import annotations

import struct

from ..base import Handler, read_at

MAGIC = b"BZ3v1"
MIN_BLOCK = 65 << 10
MAX_BLOCK = 511 << 20
MAX_WALK = 1 << 16  # block headers inspected by the probe (a 64 KiB-block stream of 4 GiB)


def _bound(block: int) -> int:
    """The largest compressed block (libbz3's ``bz3_bound``): the block size plus its worst-case expansion."""
    return block + block // 50 + 32


def walk(f, offset: int, size: int):
    """(block size, blocks, original total, compressed end, complete) of the stream at ``offset`` or None."""
    hdr = read_at(f, offset, 9)
    if len(hdr) < 9 or hdr[:5] != MAGIC:
        return None
    block = struct.unpack_from("<I", hdr, 5)[0]
    if not MIN_BLOCK <= block <= MAX_BLOCK:
        return None
    pos, blocks, total = offset + 9, 0, 0
    bound = _bound(block)
    while pos < size and blocks < MAX_WALK:
        h = read_at(f, pos, 8)
        if len(h) < 8:
            return None if blocks == 0 else (block, blocks, total, pos, False)
        csize, osize = struct.unpack_from("<II", h)
        if not 0 < osize <= block or not 8 <= csize <= bound:
            return None
        if pos + 8 + csize > size:
            return block, blocks + 1, total + osize, size, False
        pos += 8 + csize
        blocks += 1
        total += osize
    return block, blocks, total, pos, pos <= size


class Bzip3(Handler):
    name = "bzip3"
    magics = [(0, MAGIC)]
    priority = 55

    def probe(self, f, offset, size):
        w = walk(f, offset, size)
        if w is None:
            return None
        block, blocks, total, end, complete = w
        return self.match(offset, end - offset if complete else None, block_size=block, blocks=blocks,
                          uncompressed_size=total, complete=complete)

    def extract(self, src, offset, length, ctx, m):
        i = m.info
        ctx.add_other("bzip3-stream", "bzip3")
        ctx.meta.update(bzip3_block_size=i["block_size"], bzip3_blocks=i["blocks"],
                        bzip3_uncompressed_size=i["uncompressed_size"])
        ctx.warn(f"bzip3 stream ({i['blocks']} block{'s' * (i['blocks'] != 1)}, {i['uncompressed_size']} bytes uncompressed, "
                 f"block size {i['block_size']}): the frame is checked, the Burrows-Wheeler + context-mixing blocks "
                 "are not decoded (no independent decoder)" + ("" if i["complete"] else "; the stream is cut short"))
        if length:
            ctx.consumed = length


HANDLERS = [Bzip3]
