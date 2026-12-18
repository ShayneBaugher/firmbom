"""bzip3 files (``.bz3``): opened up to a size the pure-Python decoder can finish, named beyond it.

Frame (https://github.com/kspalaiologos/bzip3/blob/master/doc/file_format.md): ``BZ3v1``, the maximum block size as u32
(65 KiB to 511 MiB), then blocks of ``u32 compressed size, u32 original size, data``. The codec is ``codecs/bzip3.py``
(an independent rewrite; each block's CRC-32C must match). The probe walks the whole chain of block headers, like the
round-3 named handler (``cod3_named.py``), and wins over it by priority. A stream whose original size passes
``MAX_TOTAL`` is still named (with its block list facts) but not decoded: the context-mixing coder in Python runs at
about 70 KB/s, so the limit keeps a scan inside its time allowance. A damaged or cut block ends the output: the blocks
before it are kept and the failure is reported.
"""

from __future__ import annotations

import struct
from pathlib import Path

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from ..codecs import CodecError, bzip3

MAGIC = b"BZ3v1"
MAX_TOTAL = 4 << 20  # original bytes the decoder will take on (about a minute)
MAX_WALK = 1 << 16


def _block_ok(f, pos: int, csize: int, osize: int, block: int) -> bool:
    """Plausibility of one block's own header: stored blocks are at most 64 bytes, others state sane stage sizes."""
    h = read_at(f, pos, min(csize, 17))
    if len(h) < 8:
        return False
    idx = struct.unpack_from("<i", h, 4)[0]
    if idx == -1:
        return csize - 8 == osize and osize <= 64
    if csize < 9:
        return False
    if len(h) < 9:
        return True  # the file ends inside the block's model byte: cannot tell
    model = h[8]
    if model & ~6:
        return False
    p, sizes = 9, []
    for bit in (2, 4):
        if model & bit:
            if len(h) < p + 4:
                return csize < p + 4  # cut by the end of the data: cannot tell
            sizes.append(struct.unpack_from("<i", h, p)[0])
            p += 4
    lim = bzip3.bound(osize)
    before = sizes[0] if sizes else osize
    return all(0 <= s <= lim for s in sizes) and 0 <= idx <= before and csize >= p


def walk(f, offset: int, size: int):
    """(block size, blocks, original total, end of the chain, complete) or None."""
    hdr = read_at(f, offset, 9)
    if len(hdr) < 9 or hdr[:5] != MAGIC:
        return None
    block = struct.unpack_from("<I", hdr, 5)[0]
    if not bzip3.MIN_BLOCK <= block <= bzip3.MAX_BLOCK:
        return None
    pos, blocks, total = offset + 9, 0, 0
    bound = bzip3.bound(block)
    while pos < size and blocks < MAX_WALK:
        h = read_at(f, pos, 8)
        if len(h) < 8:
            return None if blocks == 0 else (block, blocks, total, pos, False)
        csize, osize = struct.unpack_from("<II", h)
        if not 0 < osize <= block or not 8 <= csize <= bound or not _block_ok(f, pos + 8, csize, osize, block):
            return None
        if pos + 8 + csize > size:
            return block, blocks + 1, total + osize, size, False
        pos += 8 + csize
        blocks += 1
        total += osize
    return block, blocks, total, pos, True


class Bzip3Open(Handler):
    name = "bzip3-unpack"
    fmt = "bzip3"
    uses_source_name = True
    magics = [(0, MAGIC)]
    priority = 60

    def probe(self, f, offset, size):
        w = walk(f, offset, size)
        if w is None or w[1] == 0:
            return None
        block, blocks, total, end, complete = w
        return self.match(offset, end - offset if complete else None, block_size=block, blocks=blocks,
                          uncompressed_size=total, complete=complete)

    def extract(self, src: Path, offset: int, length: int | None, ctx: ExtractContext, m: Match) -> None:
        i = m.info
        ctx.meta.update(bzip3_block_size=i["block_size"], bzip3_blocks=i["blocks"],
                        bzip3_uncompressed_size=i["uncompressed_size"])
        facts = f"{i['blocks']} block{'s' * (i['blocks'] != 1)}, {i['uncompressed_size']} bytes uncompressed"
        if i["uncompressed_size"] > MAX_TOTAL:
            ctx.add_other("bzip3-stream", "bzip3")
            ctx.warn(f"bzip3 stream ({facts}) is larger than the {MAX_TOTAL >> 20} MiB the built-in decoder takes on; "
                     "the frame is checked, the content is not decoded")
            if length:
                ctx.consumed = length
            return
        with open(src, "rb") as f:
            f.seek(0, 2)
            end = f.tell() if length is None else min(f.tell(), offset + length)
            data = read_at(f, offset, end - offset)
        pos, out, err = 9, [], ""
        block = i["block_size"]
        while pos + 8 <= len(data):
            csize, osize = struct.unpack_from("<II", data, pos)
            if pos + 8 + csize > len(data):
                err = "the last block is cut short"
                break
            try:
                out.append(bzip3.decode_block(data[pos + 8:pos + 8 + csize], osize, block, ctx.check))
            except CodecError as e:
                err = f"block {len(out) + 1}: {e}"
                break
            pos += 8 + csize
        if not out:
            raise NotThisFormat(f"bzip3: {err or 'no block'}")
        name = (m.info.get("inner_name") or m.info.get("src_name") or "").split("/")[-1]
        if name.lower().endswith(".bz3") and len(name) > 4:
            name = name[:-4]
        elif name and not name.startswith("@0x"):
            name += ".out"
        else:
            name = "decompressed"
        ctx.add_file(name, b"".join(out))
        ctx.consumed = pos
        if err:
            ctx.warn(f"bzip3 stream ({facts}): {err}; the blocks before it are kept")
        elif not i["complete"]:
            ctx.warn(f"bzip3 stream ({facts}) is cut short")


HANDLERS = [Bzip3Open]
