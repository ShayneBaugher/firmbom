"""zisofs (``mkzftree`` output, the content of a ``ZF`` Rock Ridge file on an ISO 9660 volume): a file cut into blocks, each
compressed with zlib on its own.

Layout (the zisofs specification, https://web.archive.org/web/2012/http://www.kernel.org/pub/linux/utils/fs/zisofs/zisofs.txt
and the Linux kernel's ``fs/isofs/compress.c``): a 16-byte header (the 8-byte magic ``37 E4 53 96 C9 DB D6 07``, the
uncompressed size as u32, the header size in 4-byte words (always 4), log2 of the block size (15, 16 or 17), two zero
bytes), then ``ceil(size / block) + 1`` u32 little-endian absolute offsets of the blocks, then the blocks. A block whose
two offsets are equal is a block of zeros that the writer did not store; every other block is a zlib stream that
inflates to exactly one block (the last one to the remainder).

The probe checks the header, that the table starts right after the header and rises monotonically within the file, and
inflates the first stored block to its exact length. The extractor inflates every block to its exact length; a block
that does not, ends the output at the last whole block, with a warning. The length of the format is the last offset.
"""

from __future__ import annotations

import io
import struct
import zlib

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from .cod_stream import GenReader
from .compression import _out_name

MAGIC = bytes.fromhex("37e45396c9dbd607")
HEADER = 16
MAX_BLOCKS = 1 << 20  # 4 GiB of 4 KiB blocks: the largest table the probe reads (the u32 size caps real files)


def _header(f, offset: int, size: int):
    """(uncompressed size, block size, block offsets) or None."""
    hdr = read_at(f, offset, HEADER)
    if len(hdr) < HEADER or hdr[:8] != MAGIC:
        return None
    usize, hwords, log, pad = struct.unpack_from("<IBBH", hdr, 8)
    if hwords != 4 or not 15 <= log <= 17 or pad != 0:
        return None
    bs = 1 << log
    n = (usize + bs - 1) >> log
    if n > MAX_BLOCKS or HEADER + 4 * (n + 1) > size:
        return None
    raw = read_at(f, offset + HEADER, 4 * (n + 1))
    if len(raw) != 4 * (n + 1):
        return None
    ptr = struct.unpack(f"<{n + 1}I", raw)
    if ptr[0] != HEADER + 4 * (n + 1) or ptr[-1] > size:
        return None
    if any(ptr[i] > ptr[i + 1] for i in range(n)):
        return None
    return usize, bs, ptr


def _inflate_block(raw: bytes, want: int) -> bytes | None:
    d = zlib.decompressobj()
    try:
        out = d.decompress(raw, want + 1)
    except zlib.error:
        return None
    return out if d.eof and len(out) == want else None


class Cod3Zisofs(Handler):
    uses_source_name = True
    name = "zisofs"
    magics = [(0, MAGIC)]
    priority = 60

    def probe(self, f, offset, size):
        h = _header(f, offset, size - offset)
        if h is None:
            return None
        usize, bs, ptr = h
        if usize:
            want = min(bs, usize)
            if ptr[1] != ptr[0]:  # the first block is stored: it must inflate to exactly its length
                raw = read_at(f, offset + ptr[0], ptr[1] - ptr[0])
                if _inflate_block(raw, want) is None:
                    return None
        elif ptr[-1] != ptr[0]:
            return None
        return self.match(offset, ptr[-1], uncompressed_size=usize, block_size=bs)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        state = {"blocks": 0, "bad": ""}
        with open(src, "rb") as f:
            h = _header(f, offset, (length if length is not None else 1 << 62))
            if h is None:
                raise NotThisFormat("zisofs header or block table invalid")
            usize, bs, ptr = h
            n = len(ptr) - 1

            def pieces():
                for i in range(n):
                    want = min(bs, usize - i * bs)
                    if ptr[i] == ptr[i + 1]:
                        yield bytes(want)
                    else:
                        out = _inflate_block(read_at(f, offset + ptr[i], ptr[i + 1] - ptr[i]), want)
                        if out is None:
                            state["bad"] = f"block {i} does not inflate to its {want} bytes"
                            return
                        yield out
                    state["blocks"] = i + 1

            ctx.add_file(_out_name(m, (".zf", ".zisofs")), io.BufferedReader(GenReader(pieces()), 1 << 20))
        if state["bad"]:
            ctx.warn(f"zisofs damaged: {state['bad']}; {state['blocks']} of {n} blocks kept")
        ctx.consumed = ptr[-1]


HANDLERS = [Cod3Zisofs]
