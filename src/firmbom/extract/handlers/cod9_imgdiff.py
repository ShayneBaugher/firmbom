"""imgdiff patches that need no old image: opened to the image they describe (round 9).

``cod4_imgdiff`` names every ``IMGDIFF2`` patch with what the old image must be. A patch whose chunks are all literal
(type 3), or whose patched chunks read no byte of a source (``src_len`` 0 and, for deflate chunks, an empty inflated
source) describes its new image on its own: ``codecs/imgdiff.apply`` rebuilds it (checked against the AOSP
``ApplyImagePatch``, see ``docs/lanes/codec9.md``). Any other patch is left to the older handler. Layout: see
``codecs/imgdiff.py``.
"""

from __future__ import annotations

from ..base import ExtractContext, Handler, Match, read_at
from ..codecs import CodecError, OutputLimit
from ..codecs import imgdiff

MAX_PATCH = 128 << 20
MAX_NEW = 256 << 20  # the largest image rebuilt from a patch that reads no old image


class Cod9Imgdiff(Handler):
    name = "imgdiff-standalone"
    fmt = "imgdiff"
    magics = [(0, imgdiff.MAGIC)]
    carvable = False
    priority = 56  # above cod4_imgdiff (55): it only answers for the patch that needs no base

    def probe(self, f, offset, size):
        n = size - offset
        if not 12 <= n <= MAX_PATCH:
            return None
        try:
            chunks = imgdiff.parse(read_at(f, offset, n))
        except CodecError:
            return None
        for c in chunks:
            if c.kind == imgdiff.GZIP or (c.kind != imgdiff.RAW and (c.src_len or c.expanded_len)):
                return None
        return self.match(offset, None, chunks=len(chunks))

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            patch = read_at(f, offset, min(length if length is not None else MAX_PATCH, MAX_PATCH))
        try:
            # the decoded blocks, the output and its bytes copy are alive together: stay well inside the worker's memory
            data = imgdiff.apply(patch, b"", min(ctx.budget.file_room()[0], MAX_NEW))
        except (CodecError, OutputLimit) as e:
            ctx.add_other("imgdiff-patch", "imgdiff")
            ctx.warn(f"imgdiff patch needs no old image but does not rebuild: {e}")
            return
        ctx.meta.update(imgdiff_chunks=m.info["chunks"])
        ctx.add_file("image.bin", data)
        ctx.warn(f"imgdiff patch of {m.info['chunks']} chunks that read no old image: rebuilt the {len(data)}-byte new image")


HANDLERS = [Cod9Imgdiff]
