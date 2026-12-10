"""Raw NAND dumps with the spare (out-of-band) area stored after every page.

A chip-off or programmer dump interleaves each page with its OOB bytes (ECC and bad-block markers): 512+16,
2048+64, 2048+128, 4096+128, 4096+224. Filesystem parsers read the pages as if they were contiguous, so UBI and
JFFS2 behind such a dump fail. This handler recognises a UBI image whose erase blocks start every
``pages_per_block * (page + oob)`` bytes and not every ``pages_per_block * page``, and emits the data pages alone
(``nand-data.ubi``), which the engine then identifies as UBI.

Only UBI is recognised (its ``UBI#`` erase counter header sits at the start of every block, which gives a
periodic structure to test); other contents keep their handler."""

from __future__ import annotations

from ..base import ExtractContext, Handler, NotThisFormat, read_at

LAYOUTS = ((512, 16), (2048, 64), (2048, 128), (4096, 128), (4096, 224), (8192, 448))
PAGES_PER_BLOCK = (32, 64, 128, 256, 512)
UBI_MAGIC = b"UBI#"
UBI_VID_MAGIC = b"UBI!"


def detect_layout(f, offset: int, size: int):
    """(page, oob, pages_per_block) when the dump at ``offset`` is UBI with an OOB area after each page."""
    if read_at(f, offset, 4) != UBI_MAGIC:
        return None
    for page, oob in LAYOUTS:
        stride = page + oob
        if (size - offset) % stride or size - offset < stride * 64:
            continue
        for ppb in PAGES_PER_BLOCK:
            block = ppb * stride
            if offset + 2 * block + 4 > size:
                continue
            if (read_at(f, offset + block, 4) == UBI_MAGIC and read_at(f, offset + 2 * block, 4) == UBI_MAGIC
                    and read_at(f, offset + ppb * page, 4) != UBI_MAGIC
                    # the volume ID header ("UBI!") follows in the next page, or at 512 on sub-page NAND: this is
                    # what tells 2048+64 from 512+16 (both divide the dump into the same blocks)
                    and any(read_at(f, offset + k * block + off, 4) == UBI_VID_MAGIC
                            for k in (0, 1) for off in (stride, 512) if off < block)):
                return page, oob, ppb
    return None


class NandOob(Handler):
    name = "nand-oob"
    magics = [(0, UBI_MAGIC)]
    carvable = False  # a whole-dump property: recognised at offset 0 only
    priority = 70  # above the plain UBI handler, which this layout would otherwise fail in

    def probe(self, f, offset, size):
        lay = detect_layout(f, offset, size)
        if lay is None:
            return None
        return self.match(offset, size - offset, page=lay[0], oob=lay[1], pages_per_block=lay[2])

    def extract(self, src, offset, length, ctx: ExtractContext, m):
        page, oob = m.info["page"], m.info["oob"]
        stride = page + oob
        out = ctx.tempdir() / "nand-data.ubi"
        n = 0
        with open(src, "rb") as f, open(out, "wb") as w:
            f.seek(offset)
            remaining = length if length is not None else None
            while remaining is None or remaining >= stride:
                ctx.check()
                chunk = f.read(stride * 1024 if remaining is None else min(stride * 1024, remaining // stride * stride))
                if len(chunk) < stride:
                    break
                for i in range(0, len(chunk) - stride + 1, stride):
                    w.write(chunk[i:i + page])
                    n += 1
                if remaining is not None:
                    remaining -= len(chunk)
        if not n:
            raise NotThisFormat("no whole pages")
        ctx.meta["nand"] = {"page_size": page, "oob_size": oob, "pages": n, "pages_per_block": m.info["pages_per_block"]}
        with open(out, "rb") as r:
            ctx.add_file("nand-data.ubi", r)
        ctx.warn(f"OOB areas ({oob} bytes after each {page}-byte page) removed; ECC was not checked")


HANDLERS = [NandOob]
