"""imgdiff patches (``IMGDIFF2``, Android ``applypatch``/``imgdiff``): an image delta cut into chunks, named with what it needs.

Layout (the documented format of AOSP ``bootable/recovery`` ``applypatch/imgdiff.cpp`` and ``imgpatch.cpp``, read for the
layout, little-endian): the 8-byte magic ``IMGDIFF2``, the chunk count (u32), then per chunk a u32 type and

* ``0`` normal: ``src_start, src_len, patch_offset`` (three i64), a bsdiff patch (``BSDIFF40``) at ``patch_offset`` turns
  ``src[src_start:+src_len]`` into the chunk of the target;
* ``2`` deflate: the same three, then ``src_expanded_len, target_len`` (i64) and the zlib parameters ``level, method,
  window_bits, mem_level, strategy`` (i32): the source chunk is inflated, patched, and deflated again with those
  parameters;
* ``3`` raw: ``data_len`` (i32) and that many literal bytes of the target;
* ``1`` gzip: the retired variant of deflate, accepted by the layout check only.

Every normal and deflate chunk needs the matching bytes of the old image, so the patch is not applied; it is named with the
chunk counts, the literal (raw) byte count and the source range the old image must cover. The probe walks the whole
chunk table and requires each patch offset to lie in the file at a ``BSDIFF40`` header, rising chunk by chunk.
Not verified on a real sample: no tool in a Linux distribution writes this format, so the layout checks run on a
patch built from the documented layout (``tests/fixtures/cod4/README.md``).
"""

from __future__ import annotations

import struct

from ..base import ExtractContext, Handler, Match, read_at

MAGIC = b"IMGDIFF2"
NORMAL, GZIP, DEFLATE, RAW = 0, 1, 2, 3
MAX_CHUNKS = 1 << 20
BODY = {NORMAL: 24, GZIP: 60, DEFLATE: 60}


def walk(f, offset: int, size: int):
    """The chunk table of the patch at ``offset`` (``size`` bytes available) or None when it is not a valid one."""
    h = read_at(f, offset, 12)
    if len(h) < 12 or h[:8] != MAGIC:
        return None
    n = struct.unpack_from("<I", h, 8)[0]
    if not 0 < n <= MAX_CHUNKS:
        return None
    pos, chunks, last_patch = 12, [], 0
    for _ in range(n):
        t = read_at(f, offset + pos, 4)
        if len(t) < 4:
            return None
        kind = struct.unpack("<I", t)[0]
        pos += 4
        if kind == RAW:
            d = read_at(f, offset + pos, 4)
            if len(d) < 4:
                return None
            n_raw = struct.unpack("<i", d)[0]
            if n_raw < 0 or pos + 4 + n_raw > size:
                return None
            chunks.append((kind, n_raw))
            pos += 4 + n_raw
            continue
        if kind not in BODY:
            return None
        body = read_at(f, offset + pos, BODY[kind])
        if len(body) < BODY[kind]:
            return None
        src_start, src_len, patch = struct.unpack_from("<qqq", body)
        if src_start < 0 or src_len < 0 or not last_patch <= patch < size or patch < 12:
            return None
        if kind != NORMAL and any(v < 0 for v in struct.unpack_from("<qq", body, 24)):
            return None
        if read_at(f, offset + patch, 8) != b"BSDIFF40":
            return None
        last_patch = patch
        chunks.append((kind, src_start, src_len, patch))
        pos += BODY[kind]
    if pos > size:
        return None
    return chunks, pos


class Cod4Imgdiff(Handler):
    name = "imgdiff"
    fmt = "imgdiff"
    magics = [(0, MAGIC)]
    carvable = False
    priority = 55

    def probe(self, f, offset, size):
        w = walk(f, offset, size - offset)
        if w is None:
            return None
        chunks, table_end = w
        raw = sum(c[1] for c in chunks if c[0] == RAW)
        patched = [c for c in chunks if c[0] != RAW]
        need = max((c[1] + c[2] for c in patched), default=0)
        return self.match(offset, None, chunks=len(chunks), raw_chunks=len(chunks) - len(patched),
                          raw_bytes=raw, patched_chunks=len(patched), base_min_size=need, table_end=table_end)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        i = m.info
        ctx.add_other("imgdiff-patch", "imgdiff")
        ctx.meta.update(imgdiff_chunks=i["chunks"], imgdiff_raw_chunks=i["raw_chunks"], imgdiff_raw_bytes=i["raw_bytes"],
                        imgdiff_patched_chunks=i["patched_chunks"], imgdiff_base_min_size=i["base_min_size"])
        ctx.warn(f"imgdiff patch ({i['chunks']} chunks: {i['patched_chunks']} bsdiff-patched from an old image of at least "
                 f"{i['base_min_size']} bytes, {i['raw_chunks']} literal holding {i['raw_bytes']} bytes): the old image "
                 "is not in the input, so the patch is named, not applied")


HANDLERS = [Cod4Imgdiff]
