"""imgdiff patches (``IMGDIFF2``, Android ``applypatch``): parse the chunk table and rebuild the new image from an old one.

Layout (AOSP ``bootable/recovery`` ``applypatch/imgdiff.cpp`` and ``imgpatch.cpp``; layout read, code written again;
little-endian): ``IMGDIFF2``, the chunk count (u32), then per chunk a u32 type and

* ``0`` normal: ``src_start, src_len, patch_offset`` (i64 each): the bsdiff patch (``BSDIFF40``) at ``patch_offset``
  turns ``old[src_start:+src_len]`` into the chunk of the new image;
* ``2`` deflate: those three, then ``expanded_len`` (i64), ``target_len`` (i64) and the zlib parameters ``level, method,
  window_bits, mem_level, strategy`` (i32 each): ``old[src_start:+src_len]`` is a raw deflate stream (``-15``), inflated
  to exactly ``expanded_len`` bytes, patched by the bsdiff patch into ``target_len`` bytes, and deflated again with those
  parameters. Rebuilding the new image byte for byte therefore needs a zlib that deflates like the producer's; a stream
  that does not is reported (the patched bytes are then right but their deflated form differs), not returned;
* ``3`` raw: ``data_len`` (i32) and that many literal bytes;
* ``1`` gzip: retired, accepted by the table walk only.

A bsdiff patch runs from its ``patch_offset`` to the next chunk's offset (or the end of the file).

Checked against the AOSP tools (``imgdiff`` and an ``ApplyImagePatch`` driver built from the same source, in WSL): see
``docs/lanes/codec9.md``.
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass

from . import CodecError, OutputLimit
from . import bsdiff

MAGIC = b"IMGDIFF2"
NORMAL, GZIP, DEFLATE, RAW = 0, 1, 2, 3
MAX_CHUNKS = 1 << 20
BODY = {NORMAL: 24, GZIP: 60, DEFLATE: 60}


@dataclass
class Chunk:
    kind: int
    src_start: int = 0
    src_len: int = 0
    patch_offset: int = 0
    patch_end: int = 0
    expanded_len: int = 0
    target_len: int = 0
    zparams: tuple = ()
    raw: bytes = b""


def parse(patch: bytes) -> list[Chunk]:
    """The chunks of ``patch``, validated for offsets and ranges; CodecError otherwise."""
    if len(patch) < 12 or patch[:8] != MAGIC:
        raise CodecError("not an IMGDIFF2 patch")
    n = struct.unpack_from("<I", patch, 8)[0]
    if not 0 < n <= MAX_CHUNKS:
        raise CodecError("IMGDIFF2 chunk count out of range")
    pos, out = 12, []
    for _ in range(n):
        if pos + 4 > len(patch):
            raise CodecError("IMGDIFF2 chunk table is cut short")
        kind = struct.unpack_from("<I", patch, pos)[0]
        pos += 4
        if kind == RAW:
            if pos + 4 > len(patch):
                raise CodecError("IMGDIFF2 raw chunk is cut short")
            ln = struct.unpack_from("<i", patch, pos)[0]
            pos += 4
            if ln < 0 or pos + ln > len(patch):
                raise CodecError("IMGDIFF2 raw chunk passes the end of the patch")
            out.append(Chunk(RAW, raw=patch[pos:pos + ln]))
            pos += ln
            continue
        if kind not in BODY or pos + BODY[kind] > len(patch):
            raise CodecError("IMGDIFF2 chunk of unknown type or cut short")
        c = Chunk(kind)
        c.src_start, c.src_len, c.patch_offset = struct.unpack_from("<qqq", patch, pos)
        if kind != NORMAL:
            c.expanded_len, c.target_len = struct.unpack_from("<qq", patch, pos + 24)
            c.zparams = struct.unpack_from("<5i", patch, pos + 40)
            if c.expanded_len < 0 or c.target_len < 0:
                raise CodecError("IMGDIFF2 deflate chunk with a negative length")
        if c.src_start < 0 or c.src_len < 0 or not 12 <= c.patch_offset < len(patch):
            raise CodecError("IMGDIFF2 chunk range outside the patch")
        pos += BODY[kind]
        out.append(c)
    patches = [c for c in out if c.kind != RAW]
    for i, c in enumerate(patches):
        c.patch_end = patches[i + 1].patch_offset if i + 1 < len(patches) else len(patch)
        if c.patch_end <= c.patch_offset or c.patch_offset < pos:
            raise CodecError("IMGDIFF2 patch offsets do not rise")
    return out


def _bs(patch: bytes, c: Chunk, src: bytes, limit: int) -> bytes:
    p = bsdiff.parse40(patch[c.patch_offset:c.patch_end], limit)
    return bsdiff.apply(p, src)


def apply(patch: bytes, old: bytes, max_out: int = 1 << 31) -> bytes:
    """The new image. CodecError when the old image does not fit, the deflate parameters do not reproduce, or a size lies."""
    out = bytearray()
    for c in parse(patch):
        if c.kind == RAW:
            out += c.raw
        elif c.kind == NORMAL:
            if c.src_start + c.src_len > len(old):
                raise CodecError("old image is shorter than the patch needs")
            out += _bs(patch, c, old[c.src_start:c.src_start + c.src_len], max_out - len(out))
        elif c.kind == DEFLATE:
            if c.src_start + c.src_len > len(old):
                raise CodecError("old image is shorter than the patch needs")
            if c.expanded_len > max_out or c.target_len > max_out - len(out):
                raise OutputLimit("IMGDIFF2 deflate chunk passes the output limit")
            try:
                d = zlib.decompressobj(-15)
                src = d.decompress(old[c.src_start:c.src_start + c.src_len], c.expanded_len) if c.expanded_len else b""
            except zlib.error as e:
                raise CodecError(f"IMGDIFF2 source chunk is not a deflate stream: {e}") from None
            if len(src) != c.expanded_len or (c.expanded_len and not d.eof):
                raise CodecError("IMGDIFF2 source chunk inflates to another size than the patch states")
            new = _bs(patch, c, src, c.target_len)
            if len(new) != c.target_len:
                raise CodecError("IMGDIFF2 deflate chunk patches to another size than it states")
            level, method, wbits, memlevel, strategy = c.zparams
            try:
                z = zlib.compressobj(level, method, wbits, memlevel, strategy)
            except (ValueError, zlib.error) as e:
                raise CodecError(f"IMGDIFF2 deflate parameters refused: {e}") from None
            out += z.compress(new) + z.flush()
        else:
            raise CodecError("IMGDIFF2 gzip chunks are not supported")
        if len(out) > max_out:
            raise OutputLimit("IMGDIFF2 output passes the limit")
    return bytes(out)
