"""Android sparse images (``simg``: ``img2simg``, fastboot ``sparsechunk`` files, ``system.img`` of factory images).

Expanded to one ``<name>.raw`` file while streaming: RAW chunks are copied, FILL chunks repeat their four-byte word,
DONT_CARE chunks are zeros. What this adds to the reader it supersedes:

  * the CRC32 chunks are checked (the running CRC32 of everything expanded so far, DONT_CARE counted as zeros) and so
    is a non-zero ``image_checksum`` in the header; a mismatch is a warning and ``crc_verified: false``,
  * the number of blocks the chunks cover is compared with the header's block count (a short image, or a chunk file
    that is one part of a split image: ``fastboot`` splits big images into several sparse files that each start with a
    DONT_CARE chunk over the blocks of the parts before; the part is expanded on its own, its data at the right
    offset, and the metadata says so),
  * the chunk table is summarised (counts per type, the RAW and FILL block ranges) in the metadata.

Layout: AOSP ``system/core/libsparse/sparse_format.h`` (https://android.googlesource.com/platform/system/core/).
Checked against ``simg2img`` on images made by ``img2simg`` (with and without ``-s``), parts made by ``simg2simg`` and
an image with a CRC32 chunk.
"""

from __future__ import annotations

import struct
import zlib
from typing import Any, Iterator

from ..base import CHUNK, Handler, LimitExceeded, NotThisFormat, read_at
from .partitions import GenReader, budget, file_end, region_pieces, safe_name

MAGIC = 0xED26FF3A
RAW, FILL, DONT_CARE, CRC = 0xCAC1, 0xCAC2, 0xCAC3, 0xCAC4
MAX_CHUNKS = 1 << 22
FILL_RATIO = 64  # filled bytes (FILL, DONT_CARE, the unclaimed tail): at most this many times the RAW data ...
FILL_SLACK = 256 << 20  # ... or this much, whichever is larger
SUMMARY_RANGES = 256


def _header(f, offset: int) -> dict[str, int] | None:
    hdr = read_at(f, offset, 28)
    if len(hdr) < 28 or struct.unpack_from("<I", hdr, 0)[0] != MAGIC:
        return None
    major, minor, fhs, chs, blk, total_blks, total_chunks, csum = struct.unpack_from("<HHHHIIII", hdr, 4)
    if major != 1 or fhs < 28 or chs < 12 or blk == 0 or blk % 4 or blk > (1 << 24):
        return None
    if total_blks == 0 or total_chunks == 0 or total_chunks > MAX_CHUNKS:
        return None
    return {"minor": minor, "fhs": fhs, "chs": chs, "blk": blk, "blocks": total_blks, "chunks": total_chunks,
            "checksum": csum}


def _cap_fill(plan: list[tuple[str, int, int, bytes]], out_size: int, ctx) -> int:
    """Bound what a sparse image may write that is not in the file (a 60-byte image can claim terabytes of
    DONT_CARE). The empty tail after the last RAW chunk is dropped first; filler between chunks is kept while it
    stays within FILL_SLACK or FILL_RATIO times the RAW data, and expansion stops (with a warning) where it would
    not. Returns the bytes to write; trims ``plan`` in place."""
    raw = sum(n for kind, _p, n, _f in plan if kind == "raw")
    allowed = max(FILL_SLACK, FILL_RATIO * raw)
    total = sum(n for _k, _p, n, _f in plan)
    if out_size - raw <= allowed:
        return out_size
    last = max((i for i, e in enumerate(plan) if e[0] == "raw"), default=-1)
    tail = total - sum(n for _k, _p, n, _f in plan[:last + 1])
    del plan[last + 1:]
    ctx.meta["sparse_tail_not_written"] = out_size - total + tail  # nothing is lost: a note, not a warning
    filled = written = 0
    for i, (kind, _p, n, _f) in enumerate(plan):
        if kind != "raw":
            if filled + n > allowed:
                del plan[i:]
                ctx.warn(f"sparse image: filler beyond {allowed} bytes at output offset {written}; expansion "
                         f"stopped, later data not extracted")
                break
            filled += n
        written += n
    return sum(n for _k, _p, n, _f in plan)


class AndroidSparse(Handler):
    name = "android-sparse-image"
    fmt = "android-sparse"
    uses_source_name = True
    magics = [(0, struct.pack("<I", MAGIC))]
    priority = 70  # above the older android-sparse reader, which this one supersedes

    def probe(self, f, offset, size):
        h = _header(f, offset)
        if h is None:
            return None
        ch = read_at(f, offset + h["fhs"], 12)
        if len(ch) < 12 or struct.unpack_from("<H", ch, 0)[0] not in (RAW, FILL, DONT_CARE, CRC):
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = file_end(f, offset, length)
            h = _header(f, offset)
            if h is None:
                raise NotThisFormat("bad sparse header")
            blk, chs = h["blk"], h["chs"]
            out_size = h["blocks"] * blk
            plan: list[tuple[str, int, int, bytes]] = []  # (kind, data position, bytes, fill word)
            crcs: list[tuple[int, int]] = []  # (output offset, expected CRC32) of each CRC chunk
            counts = {"raw": 0, "fill": 0, "dont_care": 0, "crc": 0}
            ranges: list[list[Any]] = []
            pos = offset + h["fhs"]
            blocks = 0
            for _ in range(h["chunks"]):
                ctx.check()
                if pos + 12 > end:
                    ctx.warn("sparse image truncated")
                    break
                ctype, _res, csz, tsz = struct.unpack_from("<HHII", read_at(f, pos, 12), 0)
                if tsz < chs or pos + tsz > end or (csz == 0 and ctype != CRC) or blocks + csz > h["blocks"]:
                    ctx.warn(f"bad sparse chunk at {pos - offset:#x}; expansion stopped")
                    break
                data, nbytes = pos + chs, csz * blk
                if ctype == RAW:
                    if tsz - chs != nbytes:
                        ctx.warn(f"sparse RAW chunk at {pos - offset:#x} has inconsistent size")
                        break
                    plan.append(("raw", data, nbytes, b""))
                elif ctype == FILL:
                    if tsz != chs + 4:
                        ctx.warn(f"sparse FILL chunk at {pos - offset:#x} has inconsistent size")
                        break
                    plan.append(("fill", 0, nbytes, read_at(f, data, 4)))
                elif ctype == DONT_CARE:
                    if tsz != chs:
                        ctx.warn(f"sparse DONT_CARE chunk at {pos - offset:#x} has inconsistent size")
                        break
                    plan.append(("zero", 0, nbytes, b""))
                elif ctype == CRC:
                    if tsz != chs + 4:
                        ctx.warn("sparse CRC chunk has inconsistent size")
                        break
                    crcs.append((blocks * blk, struct.unpack("<I", read_at(f, data, 4))[0]))
                    counts["crc"] += 1
                else:
                    ctx.warn(f"unknown sparse chunk type {ctype:#x}; expansion stopped")
                    break
                if ctype != CRC:
                    kind = {RAW: "raw", FILL: "fill", DONT_CARE: "dont_care"}[ctype]
                    counts[kind] += 1
                    if ctype != DONT_CARE and len(ranges) < SUMMARY_RANGES:
                        ranges.append([kind, blocks, csz])
                blocks += csz
                pos += tsz
            if not plan:
                raise NotThisFormat("no usable sparse chunks")
            ctx.consumed = pos - offset
            if blocks < h["blocks"]:
                ctx.meta["sparse_blocks_unclaimed"] = h["blocks"] - blocks
            out_size = _cap_fill(plan, out_size, ctx)
            if not plan:
                raise NotThisFormat("no sparse data within the expansion bound")
            if out_size > budget(ctx):
                raise LimitExceeded(f"sparse image expands to {out_size} bytes, beyond the output budget")
            first = plan[0][0]
            if first == "zero" and plan[0][2] >= blk and len(plan) > 1 and h["chunks"] > 1:
                ctx.meta["sparse_starts_with_skip_blocks"] = plan[0][2] // blk  # a later part of a split image
            stem = safe_name((m.info.get("src_name") or "").rsplit(".", 1)[0], "sparse")
            state = {"crc": 0, "bad": 0, "checked": 0, "produced": 0}
            todo = sorted(crcs)

            def advance(piece: bytes) -> None:
                state["crc"] = zlib.crc32(piece, state["crc"])
                state["produced"] += len(piece)

            def gen() -> Iterator[bytes]:
                for kind, dpos, nbytes, fill in plan:
                    while todo and todo[0][0] <= state["produced"]:
                        _at, want = todo.pop(0)
                        state["checked"] += 1
                        state["bad"] += state["crc"] != want
                    if kind == "raw":
                        for piece in region_pieces(f, dpos, nbytes):
                            advance(piece)
                            yield piece
                    else:
                        unit = (fill * (CHUNK // 4)) if kind == "fill" else bytes(CHUNK)
                        left = nbytes
                        while left > 0:
                            piece = unit[:min(len(unit), left)]
                            advance(piece)
                            yield piece
                            left -= len(piece)
                while todo:  # CRC chunks after the last data
                    _at, want = todo.pop(0)
                    state["checked"] += 1
                    state["bad"] += state["crc"] != want
                left = out_size - state["produced"]
                while left > 0:
                    piece = bytes(min(CHUNK, left))
                    advance(piece)
                    yield piece
                    left -= len(piece)

            info = {"block_size": blk, "blocks": h["blocks"], "chunks_used": len(plan), "minor_version": h["minor"],
                    "chunk_counts": counts, "data_ranges": ranges}
            ctx.add_file(f"{stem}.raw", GenReader(gen()))
            if state["checked"]:
                info["crc_verified"] = state["bad"] == 0
                if state["bad"]:
                    ctx.warn(f"sparse image: {state['bad']} of {state['checked']} CRC32 chunks do not match the data "
                             f"expanded before them")
            if h["checksum"] and state["produced"] == out_size:
                info["image_checksum_ok"] = h["checksum"] == state["crc"]
                if not info["image_checksum_ok"]:
                    ctx.warn("sparse image: the header image_checksum does not match the expanded data")
            ctx.meta["sparse"] = info


HANDLERS = [AndroidSparse]
