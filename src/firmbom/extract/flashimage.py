"""Join flash segments (address, bytes) into address-mapped images.

Flash files (VBF, Intel HEX, S-record, TI-TXT, ODX-F data blocks) carry memory as separate pieces. A file system
or a long string that crosses a piece boundary is only seen whole in a joined image, so the pieces of one
contiguous address range are written as one file, ``<prefix>_<start>-<end>.bin`` or whatever name the caller picks.

Rules (all generic, none per file):

* segments are ordered by address (ties keep input order); a segment that starts within ``merge_gap`` bytes of the
  end of the group before it joins that group, the gap read as erased flash (0xFF);
* a group's filler may not outgrow its data: it must stay within ``fill_slack`` or ``fill_ratio`` times the data,
  otherwise a new group starts (one byte every 64 KiB, 4,000 times, must not become a 250 MiB image);
* a group never exceeds ``max_image`` bytes (a new group starts instead);
* overlapping segments are reported, never silently merged: the later one in input order wins the overlap.

The image is built in a scratch file under ``ctx.tempdir()``, so large VBF blocks are copied in chunks and never
held in memory. Output is deterministic: it depends only on the segments and their input order.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import BinaryIO, Callable

from .base import CHUNK, ExtractContext, LimitExceeded

ERASED = 0xFF
MERGE_GAP = 64 << 10
FILL_RATIO = 4
FILL_SLACK = 4 << 10
MAX_IMAGE = 256 << 20


@dataclass(frozen=True)
class Segment:
    """``length`` bytes at flash address ``addr``: ``data`` inline, or ``pos`` in the source file."""

    addr: int
    length: int
    data: bytes | None = None
    pos: int | None = None

    @property
    def end(self) -> int:
        return self.addr + self.length


@dataclass
class ImageGroup:
    start: int
    end: int  # exclusive
    members: list[int] = field(default_factory=list)  # indices into the segment list, ascending (input order)
    data_bytes: int = 0
    overlaps: list[tuple[int, int]] = field(default_factory=list)  # [start, end) ranges covered more than once

    @property
    def size(self) -> int:
        return self.end - self.start


def plan_images(segments: list[Segment], *, merge_gap: int = MERGE_GAP, fill_slack: int = FILL_SLACK,
                fill_ratio: int = FILL_RATIO, max_image: int = MAX_IMAGE) -> list[ImageGroup]:
    """Group segments into contiguous images (see the module docstring for the rules)."""
    order = sorted((i for i, s in enumerate(segments) if s.length > 0), key=lambda i: (segments[i].addr, i))
    groups: list[ImageGroup] = []
    for i in order:
        s = segments[i]
        g = groups[-1] if groups else None
        if g is not None and s.addr <= g.end + merge_gap:
            new_end = max(g.end, s.end)
            fill = (new_end - g.start) - (g.data_bytes + s.length)
            if fill <= max(fill_slack, fill_ratio * (g.data_bytes + s.length)) and new_end - g.start <= max_image:
                if s.addr < g.end:
                    g.overlaps.append((s.addr, min(g.end, s.end)))
                g.end = new_end
                g.members.append(i)
                g.data_bytes += s.length
                continue
        groups.append(ImageGroup(s.addr, s.end, [i], s.length))
    for g in groups:
        g.members.sort()
    return groups


def write_image(ctx: ExtractContext, g: ImageGroup, segments: list[Segment], f: BinaryIO | None = None):
    """Build the group's image in a scratch file and return its path. ``f`` is the source of ``Segment.pos``."""
    path = ctx.tempdir() / f"image_{g.start:x}.bin"
    block = bytes([ERASED]) * min(CHUNK, max(1, g.size))
    with open(path, "wb") as out:
        left = g.size
        while left > 0:
            ctx.check()
            n = min(left, len(block))
            out.write(block[:n])
            left -= n
        for i in g.members:
            s = segments[i]
            out.seek(s.addr - g.start)
            if s.data is not None:
                out.write(s.data)
                continue
            if f is None or s.pos is None:
                raise ValueError("segment without data or source position")
            f.seek(s.pos)
            left = s.length
            while left > 0:
                ctx.check()
                buf = f.read(min(CHUNK, left))
                if not buf:
                    raise LimitExceeded("flash segment extends past the end of its source")
                out.write(buf)
                left -= len(buf)
    return path


def emit_images(ctx: ExtractContext, segments: list[Segment], f: BinaryIO | None = None, *,
                namer: Callable[[ImageGroup, list[Segment]], str],
                meta: Callable[[ImageGroup, list[Segment]], dict] | None = None,
                **plan_args) -> list[ImageGroup]:
    """Plan the images, report overlaps, and add one file per group. Raises LimitExceeded when the images together
    exceed the container's output budget."""
    groups = plan_images(segments, **plan_args)
    total = sum(g.size for g in groups)
    if total > ctx.budget_bytes:
        raise LimitExceeded(f"flash image expands to {total} bytes, beyond the output budget")
    overlaps = [o for g in groups for o in g.overlaps]
    if overlaps:
        a, b = overlaps[0]
        ctx.warn(f"{len(overlaps)} overlapping flash range(s), first {a:#x}-{b:#x}: the later record wins")
        ctx.meta["flash_overlaps"] = len(overlaps)
    for g in groups:
        ctx.check()
        members = [segments[i] for i in g.members]
        path = write_image(ctx, g, segments, f)
        try:
            ctx.add_file(namer(g, members), path, meta=meta(g, members) if meta else None)
        finally:
            path.unlink(missing_ok=True)
    return groups
