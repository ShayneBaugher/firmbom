"""Helpers shared by the disk / filesystem handlers of this round (xar, dmg, hfs+, ntfs, exfat, wim, vhdx...).

Not a handler module (the leading underscore keeps the registry from importing it as one).
"""

from __future__ import annotations

from typing import Any, BinaryIO, Iterable, Iterator

from ..base import CHUNK
from .partitions import GenReader

MAX_DEPTH = 128
MAX_META_XML = 8 << 20


def room(ctx) -> int:
    """Bytes one more stored file may hold right now."""
    return ctx.budget.file_room()[0]


def fit(chunks: Iterable[bytes], size: int) -> Iterator[bytes]:
    """Exactly ``size`` bytes from ``chunks``: cut at ``size``, zero-padded when the data runs short."""
    left = size
    for c in chunks:
        if left <= 0:
            return
        if len(c) > left:
            c = c[:left]
        left -= len(c)
        yield c
    while left > 0:
        k = min(CHUNK, left)
        yield bytes(k)
        left -= k


def add_stream(ctx, rel: str, size: int, chunks: Iterable[bytes], *, mode: int | None = None,
               meta: dict[str, Any] | None = None) -> bool:
    """Store a file of ``size`` bytes from a chunk generator. A file that cannot fit the budget is reported as
    an unreadable entry (not silently dropped) and the walk continues."""
    if size > room(ctx):
        ctx.warn(f"{rel}: {size} bytes exceed the output budget; not extracted")
        ctx.add_other(rel, "too-large")
        return False
    ctx.add_file(rel, GenReader(fit(chunks, size)), mode=mode, meta=meta)
    return True


def read_region(f: BinaryIO, pos: int, n: int, chunk: int = CHUNK) -> Iterator[bytes]:
    f.seek(pos)
    while n > 0:
        b = f.read(min(chunk, n))
        if not b:
            return
        n -= len(b)
        yield b


def posix_mode(mode: int | None) -> int | None:
    return None if mode is None else mode & 0o7777
