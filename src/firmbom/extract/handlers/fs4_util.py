"""Helpers shared by the fs4_* readers (not a handler module: no HANDLERS)."""

from __future__ import annotations

from typing import Any, Iterable

from . import _fsio

# A file may be this much larger than the blocks that back it (sparse files are real: a 64 MiB hole costs under a
# second to materialise). A header claiming more than that on a volume with little data is a hostile or damaged
# size field, and zero-filling gigabytes for it would only stall the scan.
SPARSE_SLACK = 64 << 20


def add_sparse_stream(ctx, rel: str, size: int, mapped_bytes: int, chunks: Iterable[bytes], *,
                      mode: int | None = None, meta: dict[str, Any] | None = None) -> bool:
    """``_fsio.add_stream`` with a guard on the hole size: a file whose size exceeds its mapped bytes by more than
    SPARSE_SLACK is recorded as an unreadable entry with a warning instead of being zero-filled."""
    if size > mapped_bytes + SPARSE_SLACK:
        ctx.warn(f"{rel}: size {size} but only {mapped_bytes} bytes are mapped; not extracted (sparse-size guard)")
        ctx.add_other(rel, "too-sparse", mode=mode)
        return False
    return _fsio.add_stream(ctx, rel, size, chunks, mode=mode, meta=meta)
