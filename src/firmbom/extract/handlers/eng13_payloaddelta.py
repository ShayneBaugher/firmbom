"""Delta operations of an Android update payload, applied to a base partition image found beside the payload.

An incremental payload (``SOURCE_COPY``, ``SOURCE_BSDIFF``, ``BROTLI_BSDIFF``) patches the previous build's partition,
which the payload does not carry. When the input is a file in a directory that also holds that image (an older
``system.img``), the engine offers the names of the files beside the input (``sibling_pattern``); a file is the base
only when its SHA-256 over ``old_partition_info.size`` bytes equals ``old_partition_info.hash``. Nothing else is
accepted: a file of the right name and the wrong hash is not used.

Operation semantics (``system/update_engine/update_metadata.proto``, AOSP,
https://android.googlesource.com/platform/system/update_engine/): the source is the concatenation of the blocks of
``src_extents`` of the base (a hole extent, start block 2^64-1, reads as zeros); ``SOURCE_COPY`` writes it to the blocks of
``dst_extents``; ``SOURCE_BSDIFF`` and ``BROTLI_BSDIFF`` apply the operation's data blob, a bsdiff patch
(``eng13_bspatch.py``), to it. ``src_sha256_hash`` (when present) is the SHA-256 of the source blocks; the finished
partition is checked against ``new_partition_info.hash`` by the caller, which is what decides.

``PUFFDIFF``, ``ZUCCHINI``, ``LZ4DIFF_*`` and the deprecated ``MOVE`` / ``BSDIFF`` are not applied: a partition that has
one stays closed.
"""

from __future__ import annotations

import hashlib
import io
import os
from pathlib import Path
from typing import Any, BinaryIO, Callable, Iterator

from ..base import CHUNK, ExtractContext
from . import eng13_bspatch

OP_SOURCE_COPY, OP_SOURCE_BSDIFF, OP_BROTLI_BSDIFF = 4, 5, 10
DELTA_OPS = {OP_SOURCE_COPY, OP_SOURCE_BSDIFF, OP_BROTLI_BSDIFF}
HOLE = (1 << 64) - 1
MAX_PATCH = 512 << 20
MAX_CANDIDATES = 64
MEMORY_SOURCE = 32 << 20  # a source this small is held in memory, a larger one in a temporary file


def size_of(part: dict[str, Any]) -> int:
    return int(part["old"].get("size") or 0)


def _sha_file(ctx: ExtractContext, path: Path, size: int) -> str:
    h = hashlib.sha256()
    left = size
    with open(path, "rb") as f:
        while left > 0:
            ctx.check()
            b = f.read(min(CHUNK, left))
            if len(b) == 0:
                break
            h.update(b)
            left -= len(b)
    return h.hexdigest()


def find_base(ctx: ExtractContext, part: dict[str, Any], directory: Path, names: list[str],
              hashed: dict[tuple[str, int], str]) -> tuple[Path | None, int]:
    """The file among ``names`` (plain files of ``directory``) whose first ``old_partition_info.size`` bytes hash to
    ``old_partition_info.hash``; also how many files were hashed. ``hashed`` caches results across partitions."""
    want, size = part["old"].get("hash"), size_of(part)
    if not want or size <= 0:
        return None, 0
    label = part["name"]
    cands: list[tuple[int, str, Path]] = []
    for n in names:
        p = directory / n
        try:
            if p.is_symlink() or not p.is_file() or p.stat().st_size < size:
                continue
        except OSError:
            continue
        leaf = p.name  # (a name given with --base is an absolute path)
        stem = leaf.rsplit(".", 1)[0]
        cands.append((0 if stem == label else 1 if label in leaf else 2, n, p))
    cands.sort(key=lambda c: (c[0], c[1]))
    tried = 0
    for _rank, n, p in cands[:MAX_CANDIDATES]:
        key = (n, size)
        if key not in hashed:
            tried += 1
            try:
                hashed[key] = _sha_file(ctx, p, size)
            except OSError:
                hashed[key] = ""
        if hashed[key] == want:
            return p, tried
    return None, tried


def _source(f: BinaryIO, extents: list[tuple[int, int]], bs: int, size: int) -> Iterator[bytes]:
    """The blocks of ``extents`` of the base, in order, in pieces; a hole is zeros. Reads past the end are zeros."""
    for start, num in extents:
        left = num * bs
        pos = None if start == HOLE else start * bs
        while left > 0:
            n = min(left, CHUNK)
            if pos is None or pos >= size:
                yield bytes(n)
            else:
                f.seek(pos)
                b = f.read(min(n, size - pos))
                yield b + bytes(n - len(b))
            if pos is not None:
                pos += n
            left -= n


class _Count:
    def __init__(self, sink: Any):
        self.sink, self.n = sink, 0

    def write(self, data: bytes) -> None:
        self.n += len(data)
        self.sink.write(data)


def apply(ctx: ExtractContext, op: dict[str, Any], blob: Callable[[], bytes], base: BinaryIO, base_size: int,
          bs: int, sink: Any, work: Path) -> tuple[int, int]:
    """Run one delta operation: writes into ``sink`` (an extent writer). Returns (source hashes checked, bad).
    Raises ValueError when the operation cannot be carried out."""
    t = op["type"]
    src = op.get("src_ext") or []
    out = _Count(sink)
    want = op.get("src_sha") if len(op.get("src_sha") or b"") == 32 else None
    sha = hashlib.sha256() if want else None
    # The work is bounded before it starts: the source cannot be much larger than the base or the destination, and a
    # patch may only produce what the destination holds (a size field of 2^62 would otherwise be run to the time limit).
    want_out = {sum(n for _s, n in op["dst"]) * bs, op.get("dst_len") or sum(n for _s, n in op["dst"]) * bs}
    src_total = sum(n for _s, n in src) * bs
    if src_total > 2 * max(base_size, max(want_out)) + MEMORY_SOURCE:
        raise ValueError(f"an operation's source ({src_total} bytes) is far larger than the base and the destination")
    if t == OP_SOURCE_COPY:
        for piece in _source(base, src, bs, base_size):
            ctx.check()
            if sha is not None:
                sha.update(piece)
            out.write(piece)
    else:
        patch = blob()
        tmp = None
        try:
            if eng13_bspatch.new_size(patch) not in want_out:
                raise eng13_bspatch.PatchError("the patch's new size is not what the destination holds")
            total = sum(n for _s, n in src) * bs
            if total <= MEMORY_SOURCE:
                data = b"".join(_source(base, src, bs, base_size))
                if sha is not None:
                    sha.update(data)
                old: BinaryIO = io.BytesIO(data)
                old_size = len(data)
            else:
                tmp = work / "delta-src.tmp"
                with open(tmp, "wb") as g:
                    for piece in _source(base, src, bs, base_size):
                        ctx.check()
                        if sha is not None:
                            sha.update(piece)
                        g.write(piece)
                old = open(tmp, "rb")
                old_size = total
            try:
                eng13_bspatch.apply(old, old_size, patch, out.write, ctx.check)
            finally:
                old.close()
        except eng13_bspatch.PatchError as e:
            raise ValueError(f"a bsdiff operation does not apply ({e})") from None
        finally:
            if tmp is not None:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
    blocks = sum(n for _s, n in op["dst"]) * bs
    if out.n not in {blocks, op.get("dst_len") or blocks}:  # the destination's blocks, or the length it states
        raise ValueError(f"an operation produced {out.n} bytes, its destination holds {blocks}")
    if sha is None:
        return 0, 0
    return 1, 0 if sha.digest() == want else 1
