"""SquashFS 2.x/3.x images with the little-endian vendor magic ``zlqs`` (the byte-reverse of ``sqlz``).

The 2.x/3.x layout is the one squashfs_legacy.py reads (squashfs-tools 2.2/3.4 ``squashfs_fs.h``, ``read_fs.c``); the
only difference of this variant is the first four bytes. Big-endian images of the same family carry ``sqlz``, which
squashfs_legacy.MAGIC_ORDER already lists; the little-endian counterpart is not in that table, so such an image fell
through to the generic carvers (zlib streams, no tree). This handler accepts ``zlqs``, checks the superblock and the
first inode-table block exactly as for the other vendor magics (``probe_legacy`` with the file), and reads the image
with the legacy reader from a temporary copy whose magic is replaced by a listed one. Nothing else differs, so the
extracted tree is the legacy reader's.

Verified against the MIT-licensed onekey-sec/unblob test inputs ``squashfs_v2_nonstandard`` and
``squashfs_v3_nonstandard`` (little-endian, 6 files): every file hash equals the one unblob extracts.
"""

from __future__ import annotations

import os
from pathlib import Path

from ..base import ExtractContext, Handler, LimitExceeded, Match, NotThisFormat, read_at
from . import squashfs_legacy

MAGIC = b"zlqs"
LISTED_MAGIC = b"shsq"  # a vendor magic whose byte order the legacy reader works out itself
CHUNK = 1 << 20


class SquashfsZlqs(Handler):
    name = "squashfs-zlqs"
    fmt = "squashfs"
    magics = [(0, MAGIC)]
    is_filesystem = True
    isolate = True
    priority = 54  # next to squashfs-legacy (55); the two magics never overlap

    def probe(self, f, offset, size):
        head = read_at(f, offset, 128)
        if len(head) < 119 or head[:4] != MAGIC:
            return None
        info = squashfs_legacy.probe_legacy(LISTED_MAGIC + head[4:], size - offset, f, offset)
        if info is None:
            return None
        length = info.pop("length")
        return self.match(offset, length, **info, vendor_magic="zlqs")

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match) -> None:
        info = m.info
        ctx.consumed = info.get("bytes_used")
        ctx.meta["squashfs"] = {"version": info["version"], "bytes_used": info["bytes_used"], "vendor_magic": "zlqs"}
        if info.get("truncated"):
            ctx.warn(f"squashfs truncated: last {info['bytes_used'] - (length or 0)} bytes missing; "
                     "reading what is present")
        patched = ctx.tempdir() / "zlqs.sqsh"
        n = _copy_patched(Path(src), offset, length, patched, ctx)
        try:
            squashfs_legacy.read_image(patched, 0, n, ctx)
        except LimitExceeded:
            raise
        except Exception as ex:  # noqa: BLE001 - any reader failure on a validated image is reported, not dropped
            if ctx.entries:
                ctx.warn(f"squashfs reader stopped early: {type(ex).__name__}: {ex}")
                return
            raise NotThisFormat(f"squashfs zlqs: {type(ex).__name__}: {ex}") from ex


def _copy_patched(src: Path, offset: int, length: int | None, dst: Path, ctx: ExtractContext) -> int:
    """Copy the image to ``dst`` with the magic replaced; the copy is as long as the image (bounded by the limits)."""
    with open(src, "rb") as f:
        f.seek(0, os.SEEK_END)
        avail = max(0, f.tell() - offset)
        n = avail if length is None else min(length, avail)
        if n > ctx.limits.max_file_bytes:
            raise LimitExceeded(f"squashfs image of {n} bytes is too large to read")
        f.seek(offset)
        left = n
        first = True
        with open(dst, "wb") as out:
            while left > 0:
                ctx.check()
                chunk = f.read(min(CHUNK, left))
                if not chunk:
                    break
                if first:
                    chunk = LISTED_MAGIC + chunk[4:]
                    first = False
                out.write(chunk)
                left -= len(chunk)
    return n


HANDLERS = [SquashfsZlqs]
