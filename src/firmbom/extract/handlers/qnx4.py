"""QNX4 filesystem (the pre-Neutrino x86 / "Fsys" format; also found in QNX 6 images' legacy partitions).

Layout as in the Linux qnx4 driver: 512-byte blocks, all little endian. Block 1 holds the superblock, whose first
64-byte inode entry is the root directory (name "/"); an inode entry is 16 name bytes, size u32 @16, first extent
(1-based start block u32, block count u32) @20, extent-block number u32 @28, times @32..47, extent count u16 @48,
mode u16 @50, uid/gid/nlink, type u8 @62, status u8 @63 (1 used, 8 link). Directories are arrays of those 64-byte
entries; a link entry (status 8) carries a 48-byte long name and the block (1-based) and index of the real inode.
Files longer than their first extent continue in extent blocks (``IamXblk`` signature at 496, 60 extents from 16,
next pointer at 0). The ``.inodes`` and ``.bitmap`` pseudo-files are not listed.
"""

from __future__ import annotations

import stat
import struct
from pathlib import Path
from typing import Any, Iterator

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from . import _fsio

BS = 512
ENT = 64
ROOT_NAME = b"/" + bytes(15)
XBLK_SIG = b"IamXblk\0"
ST_USED, ST_LINK = 0x01, 0x08
MAX_DIR_BYTES = 32 << 20
MAX_EXTENTS = 1 << 20
MAX_SYMLINK = 4096
MAX_DEPTH = 256
SKIP_NAMES = {b".inodes", b".bitmap"}


class _Bad(Exception):
    """Corrupt or out-of-bounds structure inside an otherwise plausible filesystem."""


class _Qnx4:
    def __init__(self, f: Any, base: int, end: int):
        self.f, self.base = f, base
        self.limit = max(0, end - base)
        self.nblocks = self.limit // BS
        raw = self.read(BS, ENT)
        if raw[:16] != ROOT_NAME:
            raise _Bad("no QNX4 root directory entry")
        self.root = self.parse(raw)
        if stat.S_IFMT(self.root["mode"]) != stat.S_IFDIR or self.root["first"][0] < 1:
            raise _Bad("QNX4 root is not a directory")

    def read(self, pos: int, n: int) -> bytes:
        if pos < 0 or n < 0 or pos + n > self.limit:
            raise _Bad(f"read of {n} bytes at {pos:#x} is outside the image")
        self.f.seek(self.base + pos)
        data = self.f.read(n)
        if len(data) != n:
            raise _Bad("short read")
        return data

    @staticmethod
    def parse(raw: bytes) -> dict[str, Any]:
        size = struct.unpack_from("<I", raw, 16)[0]
        first = struct.unpack_from("<II", raw, 20)
        xblk = struct.unpack_from("<I", raw, 28)[0]
        mtime = struct.unpack_from("<I", raw, 36)[0]
        nxt, mode = struct.unpack_from("<HH", raw, 48)
        return {"size": size, "first": first, "xblk": xblk, "mtime": mtime, "nxtnt": nxt, "mode": mode,
                "status": raw[63]}

    def extents(self, ino: dict[str, Any]) -> Iterator[tuple[int, int]]:
        """(0-based start block, block count) of every extent of a file."""
        n = 0
        blk, cnt = ino["first"]
        if cnt:
            yield blk - 1, cnt
            n += 1
        extra = ino["nxtnt"] - 1
        xb = ino["xblk"]
        seen: set[int] = set()
        while extra > 0 and xb:
            if xb in seen:
                raise _Bad("extent block chain loops")
            seen.add(xb)
            raw = self.read((xb - 1) * BS, BS)
            if raw[496:504] != XBLK_SIG:
                raise _Bad("bad extent block signature")
            nx = min(raw[8], 60)
            for i in range(nx):
                b, c = struct.unpack_from("<II", raw, 16 + 8 * i)
                if extra <= 0:
                    break
                extra -= 1
                if c:
                    yield b - 1, c
                n += 1
                if n > MAX_EXTENTS:
                    raise _Bad("too many extents")
            xb = struct.unpack_from("<I", raw, 0)[0]

    def data(self, ino: dict[str, Any], ctx: ExtractContext | None = None, name: str = "") -> Iterator[bytes]:
        left = ino["size"]
        try:
            for start, cnt in self.extents(ino):
                if left <= 0:
                    return
                if start < 0:
                    raise _Bad("extent outside the image")
                pos = start * BS
                total = min(cnt * BS, left)
                while total > 0:
                    k = min(total, 1 << 20)
                    yield self.read(pos, k)
                    pos += k
                    total -= k
                    left -= k
        except _Bad as ex:
            if ctx is not None:
                ctx.warn(f"{name}: data truncated: {ex}")

    def read_all(self, ino: dict[str, Any], limit: int) -> bytes:
        if ino["size"] > limit:
            raise _Bad(f"size {ino['size']} over limit")
        left, out = ino["size"], []
        for start, cnt in self.extents(ino):
            if left <= 0:
                break
            k = min(cnt * BS, left)
            out.append(self.read(start * BS, k))
            left -= k
        return b"".join(out)

    def entries(self, ino: dict[str, Any]) -> Iterator[tuple[bytes, dict[str, Any]]]:
        raw = self.read_all(ino, MAX_DIR_BYTES)
        for pos in range(0, len(raw) - ENT + 1, ENT):
            e = raw[pos: pos + ENT]
            status = e[63]
            if status & ST_LINK:
                name = e[:48].split(b"\0", 1)[0]
                blk = struct.unpack_from("<I", e, 48)[0]
                ndx = e[52]
                if blk < 1 or ndx >= 8:
                    continue
                try:
                    target = self.parse(self.read((blk - 1) * BS + ndx * ENT, ENT))
                except _Bad:
                    continue
                yield name, target
            elif status & ST_USED:
                name = e[:16].split(b"\0", 1)[0]
                if name:
                    yield name, self.parse(e)


def _decode(b: bytes) -> str:
    return b.decode("utf-8", "surrogateescape")


def _emit(ctx: ExtractContext, fs: _Qnx4) -> None:
    stack: list[tuple[dict[str, Any], str, int]] = [(fs.root, "", 0)]
    seen: set[tuple] = set()
    while stack:
        ctx.check()
        ino, rel, depth = stack.pop()
        mode = ino["mode"]
        kind = stat.S_IFMT(mode) or stat.S_IFREG
        meta = {"mtime": ino["mtime"]}
        if kind == stat.S_IFDIR:
            ident = (ino["first"], ino["xblk"])
            if ident in seen or depth > MAX_DEPTH:
                ctx.warn(f"directory loop or nesting too deep at {rel or '/'}")
                continue
            seen.add(ident)
            if rel:
                ctx.add_dir(rel, mode=mode & 0o7777)
            try:
                kids = list(fs.entries(ino))
            except _Bad as ex:
                ctx.warn(f"directory {rel or '/'}: {ex}")
                continue
            children = []
            for name, child in kids:
                if b"/" in name or name in (b".", b"..") or (not rel and name in SKIP_NAMES):
                    continue
                nm = _decode(name)
                children.append((child, f"{rel}/{nm}" if rel else nm, depth + 1))
            stack.extend(reversed(children))
            continue
        if not rel:
            continue
        if kind == stat.S_IFLNK:
            try:
                tgt = fs.read_all(ino, MAX_SYMLINK)
            except _Bad as ex:
                ctx.warn(f"symlink {rel}: {ex}")
                ctx.add_other(rel, "truncated", mode=mode & 0o7777)
                continue
            ctx.add_symlink(rel, tgt.split(b"\0", 1)[0], mode=mode & 0o7777, meta=meta)
        elif kind == stat.S_IFREG:
            _fsio.add_stream(ctx, rel, ino["size"], fs.data(ino, ctx, rel), mode=mode & 0o7777, meta=meta)
        else:
            what = {stat.S_IFCHR: "device", stat.S_IFBLK: "device", stat.S_IFIFO: "fifo",
                    stat.S_IFSOCK: "socket"}.get(kind, "unknown")
            ctx.add_other(rel, what, mode=mode & 0o7777)


class Qnx4(Handler):
    name = "qnx4"
    fmt = "qnx4"
    magics = [(BS, ROOT_NAME)]
    is_filesystem = True
    carvable = False  # a 16-byte "/" name is too weak to carve from unknown data
    priority = 45

    def probe(self, f, offset, size):
        if size - offset < 4 * BS:
            return None
        try:
            fs = _Qnx4(f, offset, size)
            fs.read(fs.root["first"][0] * BS - BS, 1)
        except (_Bad, struct.error):
            return None
        return self.match(offset, None)

    def extract(self, src: Path, offset: int, length: int | None, ctx: ExtractContext, m: Match) -> None:
        with open(src, "rb") as f:
            f.seek(0, 2)
            fsize = f.tell()
            end = fsize if length is None else min(fsize, offset + length)
            try:
                fs = _Qnx4(f, offset, end)
            except _Bad as ex:
                raise NotThisFormat(str(ex)) from ex
            ctx.meta["block_size"] = BS
            try:
                _emit(ctx, fs)
            except (_Bad, OSError, struct.error) as ex:
                if not ctx.entries:
                    raise NotThisFormat(f"qnx4: {ex}") from ex
                ctx.warn(f"qnx4 tree truncated: {ex}")


HANDLERS = [Qnx4]
