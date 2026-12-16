"""ReiserFS 3.5 / 3.6 (read-only, little endian, no journal replay).

Layout from the ReiserFS v3 on-disk format as documented by the Linux kernel sources' fs/reiserfs/reiserfs.h
descriptions and the reiserfsprogs format notes (https://web.archive.org/web/2017/https://reiser4.wiki.kernel.org/):
the superblock sits at 64 KiB (8 KiB for very old 3.5 volumes) and carries the block size, block count, root block and
the magic "ReIsErFs" / "ReIsEr2Fs" / "ReIsEr3Fs". The whole file system is one balanced tree of 24-byte-header
blocks: internal nodes hold 16-byte keys and 8-byte child pointers, leaves hold 24-byte item headers (key,
count, length, location, version) whose bodies grow from the end of the block. An object's items share
(directory id, object id): a stat item, directory items (16-byte entry headers, names packed backwards from the item
end), indirect items (arrays of 32-bit block numbers) and direct items (file tails, symlink targets). Keys are the
v1 form (offset, type in two 32-bit words) or the v2 form (60-bit offset, 4-bit type) according to the item header
version. The root directory is object (1, 2). The journal is not replayed.
"""

from __future__ import annotations

import stat
import struct
from pathlib import Path
from typing import Any, Iterator

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from . import _fsio
from .fs_util import Reader, decode_name

MAGICS = (b"ReIsErFs", b"ReIsEr2Fs", b"ReIsEr3Fs")
SB_OFFSETS = (65536, 8192)
MAX_ITEMS = 3_000_000
MAX_SYMLINK = 4096
MAX_DEPTH = 256
ROOT = (1, 2)


class _Bad(Exception):
    """Corrupt or out-of-bounds structure inside an otherwise plausible file system."""


def _sb(raw: bytes) -> dict[str, Any] | None:
    if len(raw) < 80 or not any(raw[52:62].startswith(m) for m in MAGICS):
        return None
    blocks, free, root = struct.unpack_from("<III", raw, 0)
    bs, = struct.unpack_from("<H", raw, 44)
    height, bmap, ver = struct.unpack_from("<HHH", raw, 68)
    if bs not in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536) or blocks < 8 or root < 2 or root >= blocks:
        return None
    if not 2 <= height <= 12 or free > blocks:
        return None
    magic = raw[52:62].split(b"\0", 1)[0].decode("latin-1")
    return {"blocks": blocks, "root": root, "bs": bs, "height": height, "version": ver, "magic": magic,
            "label": raw[100:116].split(b"\0", 1)[0].decode("latin-1") if len(raw) >= 116 else ""}


class _Reiser(Reader):
    def __init__(self, f: Any, base: int, end: int):
        super().__init__(f, base, end, _Bad)
        sb = None
        self.sb_off = 0
        for off in SB_OFFSETS:
            if self.limit >= off + 128:
                sb = _sb(self.read(off, 128))
                if sb:
                    self.sb_off = off
                    break
        if sb is None:
            raise _Bad("no ReiserFS superblock")
        self.sb, self.bs = sb, sb["bs"]
        self.objs: dict[tuple[int, int], dict[str, Any]] = {}
        self.items = 0

    def blk(self, n: int) -> bytes:
        if n < 1 or n >= self.sb["blocks"]:
            raise _Bad(f"block {n} outside the file system")
        return self.read(n * self.bs, self.bs)

    def load(self, ctx: ExtractContext) -> None:
        """Walk the whole tree once, filing every item under its object."""
        stack = [(self.sb["root"], self.sb["height"] - 1)]  # s_tree_height counts the leaf level as 2
        seen: set[int] = set()
        first = True
        while stack:
            ctx.check()
            n, lvl = stack.pop()
            try:
                self._node(n, lvl, seen, stack)
            except _Bad as ex:
                if first:
                    raise
                ctx.warn(f"reiserfs: {ex}; the items below it are lost")
            first = False

    def _node(self, n: int, lvl: int, seen: set[int], stack: list) -> None:
        if n in seen:
            raise _Bad(f"tree node {n} reached twice")
        seen.add(n)
        raw = self.blk(n)
        level, nr = struct.unpack_from("<HH", raw, 0)
        if level != lvl or level < 1 or nr * 24 > self.bs:
            raise _Bad(f"bad tree node {n}")
        if level > 1:
            if 24 + nr * 16 + (nr + 1) * 8 > self.bs:
                raise _Bad(f"bad internal node {n}")
            kids = [struct.unpack_from("<I", raw, 24 + nr * 16 + 8 * i)[0] for i in range(nr + 1)]
            stack.extend((k, level - 1) for k in reversed(kids))
            return
        for i in range(nr):
            self._item(n, raw, 24 + 24 * i)

    def _item(self, blk: int, raw: bytes, pos: int) -> None:
        d, o, w1, w2, cnt, ln, loc, ver = struct.unpack_from("<IIIIHHHH", raw, pos)
        if loc + ln > self.bs:
            raise _Bad("item body outside its block")
        if ver == 1:
            v = w1 | (w2 << 32)
            typ, off = v >> 60, v & ((1 << 60) - 1)
            kind = {0: "stat", 1: "ind", 2: "direct", 3: "dir"}.get(typ)
        else:
            off, typ = w1, w2
            kind = {0: "stat", 0xFFFFFFFE: "ind", 0xFFFFFFFF: "direct", 500: "dir"}.get(typ)
        if kind is None:
            return
        self.items += 1
        if self.items > MAX_ITEMS:
            raise _Bad("too many items")
        o_ = self.objs.setdefault((d, o), {"stat": None, "dir": [], "data": []})
        ref = (blk, loc, ln, cnt, ver)
        if kind == "stat":
            o_["stat"] = ref
        elif kind == "dir":
            o_["dir"].append(ref)
        else:
            o_["data"].append((off, kind, ref))

    def body(self, ref: tuple) -> bytes:
        blk, loc, ln = ref[0], ref[1], ref[2]
        return self.read(blk * self.bs + loc, ln)

    def stat_of(self, key: tuple[int, int]) -> dict[str, Any]:
        o = self.objs.get(key)
        if not o or not o["stat"]:
            raise _Bad(f"object {key} has no stat item")
        raw = self.body(o["stat"])
        if o["stat"][4] == 0 and len(raw) >= 32:  # v1 stat data
            mode, _nl, _uid, _gid, size, _a, mtime = struct.unpack_from("<HHHHIII", raw, 0)
        elif len(raw) >= 44:
            mode, _attr, _nl, size, _uid, _gid, _a, mtime = struct.unpack_from("<HHIQIIII", raw, 0)
        else:
            raise _Bad("short stat item")
        return {"key": key, "mode": mode, "size": size, "mtime": mtime}

    def entries(self, key: tuple[int, int]) -> Iterator[tuple[bytes, tuple[int, int]]]:
        o = self.objs.get(key)
        if not o:
            raise _Bad(f"directory {key} not found")
        for ref in o["dir"]:
            raw = self.body(ref)
            cnt = ref[3]
            if cnt * 16 > len(raw):
                raise _Bad("directory item header table past the item")
            prev_end = len(raw)
            for i in range(cnt):
                _h, did, oid, loc, state = struct.unpack_from("<IIIHH", raw, 16 * i)
                if loc > prev_end or loc < cnt * 16:
                    raise _Bad("bad directory entry location")
                name = raw[loc:prev_end].split(b"\0", 1)[0]
                prev_end = loc
                if state & 4:
                    yield name, (did, oid)

    def data(self, st: dict[str, Any], ctx: ExtractContext | None = None, name: str = "") -> Iterator[bytes]:
        size = st["size"]
        pos = 0
        o = self.objs.get(st["key"], {"data": []})
        try:
            for off, kind, ref in sorted(o["data"], key=lambda x: x[0]):
                start = off - 1
                if pos >= size:
                    return
                if start > pos:
                    yield from _fsio.fit([], min(start - pos, size - pos))
                    pos = start
                body = self.body(ref)
                if kind == "direct":
                    chunk = body[max(0, pos - start):]
                    chunk = chunk[:size - pos]
                    pos += len(chunk)
                    yield chunk
                else:
                    for i in range(len(body) // 4):
                        if pos >= size:
                            return
                        b = struct.unpack_from("<I", body, 4 * i)[0]
                        want = min(self.bs, size - pos)
                        if start + (i + 1) * self.bs <= pos:
                            continue
                        yield bytes(want) if b == 0 else self.read(self._blk_pos(b), want)
                        pos += want
            if pos < size:
                yield from _fsio.fit([], size - pos)
        except _Bad as ex:
            if ctx is not None:
                ctx.warn(f"{name}: data truncated: {ex}")

    def _blk_pos(self, b: int) -> int:
        if b >= self.sb["blocks"]:
            raise _Bad(f"data block {b} outside the file system")
        return b * self.bs

    def link_target(self, st: dict[str, Any]) -> bytes:
        if st["size"] > MAX_SYMLINK:
            raise _Bad("symlink too long")
        out = b"".join(self.data(st))
        if len(out) < st["size"]:
            raise _Bad("short symlink")
        return out[:st["size"]]


def _emit(ctx: ExtractContext, fs: _Reiser) -> None:
    root = fs.stat_of(ROOT)
    if stat.S_IFMT(root["mode"]) != stat.S_IFDIR:
        raise _Bad("root object is not a directory")
    stack: list[tuple[dict[str, Any], str, int]] = [(root, "", 0)]
    seen: set[tuple[int, int]] = set()
    while stack:
        ctx.check()
        st, rel, depth = stack.pop()
        mode = st["mode"]
        kind = stat.S_IFMT(mode)
        meta = {"mtime": st["mtime"]}
        if kind == stat.S_IFDIR:
            if st["key"] in seen or depth > MAX_DEPTH:
                ctx.warn(f"directory loop or nesting too deep at {rel or '/'}")
                continue
            seen.add(st["key"])
            if rel:
                ctx.add_dir(rel, mode=mode & 0o7777)
            try:
                kids = list(fs.entries(st["key"]))
            except _Bad as ex:
                ctx.warn(f"directory {rel or '/'}: {ex}")
                continue
            children = []
            for name, key in kids:
                if not name or b"/" in name or name in (b".", b".."):
                    continue
                nm = decode_name(name)
                try:
                    child = fs.stat_of(key)
                except _Bad as ex:
                    ctx.warn(f"{rel}/{nm}: {ex}")
                    continue
                children.append((child, f"{rel}/{nm}" if rel else nm, depth + 1))
            stack.extend(reversed(children))
        elif kind == stat.S_IFLNK:
            try:
                tgt = fs.link_target(st)
            except _Bad as ex:
                ctx.warn(f"symlink {rel}: {ex}")
                ctx.add_other(rel, "truncated", mode=mode & 0o7777)
                continue
            ctx.add_symlink(rel, tgt.split(b"\0", 1)[0], mode=mode & 0o7777, meta=meta)
        elif kind == stat.S_IFREG:
            _fsio.add_stream(ctx, rel, st["size"], fs.data(st, ctx, rel), mode=mode & 0o7777, meta=meta)
        else:
            what = {stat.S_IFCHR: "device", stat.S_IFBLK: "device", stat.S_IFIFO: "fifo",
                    stat.S_IFSOCK: "socket"}.get(kind, "unknown")
            ctx.add_other(rel, what, mode=mode & 0o7777)


class ReiserFs(Handler):
    name = "reiserfs"
    fmt = "reiserfs"
    magics = [(off + 52, m) for off in SB_OFFSETS for m in MAGICS]
    is_filesystem = True
    priority = 47

    def probe(self, f, offset, size):
        for off in SB_OFFSETS:
            sb = _sb(read_at(f, offset + off, 128))
            if sb is None:
                continue
            total = sb["blocks"] * sb["bs"]
            return self.match(offset, total if total <= size - offset else None, magic=sb["magic"])
        return None

    def extract(self, src: Path, offset: int, length: int | None, ctx: ExtractContext, m: Match) -> None:
        with open(src, "rb") as f:
            f.seek(0, 2)
            fsize = f.tell()
            end = fsize if length is None else min(fsize, offset + length)
            try:
                fs = _Reiser(f, offset, end)
            except _Bad as ex:
                raise NotThisFormat(str(ex)) from ex
            ctx.meta.update({"block_size": fs.bs, "label": fs.sb["label"], "reiserfs_magic": fs.sb["magic"]})
            if fs.sb["blocks"] * fs.bs > fs.limit:
                ctx.warn("reiserfs: image is shorter than the file system it describes")
            try:
                fs.load(ctx)
                _emit(ctx, fs)
            except (_Bad, OSError, struct.error) as ex:
                if not ctx.entries:
                    raise NotThisFormat(f"reiserfs: {ex}") from ex
                ctx.warn(f"reiserfs tree truncated: {ex}")


HANDLERS = [ReiserFs]
