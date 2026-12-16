"""Minix file system, v1, v2 and v3, little endian (the Linux layout), 14-, 30- and 60-character names.

Layout from the Linux kernel documentation of the on-disk structures (Documentation/filesystems/minix.rst names
them; the structures are ``struct minix_super_block`` / ``minix3_super_block`` and ``minix_inode`` / ``minix2_inode``
in include/uapi/linux/minix_fs.h): block 1 holds the superblock, then the inode bitmap, the zone bitmap and the inode
table (inodes numbered from 1). v1 inodes are 32 bytes (7 direct, 1 indirect, 1 double-indirect zone pointer, 16-bit),
v2 and v3 inodes are 64 bytes (7 direct, indirect, double and triple indirect, 32-bit). Directories are arrays of
(inode number, name) records of 16, 32 or 64 bytes; inode number 0 is a free slot. v3 states its block size, v1/v2
use 1024-byte blocks.

Big-endian Minix (m68k, Atari) is recognised by its byte-swapped magic and reported closed, not read.
"""

from __future__ import annotations

import stat
import struct
from pathlib import Path
from typing import Any, Iterator

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from . import _fsio
from .fs_util import Reader, decode_name

MAGICS = {0x137F: (1, 14), 0x138F: (1, 30), 0x2468: (2, 14), 0x2478: (2, 30), 0x4D5A: (3, 60)}
MAX_DIR_BYTES = 32 << 20
MAX_DEPTH = 256
MAX_SYMLINK = 4096


class _Bad(Exception):
    """Corrupt or out-of-bounds structure inside an otherwise plausible file system."""


def _parse_sb(raw: bytes, e: str = "<") -> dict[str, Any] | None:
    """Fields of the 1 KiB-offset superblock, or None when it is not a plausible Minix superblock."""
    if len(raw) < 32:
        return None
    magic = struct.unpack_from(f"{e}H", raw, 16)[0]
    v3 = struct.unpack_from(f"{e}H", raw, 24)[0] == 0x4D5A
    if v3:
        version, namelen = 3, 60
        ninodes, = struct.unpack_from(f"{e}I", raw, 0)
        imap, zmap, first, logz = struct.unpack_from(f"{e}HHHH", raw, 6)
        zones, = struct.unpack_from(f"{e}I", raw, 20)
        bs, = struct.unpack_from(f"{e}H", raw, 28)
    elif magic in MAGICS and magic != 0x4D5A:
        version, namelen = MAGICS[magic]
        ninodes, zones16, imap, zmap, first, logz = struct.unpack_from(f"{e}HHHHHH", raw, 0)
        zones = struct.unpack_from(f"{e}I", raw, 20)[0] if version == 2 else zones16
        bs = 1024
    else:
        return None
    isz = 32 if version == 1 else 64
    if bs not in (1024, 2048, 4096, 8192, 16384, 32768) or logz > 4 or ninodes == 0 or zones == 0:
        return None
    if imap == 0 or zmap == 0 or imap * bs * 8 <= ninodes or first >= zones:
        return None
    itab = 2 + imap + zmap
    iblocks = -(-ninodes * isz // bs)
    if first < itab + iblocks or zmap * bs * 8 < zones - first + 1:
        return None
    return {"version": version, "namelen": namelen, "ninodes": ninodes, "imap": imap, "zmap": zmap, "first": first,
            "logz": logz, "zones": zones, "bs": bs, "isz": isz, "itab": itab}


class _Minix(Reader):
    def __init__(self, f: Any, base: int, end: int, e: str = "<"):
        super().__init__(f, base, end, _Bad)
        self.e = e  # byte order of the volume: "<" (PC, the usual) or ">" (a big-endian host built it)
        sb = _parse_sb(self.read(1024, 64) if self.limit >= 1088 else b"", e)
        if sb is None:
            raise _Bad("not a Minix superblock")
        self.sb = sb
        self.bs, self.isz, self.version = sb["bs"], sb["isz"], sb["version"]
        self.ptr = 2 if self.version == 1 else 4
        self.per = self.bs // self.ptr
        self.entsz = (2 if self.version < 3 else 4) + sb["namelen"]

    def inode(self, n: int) -> dict[str, Any]:
        sb = self.sb
        if n < 1 or n > sb["ninodes"]:
            raise _Bad(f"inode {n} out of range")
        raw = self.read(sb["itab"] * self.bs + (n - 1) * self.isz, self.isz)
        if self.version == 1:
            mode, _uid, size, mtime = struct.unpack_from(f"{self.e}HHII", raw, 0)
            zones = list(struct.unpack_from(f"{self.e}9H", raw, 14))
        else:
            mode, _nl, _uid, _gid, size, _at, mtime = struct.unpack_from(f"{self.e}HHHHIII", raw, 0)
            zones = list(struct.unpack_from(f"{self.e}10I", raw, 24))
        return {"ino": n, "mode": mode, "size": size, "mtime": mtime, "zones": zones}

    def _ptrs(self, block: int) -> Iterator[int]:
        raw = self.read(self.blk_off(block), self.bs)
        yield from struct.unpack(f"{self.e}{self.per}{'H' if self.ptr == 2 else 'I'}", raw)

    def max_size(self) -> int:
        """Most bytes a file can address through direct and indirect pointers."""
        levels = 2 if self.version == 1 else 3
        return (7 + sum(self.per ** d for d in range(1, levels + 1))) * self.bs

    def blk_off(self, block: int) -> int:
        if block >= self.sb["zones"] << self.sb["logz"]:
            raise _Bad(f"block {block} past the end of the file system")
        return block * self.bs

    def blocks(self, ino: dict[str, Any], count: int) -> Iterator[int]:
        """The first ``count`` data blocks of an inode (0 for holes)."""
        z = [x << self.sb["logz"] for x in ino["zones"]]
        out = 0

        def walk(block: int, depth: int) -> Iterator[int]:
            nonlocal out
            if out >= count:
                return
            if block == 0:  # hole covering everything below this pointer
                span = self.per ** depth
                n = min(span, count - out)
                out += n
                yield from (0 for _ in range(n))
                return
            if depth == 0:
                out += 1
                yield block
                return
            for p in self._ptrs(block):
                if out >= count:
                    return
                yield from walk(p << self.sb["logz"], depth - 1)

        for i in range(7):
            yield from walk(z[i], 0)
        levels = 2 if self.version == 1 else 3
        for d in range(1, levels + 1):
            if out >= count:
                return
            yield from walk(z[6 + d], d)

    def data(self, ino: dict[str, Any], ctx: ExtractContext | None = None, name: str = "") -> Iterator[bytes]:
        count = -(-ino["size"] // self.bs)
        try:
            for b in self.blocks(ino, count):
                yield bytes(self.bs) if b == 0 else self.read(self.blk_off(b), self.bs)
        except _Bad as ex:
            if ctx is not None:
                ctx.warn(f"{name}: data truncated: {ex}")

    def read_all(self, ino: dict[str, Any], limit: int) -> bytes:
        if ino["size"] > limit:
            raise _Bad(f"size {ino['size']} over limit")
        out = b"".join(self.data(ino))
        if len(out) < ino["size"]:
            raise _Bad("data past the end of the file system")
        return out[:ino["size"]]

    def entries(self, ino: dict[str, Any]) -> Iterator[tuple[bytes, int]]:
        raw = self.read_all(ino, MAX_DIR_BYTES)
        isz = 2 if self.version < 3 else 4
        for pos in range(0, len(raw) - self.entsz + 1, self.entsz):
            n = int.from_bytes(raw[pos:pos + isz], "little" if self.e == "<" else "big")
            if n:
                yield raw[pos + isz:pos + self.entsz].split(b"\0", 1)[0], n


def _emit(ctx: ExtractContext, fs: _Minix) -> None:
    root = fs.inode(1)
    if stat.S_IFMT(root["mode"]) != stat.S_IFDIR:
        raise _Bad("root inode is not a directory")
    stack: list[tuple[dict[str, Any], str, int]] = [(root, "", 0)]
    seen: set[int] = set()
    while stack:
        ctx.check()
        ino, rel, depth = stack.pop()
        mode = ino["mode"]
        kind = stat.S_IFMT(mode)
        meta = {"mtime": ino["mtime"]}
        if kind == stat.S_IFDIR:
            if ino["ino"] in seen or depth > MAX_DEPTH:
                ctx.warn(f"directory loop or nesting too deep at {rel or '/'}")
                continue
            seen.add(ino["ino"])
            if rel:
                ctx.add_dir(rel, mode=mode & 0o7777)
            try:
                kids = list(fs.entries(ino))
            except _Bad as ex:
                ctx.warn(f"directory {rel or '/'}: {ex}")
                continue
            children = []
            for name, n in kids:
                if not name or b"/" in name or name in (b".", b".."):
                    continue
                try:
                    child = fs.inode(n)
                except _Bad as ex:
                    ctx.warn(f"{rel}/{decode_name(name)}: {ex}")
                    continue
                nm = decode_name(name)
                children.append((child, f"{rel}/{nm}" if rel else nm, depth + 1))
            stack.extend(reversed(children))
        elif kind == stat.S_IFLNK:
            try:
                tgt = fs.read_all(ino, MAX_SYMLINK)
            except _Bad as ex:
                ctx.warn(f"symlink {rel}: {ex}")
                ctx.add_other(rel, "truncated", mode=mode & 0o7777)
                continue
            ctx.add_symlink(rel, tgt.split(b"\0", 1)[0], mode=mode & 0o7777, meta=meta)
        elif kind == stat.S_IFREG:
            if ino["size"] > fs.max_size():
                ctx.warn(f"{rel}: size {ino['size']} is beyond what the file system can address; not extracted")
                ctx.add_other(rel, "bad-size", mode=mode & 0o7777)
                continue
            _fsio.add_stream(ctx, rel, ino["size"], fs.data(ino, ctx, rel), mode=mode & 0o7777, meta=meta)
        else:
            what = {stat.S_IFCHR: "device", stat.S_IFBLK: "device", stat.S_IFIFO: "fifo",
                    stat.S_IFSOCK: "socket"}.get(kind, "unknown")
            ctx.add_other(rel, what, mode=mode & 0o7777)


class Minix(Handler):
    name = "minix"
    fmt = "minix"
    magics = ([(1024 + 16, struct.pack(e + "H", m)) for e in "<>" for m in (0x137F, 0x138F, 0x2468, 0x2478)]
              + [(1024 + 24, struct.pack(e + "H", 0x4D5A)) for e in "<>"])
    is_filesystem = True
    carvable = False  # two-byte magics: only recognised at the start of a file or partition
    priority = 44

    def probe(self, f, offset, size):
        raw = read_at(f, offset + 1024, 64)
        sb = _parse_sb(raw)
        if sb is None:
            be = _parse_sb(raw, ">")
            if be is not None and size - offset >= 4096:
                return self.match(offset, None, big_endian=True, version=be["version"])
            return None
        total = sb["zones"] * sb["bs"] << sb["logz"]
        return self.match(offset, total if total <= size - offset else None, version=sb["version"])

    def extract(self, src: Path, offset: int, length: int | None, ctx: ExtractContext, m: Match) -> None:
        e = ">" if m.info.get("big_endian") else "<"
        with open(src, "rb") as f:
            f.seek(0, 2)
            fsize = f.tell()
            end = fsize if length is None else min(fsize, offset + length)
            try:
                fs = _Minix(f, offset, end, e)
            except _Bad as ex:
                raise NotThisFormat(str(ex)) from ex
            ctx.meta.update({"minix_version": fs.version, "block_size": fs.bs, "name_length": fs.sb["namelen"], "byte_order": "big" if e == ">" else "little"})
            if fs.sb["zones"] << fs.sb["logz"] > fs.limit // fs.bs:
                ctx.warn("minix: image is shorter than the file system it describes")
            try:
                _emit(ctx, fs)
            except (_Bad, OSError, struct.error) as ex:
                if not ctx.entries:
                    raise NotThisFormat(f"minix: {ex}") from ex
                ctx.warn(f"minix tree truncated: {ex}")


HANDLERS = [Minix]
