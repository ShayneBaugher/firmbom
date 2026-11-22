"""EROFS (Android 10+ system/vendor partitions, Linux erofs).

Superblock at 1024 (magic 0xE0F5E1E2, little endian). Inodes are 32-byte slots starting at
meta_blkaddr; compact (32 B) and extended (64 B) inodes are both handled. Data layouts:
FLAT_PLAIN and FLAT_INLINE (tail packed after the inode and its xattrs) and CHUNK_BASED with chunk
index tables are decoded. Compressed layouts (z_erofs, LZ4/LZMA) are not decoded: such files are
recorded as ``other`` with the type ``erofs-compressed-unsupported`` and a warning.
Directories use blocks of erofs_dirent records (nid u64, nameoff u16, file_type u8, reserved u8).
"""

from __future__ import annotations

import stat
import struct
from typing import Any

from ..base import ExtractContext, Handler, Match, NotThisFormat, Window, read_at

EROFS_MAGIC = b"\xe2\xe1\xf5\xe0"
SB_OFF = 1024
SB_SIZE = 128
INODE_SLOT = 32
LAYOUT_PLAIN = 0
LAYOUT_COMP_FULL = 1
LAYOUT_INLINE = 2
LAYOUT_COMP_COMPACT = 3
LAYOUT_CHUNK = 4
CHUNK_INDEXES = 0x20
DIRENT = 12
MAX_DEPTH = 256
MAX_DIR_BYTES = 16 << 20
MAX_LINK = 4096
MAX_INMEM = 256 << 20
UNSUPPORTED = "erofs-compressed-unsupported"
CORRUPT = "erofs-corrupt"


class _Bad(Exception):
    """Corrupt or out-of-bounds structure."""


class _Unsupported(Exception):
    """Valid structure using a feature not decoded here."""


class _Region:
    def __init__(self, f: Any, start: int, end: int):
        self.f = f
        self.start = start
        self.size = max(0, end - start)

    def check(self, pos: int, n: int) -> None:
        if pos < 0 or n < 0 or pos + n > self.size:
            raise _Bad(f"read of {n} bytes at {pos:#x} is outside the image ({self.size:#x} bytes)")

    def read(self, pos: int, n: int) -> bytes:
        self.check(pos, n)
        self.f.seek(self.start + pos)
        data = self.f.read(n)
        if len(data) != n:
            raise _Bad("short read")
        return data

    def stream(self, pos: int, n: int) -> Window:
        self.check(pos, n)
        return Window(self.f, self.start + pos, n)


class _Erofs:
    def __init__(self, f: Any, start: int, end: int):
        self.rg = _Region(f, start, end)
        sb = self.rg.read(SB_OFF, SB_SIZE)
        if sb[:4] != EROFS_MAGIC:
            raise _Bad("bad EROFS magic")
        self.blkbits = sb[12]
        if not 9 <= self.blkbits <= 16:
            raise _Bad(f"bad block size bits {self.blkbits}")
        self.bs = 1 << self.blkbits
        self.root_nid = struct.unpack_from("<H", sb, 14)[0]
        self.blocks = struct.unpack_from("<I", sb, 36)[0]
        meta_blk = struct.unpack_from("<I", sb, 40)[0]
        self.meta = meta_blk * self.bs
        if self.meta >= self.rg.size:
            raise _Bad("metadata block address beyond the image")
        self.feature_incompat = struct.unpack_from("<I", sb, 80)[0]

    def inode(self, nid: int) -> dict[str, Any]:
        pos = self.meta + nid * INODE_SLOT
        hdr = self.rg.read(pos, INODE_SLOT)
        fmt = struct.unpack_from("<H", hdr, 0)[0]
        version = fmt & 1
        layout = (fmt >> 1) & 7
        icount = struct.unpack_from("<H", hdr, 2)[0]
        mode = struct.unpack_from("<H", hdr, 4)[0]
        if version == 0:
            size = struct.unpack_from("<I", hdr, 8)[0]
            hsz = INODE_SLOT
        else:
            hdr = self.rg.read(pos, 64)
            size = struct.unpack_from("<Q", hdr, 8)[0]
            hsz = 64
        iu = struct.unpack_from("<I", hdr, 16)[0]
        xattr = 0 if icount == 0 else 12 + 4 * (icount - 1)
        return {"nid": nid, "mode": mode, "size": size, "layout": layout, "iu": iu,
                "body": pos + hsz + xattr}

    def read_range(self, ino: dict[str, Any], pos: int, n: int) -> bytes:
        size = ino["size"]
        n = min(n, max(0, size - pos))
        if n <= 0:
            return b""
        layout, iu, bs = ino["layout"], ino["iu"], self.bs
        if layout == LAYOUT_PLAIN:
            return self.rg.read(iu * bs + pos, n)
        if layout == LAYOUT_INLINE:
            full = size - size % bs
            out = bytearray()
            p, remaining = pos, n
            while remaining > 0:
                if p < full:
                    take = min(remaining, full - p)
                    out += self.rg.read(iu * bs + p, take)
                else:
                    take = min(remaining, size - p)
                    out += self.rg.read(ino["body"] + (p - full), take)
                p += take
                remaining -= take
            return bytes(out)
        if layout == LAYOUT_CHUNK:
            fmt16 = iu & 0xFFFF
            if not fmt16 & CHUNK_INDEXES:
                raise _Unsupported("chunk-based file without an index table")
            cbits = (fmt16 & 0x1F) + self.blkbits
            if cbits > 30:
                raise _Bad("chunk size too large")
            cs = 1 << cbits
            out = bytearray()
            p, remaining = pos, n
            while remaining > 0:
                ci, off = divmod(p, cs)
                take = min(remaining, cs - off)
                idx = self.rg.read(ino["body"] + ci * 8, 8)
                dev = struct.unpack_from("<H", idx, 2)[0]
                blk = struct.unpack_from("<I", idx, 4)[0]
                if dev != 0:
                    raise _Unsupported("chunks on extra devices")
                if blk == 0xFFFFFFFF:
                    out += bytes(take)
                else:
                    out += self.rg.read(blk * bs + off, take)
                p += take
                remaining -= take
            return bytes(out)
        if layout in (LAYOUT_COMP_FULL, LAYOUT_COMP_COMPACT):
            raise _Unsupported("compressed layout (z_erofs) not decoded")
        raise _Bad(f"unknown data layout {layout}")

    def file_source(self, ino: dict[str, Any]):
        """A stream for plain files (no copy), else the bytes of the file."""
        if ino["layout"] == LAYOUT_PLAIN and ino["size"] > 0:
            return self.rg.stream(ino["iu"] * self.bs, ino["size"])
        return self.read_range(ino, 0, ino["size"])


def _dirents(ctx: ExtractContext, data: bytes, bs: int):
    out = []
    for base in range(0, len(data), bs):
        blk = data[base:base + bs]
        if len(blk) < DIRENT:
            continue
        first = struct.unpack_from("<H", blk, 8)[0]
        if first == 0 or first % DIRENT or first > len(blk):
            ctx.warn(f"bad EROFS directory block at {base:#x}")
            continue
        n = first // DIRENT
        offs = [struct.unpack_from("<H", blk, i * DIRENT + 8)[0] for i in range(n)]
        for i in range(n):
            nid = struct.unpack_from("<Q", blk, i * DIRENT)[0]
            start = offs[i]
            end = offs[i + 1] if i + 1 < n else len(blk)
            if start > end or end > len(blk):
                ctx.warn("bad EROFS directory name offsets")
                continue
            name = blk[start:end].split(b"\0", 1)[0]
            out.append((name, nid))
    return out


def _degraded(ctx: ExtractContext, rel: str, mode: int | None, ex: Exception) -> None:
    what = UNSUPPORTED if isinstance(ex, _Unsupported) else CORRUPT
    ctx.warn(f"{rel}: {ex}")
    ctx.add_other(rel, what, mode=mode)


def _emit(ctx: ExtractContext, fs: _Erofs) -> None:
    stack: list[tuple[int, str, int]] = [(fs.root_nid, "", 0)]
    seen_dirs: set[int] = set()
    while stack:
        ctx.check()
        nid, rel, depth = stack.pop()
        if depth > MAX_DEPTH:
            ctx.warn(f"directory nesting too deep at {rel}")
            continue
        try:
            ino = fs.inode(nid)
        except _Bad as ex:
            ctx.warn(f"nid {nid}: {ex}")
            continue
        mode = ino["mode"]
        kind = stat.S_IFMT(mode)
        if kind == stat.S_IFDIR:
            if nid in seen_dirs:
                ctx.warn(f"directory loop at nid {nid} ({rel or '/'})")
                continue
            seen_dirs.add(nid)
            if rel:
                ctx.add_dir(rel, mode=mode)
            try:
                if ino["size"] > MAX_DIR_BYTES:
                    raise _Bad("directory too large")
                data = fs.read_range(ino, 0, ino["size"])
            except (_Bad, _Unsupported) as ex:
                if rel:
                    _degraded(ctx, rel, mode, ex)
                else:
                    ctx.warn(f"root directory: {ex}")
                continue
            children = []
            for name, cnid in _dirents(ctx, data, fs.bs):
                if not name or name in (b".", b"..") or b"/" in name:
                    continue
                nm = name.decode("utf-8", "surrogateescape")
                children.append((cnid, f"{rel}/{nm}" if rel else nm, depth + 1))
            stack.extend(reversed(children))
            continue
        if not rel:
            continue
        try:
            if kind == stat.S_IFLNK:
                tgt = fs.read_range(ino, 0, min(ino["size"], MAX_LINK))
                ctx.add_symlink(rel, tgt.split(b"\0", 1)[0], mode=mode)
            elif kind == stat.S_IFREG:
                if ino["size"] > ctx.limits.max_file_bytes:
                    raise _Bad("file exceeds the size limit")
                if ino["size"] > MAX_INMEM and ino["layout"] != LAYOUT_PLAIN:
                    raise _Bad("file too large to assemble in memory")
                ctx.add_file(rel, fs.file_source(ino), length=ino["size"], mode=mode)
            elif kind in (stat.S_IFCHR, stat.S_IFBLK):
                ctx.add_other(rel, "device", mode=mode)
            elif kind == stat.S_IFIFO:
                ctx.add_other(rel, "fifo", mode=mode)
            elif kind == stat.S_IFSOCK:
                ctx.add_other(rel, "socket", mode=mode)
            else:
                ctx.add_other(rel, "unknown", mode=mode)
        except (_Bad, _Unsupported) as ex:
            _degraded(ctx, rel, mode, ex)


class Erofs(Handler):
    name = "erofs"
    fmt = "erofs"
    magics = [(SB_OFF, EROFS_MAGIC)]
    is_filesystem = True
    carvable = False
    priority = 60

    def probe(self, f, offset, size):
        if offset + SB_OFF + SB_SIZE > size:
            return None
        try:
            fs = _Erofs(f, offset, size)
            ino = fs.inode(fs.root_nid)
        except _Bad:
            return None
        if stat.S_IFMT(ino["mode"]) != stat.S_IFDIR:
            return None
        return self.match(offset, None, blkbits=fs.blkbits)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            f.seek(0, 2)
            fsize = f.tell()
            end = fsize if length is None else min(fsize, offset + length)
            try:
                fs = _Erofs(f, offset, end)
                ctx.meta.update({"block_size": fs.bs, "root_nid": fs.root_nid, "blocks": fs.blocks,
                                 "feature_incompat": fs.feature_incompat})
                _emit(ctx, fs)
            except (_Bad, _Unsupported) as ex:
                raise NotThisFormat(str(ex)) from ex


HANDLERS = [Erofs]
