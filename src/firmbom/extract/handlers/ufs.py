"""UFS1 / UFS2 (FFS: FreeBSD, NetBSD, OpenBSD, Juniper JunOS, old SunOS-style little/big-endian images).

The superblock sits 8192 bytes into the filesystem (UFS1, UFS2 on small media), 65536 (UFS2), 262144 (UFS2
alternate) or at 0 (floppy-sized UFS1); the magic is at +1372 (0x011954 for UFS1, 0x19540119 for UFS2) in the byte
order of the machine that made the image, so both endians are read. Cylinder group ``c`` starts at ``fpg * c`` frags
(plus the historic UFS1 cylinder offset); its inode blocks start ``iblkno`` frags after that. A UFS1 dinode is 128
bytes with 32-bit block pointers, a UFS2 dinode 256 bytes with 64-bit ones; both have 12 direct and 3 indirect
pointers, in fragment units. Directories hold ``struct direct`` records (inode, reclen, type/namlen, name). Fast
symlinks live in the pointer area of the inode. Holes (zero pointers) read as zeros. Extended attributes, snapshots
and the journal are not read.
"""

from __future__ import annotations

import stat
import struct
from pathlib import Path
from typing import Any, Iterator

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from . import _fsio

SB_RELS = (8192, 65536, 0, 262144)
MAGIC_OFF = 1372
UFS1_MAGIC, UFS2_MAGIC = 0x011954, 0x19540119
SB_READ = 1536
ROOT_INO = 2
MAX_DIR_BYTES = 64 << 20
MAX_SYMLINK = 4096
MAX_DEPTH = 512
MAX_NCG = 1 << 22
MAX_ZERO_RUN = 1 << 20
NDADDR = 12


class _Bad(Exception):
    """Corrupt or out-of-bounds structure inside an otherwise plausible filesystem."""


def _magics() -> list[tuple[int, bytes]]:
    out = []
    for rel in SB_RELS:
        for m in (UFS1_MAGIC, UFS2_MAGIC):
            for e in ("<", ">"):
                out.append((rel + MAGIC_OFF, struct.pack(e + "I", m)))
    return out


class _Ufs:
    def __init__(self, f: Any, base: int, size: int, rel: int):
        """``size`` is the end of the data in the file (absolute); ``base`` the filesystem's offset."""
        self.f = f
        self.base = base
        self.end = max(base, size)
        self.limit = self.end - base  # bytes available
        sb = read_at(f, base + rel, SB_READ)
        if len(sb) < SB_READ:
            raise _Bad("short superblock")
        magic_le = struct.unpack_from("<I", sb, MAGIC_OFF)[0]
        magic_be = struct.unpack_from(">I", sb, MAGIC_OFF)[0]
        if magic_le in (UFS1_MAGIC, UFS2_MAGIC):
            e, magic = "<", magic_le
        elif magic_be in (UFS1_MAGIC, UFS2_MAGIC):
            e, magic = ">", magic_be
        else:
            raise _Bad("no UFS magic")
        self.e = e
        self.ufs2 = magic == UFS2_MAGIC
        self.sb_rel = rel

        def i32(o: int) -> int:
            return struct.unpack_from(e + "i", sb, o)[0]

        def u32(o: int) -> int:
            return struct.unpack_from(e + "I", sb, o)[0]

        self.cblkno, self.iblkno = i32(12), i32(16)
        self.old_cgoffset, self.old_cgmask = i32(24), i32(28)
        self.ncg = u32(44)
        self.bsize, self.fsize, self.frag = i32(48), i32(52), i32(56)
        self.fragshift = i32(96)
        self.nindir, self.inopb = i32(116), i32(120)
        self.ipg, self.fpg = u32(184), i32(188)
        self.maxsymlinklen = i32(1320)
        self.inodefmt = i32(1324)
        if self.ufs2:
            self.fs_size = struct.unpack_from(e + "q", sb, 1080)[0]
        else:
            self.fs_size = i32(36)
        self.volname = sb[680:712].split(b"\0", 1)[0].decode("ascii", "replace") if self.ufs2 else ""
        self.mnt = sb[212:680].split(b"\0", 1)[0].decode("utf-8", "replace")
        self.isize = 256 if self.ufs2 else 128
        bs, fs_ = self.bsize, self.fsize
        if not (512 <= bs <= 65536) or bs & (bs - 1):
            raise _Bad(f"bad block size {bs}")
        if not (512 <= fs_ <= bs) or fs_ & (fs_ - 1) or self.frag != bs // fs_ or self.frag > 8:
            raise _Bad(f"bad fragment size {fs_}")
        if not 1 <= self.ncg <= MAX_NCG or self.ipg <= 0 or self.fpg <= 0:
            raise _Bad("bad cylinder group geometry")
        if self.inopb != bs // self.isize or self.ipg % self.inopb:
            raise _Bad("bad inodes per block")
        ptr = 8 if self.ufs2 else 4
        if self.nindir != bs // ptr:
            raise _Bad("bad indirect fan-out")
        if self.iblkno <= 0 or self.fs_size <= 0 or self.ipg > 1 << 28:
            raise _Bad("bad inode block offset")
        if (1 << self.fragshift) != self.frag:
            raise _Bad("bad fragment shift")

    # -- raw access
    def read(self, byte: int, n: int) -> bytes:
        if byte < 0 or n < 0 or byte + n > self.limit:
            raise _Bad(f"read of {n} bytes at {byte:#x} is outside the image")
        self.f.seek(self.base + byte)
        data = self.f.read(n)
        if len(data) != n:
            raise _Bad("short read")
        return data

    def cgstart(self, c: int) -> int:
        base = self.fpg * c
        if not self.ufs2:
            base += self.old_cgoffset * (c & ~self.old_cgmask & 0xFFFFFFFF)
        return base

    def inode(self, ino: int) -> dict[str, Any]:
        if ino < 1 or ino >= self.ncg * self.ipg:
            raise _Bad(f"inode {ino} out of range")
        cg, idx = divmod(ino, self.ipg)
        frag_addr = self.cgstart(cg) + self.iblkno + (idx // self.inopb << self.fragshift)
        raw = self.read(frag_addr * self.fsize + (idx % self.inopb) * self.isize, self.isize)
        e = self.e
        if self.ufs2:
            mode, nlink = struct.unpack_from(e + "Hh", raw, 0)
            size, blocks = struct.unpack_from(e + "QQ", raw, 16)
            mtime = struct.unpack_from(e + "q", raw, 40)[0]
            ptrs = list(struct.unpack_from(e + "15q", raw, 112))
            area = raw[112:232]
        else:
            mode, nlink = struct.unpack_from(e + "Hh", raw, 0)
            size = struct.unpack_from(e + "Q", raw, 8)[0]
            mtime = struct.unpack_from(e + "i", raw, 24)[0]
            blocks = struct.unpack_from(e + "I", raw, 104)[0]
            ptrs = list(struct.unpack_from(e + "15i", raw, 40))
            area = raw[40:100]
        return {"mode": mode, "nlink": nlink, "size": size, "blocks": blocks, "mtime": mtime, "ptrs": ptrs,
                "area": area}

    # -- block mapping
    def _ptr_block(self, daddr: int) -> tuple[int, ...]:
        if daddr < 0:
            raise _Bad("negative block pointer")
        raw = self.read(daddr * self.fsize, self.bsize)
        return struct.unpack(self.e + f"{self.nindir}{'q' if self.ufs2 else 'i'}", raw)

    def _indir(self, daddr: int, level: int, want: int) -> Iterator[tuple[int, int]]:
        if daddr == 0:
            yield 0, want
            return
        ptrs = self._ptr_block(daddr)
        sub = self.nindir ** (level - 1)
        for p in ptrs:
            if want <= 0:
                return
            take = min(sub, want)
            if level == 1:
                yield p, 1
            else:
                yield from self._indir(p, level - 1, take)
            want -= take

    def runs(self, ptrs: list[int], nblk: int) -> Iterator[tuple[int, int]]:
        """(daddr, blocks) for logical blocks 0..nblk-1; daddr 0 is a hole of that many blocks."""
        n = 0
        for i in range(NDADDR):
            if n >= nblk:
                return
            yield ptrs[i], 1
            n += 1
        span = 1
        for lvl in (1, 2, 3):
            span *= self.nindir
            if n >= nblk:
                return
            take = min(span, nblk - n)
            yield from self._indir(ptrs[NDADDR + lvl - 1], lvl, take)
            n += take

    def data(self, node: dict[str, Any], ctx: ExtractContext, name: str) -> Iterator[bytes]:
        size = node["size"]
        left = size
        nblk = -(-size // self.bsize)
        try:
            for daddr, run in self.runs(node["ptrs"], nblk):
                if left <= 0:
                    return
                if daddr == 0:
                    z = min(run * self.bsize, left)
                    left -= z
                    while z > 0:
                        k = min(z, MAX_ZERO_RUN)
                        yield bytes(k)
                        z -= k
                    continue
                want = min(self.bsize, left)
                yield self.read(daddr * self.fsize, want)
                left -= want
        except _Bad as ex:
            ctx.warn(f"{name}: data truncated: {ex}")

    def read_all(self, node: dict[str, Any], limit: int) -> bytes:
        if node["size"] > limit:
            raise _Bad(f"size {node['size']} over limit")
        chunks = []
        left = node["size"]
        for daddr, run in self.runs(node["ptrs"], -(-left // self.bsize)):
            if left <= 0:
                break
            want = min(self.bsize * run, left)
            chunks.append(bytes(want) if daddr == 0 else self.read(daddr * self.fsize, min(self.bsize, want)))
            left -= want
        return b"".join(chunks)[: node["size"]]


def _find_sb(f: Any, base: int, end: int) -> int | None:
    for rel in SB_RELS:
        raw = read_at(f, base + rel + MAGIC_OFF, 4)
        if len(raw) == 4 and (struct.unpack("<I", raw)[0] in (UFS1_MAGIC, UFS2_MAGIC)
                              or struct.unpack(">I", raw)[0] in (UFS1_MAGIC, UFS2_MAGIC)):
            try:
                fs = _Ufs(f, base, end, rel)
                root = fs.inode(ROOT_INO)
            except (_Bad, struct.error):
                continue
            if stat.S_IFMT(root["mode"]) == stat.S_IFDIR and root["size"] > 0:
                return rel
    return None


def _decode(b: bytes) -> str:
    return b.decode("utf-8", "surrogateescape")


def _entries(fs: _Ufs, raw: bytes) -> Iterator[tuple[int, int, bytes]]:
    """(inode, d_type, name) of the live records in directory data (512-byte DIRBLKSIZ chunks)."""
    # the old record (u16 namlen) is UFS1 little-endian only: by the superblock's inode format when that says so,
    # else (Solaris keeps other data in that field) by the record itself, as a new record never has namlen 0
    old_le = not fs.ufs2 and fs.e == "<" and fs.inodefmt < 2
    for chunk in range(0, len(raw), 512):
        blk = raw[chunk: chunk + 512]
        pos = 0
        while pos + 8 <= len(blk):
            ino, reclen = struct.unpack_from(fs.e + "IH", blk, pos)
            if reclen < 8 or reclen & 3 or pos + reclen > len(blk):
                break
            if old_le or (not fs.ufs2 and fs.e == "<" and blk[pos + 7] == 0 and blk[pos + 6]):
                namlen, dtype = struct.unpack_from(fs.e + "H", blk, pos + 6)[0], 0
            else:
                dtype, namlen = blk[pos + 6], blk[pos + 7]
            if ino and namlen and 8 + namlen <= reclen:
                yield ino, dtype, blk[pos + 8: pos + 8 + namlen]
            pos += reclen


def _emit(ctx: ExtractContext, fs: _Ufs) -> None:
    stack: list[tuple[int, str, int]] = [(ROOT_INO, "", 0)]
    seen: set[int] = set()
    while stack:
        ctx.check()
        ino_n, rel, depth = stack.pop()
        if depth > MAX_DEPTH:
            ctx.warn(f"directory nesting too deep at {rel}")
            continue
        try:
            node = fs.inode(ino_n)
        except _Bad as ex:
            ctx.warn(f"inode {ino_n}: {ex}")
            continue
        mode = node["mode"]
        kind = stat.S_IFMT(mode)
        meta = {"mtime": node["mtime"]}
        if kind == stat.S_IFDIR:
            if ino_n in seen:
                ctx.warn(f"directory loop at inode {ino_n} ({rel or '/'})")
                continue
            seen.add(ino_n)
            if rel:
                ctx.add_dir(rel, mode=mode & 0o7777)
            try:
                raw = fs.read_all(node, MAX_DIR_BYTES)
            except _Bad as ex:
                ctx.warn(f"directory {rel or '/'}: {ex}")
                continue
            kids = []
            for cino, _t, name in _entries(fs, raw):
                if b"/" in name or b"\0" in name or name in (b".", b".."):
                    continue
                nm = _decode(name)
                kids.append((cino, f"{rel}/{nm}" if rel else nm, depth + 1))
            stack.extend(reversed(kids))
            continue
        if not rel:
            continue
        if kind == stat.S_IFLNK:
            size = node["size"]
            try:
                if size <= len(node["area"]) and (size < fs.maxsymlinklen or node["blocks"] == 0):
                    tgt = node["area"][:size]
                else:
                    tgt = fs.read_all(node, MAX_SYMLINK)
            except _Bad as ex:
                ctx.warn(f"symlink {rel}: {ex}")
                ctx.add_other(rel, "truncated", mode=mode & 0o7777)
                continue
            ctx.add_symlink(rel, tgt.split(b"\0", 1)[0], mode=mode & 0o7777, meta=meta)
        elif kind == stat.S_IFREG:
            _fsio.add_stream(ctx, rel, node["size"], fs.data(node, ctx, rel), mode=mode & 0o7777, meta=meta)
        else:
            what = {stat.S_IFCHR: "device", stat.S_IFBLK: "device", stat.S_IFIFO: "fifo",
                    stat.S_IFSOCK: "socket"}.get(kind, "unknown")
            ctx.add_other(rel, what, mode=mode & 0o7777)


class Ufs(Handler):
    name = "ufs"
    fmt = "ufs"
    magics = _magics()
    is_filesystem = True
    priority = 52

    def probe(self, f, offset, size):
        rel = _find_sb(f, offset, size)
        if rel is None:
            return None
        fs = _Ufs(f, offset, size, rel)
        length = fs.fs_size * fs.fsize
        if not 0 < length <= size - offset:
            length = None
        return self.match(offset, length, sb_rel=rel, ufs2=fs.ufs2)

    def extract(self, src: Path, offset: int, length: int | None, ctx: ExtractContext, m: Match) -> None:
        with open(src, "rb") as f:
            f.seek(0, 2)
            fsize = f.tell()
            end = fsize if length is None else min(fsize, offset + length)
            rel = _find_sb(f, offset, end)
            if rel is None:
                raise NotThisFormat("no valid UFS superblock")
            try:
                fs = _Ufs(f, offset, end, rel)
            except _Bad as ex:
                raise NotThisFormat(str(ex)) from ex
            ctx.meta.update({"version": 2 if fs.ufs2 else 1, "block_size": fs.bsize, "fragment_size": fs.fsize,
                             "endianness": "big" if fs.e == ">" else "little", "cylinder_groups": fs.ncg,
                             "superblock_offset": rel})
            if fs.volname:
                ctx.meta["volume_name"] = fs.volname
            if fs.mnt:
                ctx.meta["last_mount"] = fs.mnt
            try:
                _emit(ctx, fs)
            except (_Bad, OSError, struct.error) as ex:
                if not ctx.entries:
                    raise NotThisFormat(f"ufs: {ex}") from ex
                ctx.warn(f"ufs tree truncated: {ex}")


HANDLERS = [Ufs]
