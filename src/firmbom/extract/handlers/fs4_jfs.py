"""JFS (IBM Journaled File System, the Linux ``jfs`` driver's on-disk format), read-only, no log replay.

Layout from the field lists of jfsutils / the kernel's ``fs/jfs/jfs_superblock.h``, ``jfs_dinode.h``, ``jfs_imap.h``,
``jfs_xtree.h``, ``jfs_dtree.h`` (https://jfs.sourceforge.net/ and https://www.kernel.org/doc/html/latest/
filesystems/jfs.html), checked against images the Linux driver wrote; no code was copied.

Superblock at 32 KiB ("JFS1"): block size, pbsize, aggregate size. The aggregate inode table (AIT) is a 16 KiB
extent at a fixed byte offset (0xB000; a secondary copy is named by the superblock) of 32 512-byte inodes; its inode
16 is the fileset inode-allocation-map file. That file holds a control page followed by 4 KiB IAG pages; an IAG
lists the 32-inode extents (``inoext``, 128 of them) of 4096 inode numbers. A disk inode (512 bytes) has the mode / size /
times in its first 128 bytes and, at offset 224, either an xtree root (file data: a B+-tree of extents "xad": 40-bit
logical block, 24-bit length, 40-bit physical block) or a dtree root (directory: 32-byte slots with a sorted index
table, names in UTF-16, long names chained through slots). Short symlinks (< 256 bytes) are stored in the inode at
offset 256. Fileset inode 2 is the root directory.

The log (journal) is not replayed: a volume that was not unmounted cleanly is read as it lies on disk (with a
warning). Compressed extents (never written by Linux) and extended attributes / ACLs are not read.
"""

from __future__ import annotations

import stat
import struct
from pathlib import Path
from typing import Any, Iterator

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from .fs4_util import add_sparse_stream
from .fs_util import Reader

SB_OFF = 0x8000
AIT_OFF = 0xB000
INODE_SIZE = 512
ROOT_INO = 2
FILESYSTEM_I = 16
PAGE = 4096
XT_LEAF, XT_INTERNAL = 0x02, 0x04
XAD_NOTRECORDED, XAD_COMPRESSED = 0x08, 0x04
MAX_DEPTH = 256
MAX_SYMLINK = 4096
MAX_TREE_PAGES = 1 << 20


class _Bad(Exception):
    """Corrupt or out-of-bounds structure inside an otherwise plausible JFS volume."""


def parse_sb(raw: bytes) -> dict[str, Any] | None:
    if len(raw) < 128 or raw[:4] != b"JFS1":
        return None
    version, nblocks, bsize, l2bsize, l2bfactor, pbsize, l2pbsize = struct.unpack_from("<IqiHHiH", raw, 4)
    if version not in (1, 2) or bsize not in (512, 1024, 2048, 4096) or bsize != 1 << l2bsize:
        return None
    if pbsize < 512 or pbsize != 1 << l2pbsize or bsize != pbsize << l2bfactor or nblocks <= 0:
        return None
    state = struct.unpack_from("<I", raw, 40)[0]
    la, ln = struct.unpack_from("<II", raw, 48)
    # the aggregate proper ends at s_size; the inline log and the fsck work area sit after it, inside the image
    total = nblocks * pbsize
    for o in (72, 80):
        n, a = _pxd(raw, o)
        total = max(total, (a + n) * bsize) if a and n and (a + n) * bsize <= total + (64 << 20) else total
    return {"version": version, "bsize": bsize, "pbsize": pbsize, "size": total, "state": state,
            "label": raw[101:112].split(b"\0", 1)[0].decode("latin-1"), "ait2": ((la >> 24) << 32 | ln, la & 0xFFFFFF)}


def _pxd(raw: bytes, off: int) -> tuple[int, int]:
    """(length in blocks, block address) of an on-disk pxd / the location half of an xad."""
    la, a2 = struct.unpack_from("<II", raw, off)
    return la & 0xFFFFFF, (la >> 24) << 32 | a2


class _Jfs(Reader):
    def __init__(self, f: Any, base: int, end: int, sb: dict[str, Any]):
        super().__init__(f, base, end, _Bad)
        self.sb, self.bs = sb, sb["bsize"]
        self.imap: list[tuple[int, int, int, int]] = []  # extents of the fileset inode map file
        self.inodes: dict[int, dict[str, Any]] = {}
        self.pages = 0

    def blocks(self, addr: int, n: int) -> bytes:
        return self.read(addr * self.bs, n)

    # -- inodes --------------------------------------------------------------------------------------
    @staticmethod
    def decode(raw: bytes, ino: int) -> dict[str, Any]:
        number = struct.unpack_from("<I", raw, 8)[0]
        if number != ino:
            raise _Bad(f"inode {ino} slot holds inode {number}")
        size, nblocks, nlink, uid, gid, mode = struct.unpack_from("<QQIIII", raw, 24)
        return {"ino": ino, "size": size, "nblocks": nblocks, "nlink": nlink, "mode": mode & 0xFFFF,
                "mtime": struct.unpack_from("<I", raw, 80)[0], "raw": raw}

    def aggregate_inode(self, ino: int) -> dict[str, Any]:
        """Aggregate inode ``ino`` from the primary table, else from the secondary copy."""
        errs = []
        for off in (AIT_OFF, self.sb["ait2"][0] * self.bs):
            try:
                if off:
                    return self.decode(self.read(off + ino * INODE_SIZE, INODE_SIZE), ino)
            except _Bad as ex:
                errs.append(str(ex))
        raise _Bad("aggregate inode table unreadable: " + "; ".join(errs))

    def load_imap(self) -> None:
        ino = self.aggregate_inode(FILESYSTEM_I)
        self.imap = self.extents(ino)

    def inode(self, n: int) -> dict[str, Any]:
        got = self.inodes.get(n)
        if got is not None:
            return got
        iagno, extno = n >> 12, (n & 4095) >> 5
        iag = b"".join(self.file_bytes(self.imap, (iagno + 1) * PAGE, PAGE))
        if len(iag) < PAGE or struct.unpack_from("<I", iag, 8)[0] != iagno:
            raise _Bad(f"no inode group {iagno}")
        ln, addr = _pxd(iag, 3072 + 8 * extno)
        if ln == 0 or addr == 0:
            raise _Bad(f"inode {n} is not allocated")
        got = self.decode(self.blocks(addr, ln * self.bs)[(n & 31) * INODE_SIZE:(n & 31) * INODE_SIZE + INODE_SIZE], n)
        self.inodes[n] = got
        return got

    # -- xtree ---------------------------------------------------------------------------------------
    def extents(self, ino: dict[str, Any]) -> list[tuple[int, int, int, int]]:
        """Sorted (logical block, length, physical block, flags) of a file's extents."""
        out: list[tuple[int, int, int, int]] = []
        stack = [(ino["raw"][224:224 + 288], 0)]
        seen: set[int] = set()
        while stack:
            page, depth = stack.pop()
            self.pages += 1
            if self.pages > MAX_TREE_PAGES or depth > 8:
                raise _Bad("xtree too deep or too large")
            flag, nextindex, maxentry = page[16], *struct.unpack_from("<HH", page, 18)
            if not 2 <= nextindex <= maxentry or maxentry * 16 > len(page) or not flag & (XT_LEAF | XT_INTERNAL):
                raise _Bad("bad xtree page")
            kids = []
            for i in range(2, nextindex):
                o = 16 * i
                xflag = page[o]
                off = page[o + 3] << 32 | struct.unpack_from("<I", page, o + 4)[0]
                ln, addr = _pxd(page, o + 8)
                if ln == 0:
                    raise _Bad("zero-length extent")
                if flag & XT_LEAF:
                    out.append((off, ln, addr, xflag))
                else:
                    if addr in seen:
                        raise _Bad("xtree page reused")
                    seen.add(addr)
                    kids.append((self.read(addr * self.bs, PAGE), depth + 1))
            stack.extend(reversed(kids))
        out.sort()
        return out

    def file_bytes(self, ext: list[tuple[int, int, int, int]], start: int, n: int) -> Iterator[bytes]:
        """``n`` bytes of file content from byte ``start`` (holes and unrecorded extents are zeros)."""
        bs, pos, end = self.bs, start, start + n
        for off, ln, addr, flag in ext:
            a, b = off * bs, (off + ln) * bs
            if b <= pos:
                continue
            if a >= end:
                break
            if a > pos:
                yield bytes(a - pos)
                pos = a
            take = min(b, end) - pos
            if flag & XAD_NOTRECORDED:
                yield bytes(take)
            else:
                yield self.read(addr * bs + (pos - a), take)
            pos += take
        if pos < end:
            yield bytes(end - pos)

    def content(self, ino: dict[str, Any], ctx: ExtractContext | None, name: str) -> Iterator[bytes]:
        try:
            ext = self.extents(ino)
            if any(e[3] & XAD_COMPRESSED for e in ext) and ctx is not None:
                ctx.warn(f"{name}: compressed extents are not supported; read as stored")
            size, pos = ino["size"], 0
            while pos < size:
                n = min(1 << 20, size - pos)
                yield from self.file_bytes(ext, pos, n)
                pos += n
        except _Bad as ex:
            if ctx is not None:
                ctx.warn(f"{name}: data truncated: {ex}")

    # -- directories ---------------------------------------------------------------------------------
    def entries(self, d: dict[str, Any]) -> Iterator[tuple[str, int]]:
        raw = d["raw"]
        root = raw[224:224 + 288]
        stack: list[tuple[bytes, bool, int]] = [(root, True, 0)]
        seen: set[int] = set()
        while stack:
            page, is_root, depth = stack.pop()
            self.pages += 1
            if self.pages > MAX_TREE_PAGES or depth > 16:
                raise _Bad("dtree too deep or too large")
            flag = page[16]
            if is_root:
                nextindex, stbl_at = page[17], 24
            else:
                nextindex, stbl_at = page[17], page[21] * 32
            nslots = len(page) // 32
            if nextindex > 128 or stbl_at + nextindex > len(page) or not flag & (XT_LEAF | XT_INTERNAL):
                raise _Bad("bad dtree page")
            kids = []
            for k in range(nextindex):
                s = page[stbl_at + k]
                if s == 0 or s >= nslots:
                    raise _Bad("bad dtree slot")
                if flag & XT_LEAF:
                    ino, nxt, namlen = struct.unpack_from("<IbB", page, 32 * s)
                    chars = bytearray(page[32 * s + 6:32 * s + 28][:2 * min(namlen, 11)])
                    left, hops = namlen - 11, 0
                    while left > 0:
                        if nxt <= 0 or nxt >= nslots or hops > 32:
                            raise _Bad("bad dtree name chain")
                        chars += page[32 * nxt + 2:32 * nxt + 32][:2 * min(left, 15)]
                        nxt = struct.unpack_from("<b", page, 32 * nxt)[0]
                        left -= 15
                        hops += 1
                    yield bytes(chars).decode("utf-16-le", "surrogatepass"), ino
                else:
                    ln, addr = _pxd(page, 32 * s)
                    if ln == 0 or addr in seen:
                        raise _Bad("bad or reused dtree child")
                    seen.add(addr)
                    kids.append((self.read(addr * self.bs, PAGE), False, depth + 1))
            stack.extend(reversed(kids))


def _emit(ctx: ExtractContext, fs: _Jfs) -> None:
    root = fs.inode(ROOT_INO)
    if stat.S_IFMT(root["mode"]) != stat.S_IFDIR:
        raise _Bad("root inode is not a directory")
    stack: list[tuple[dict[str, Any], str, int]] = [(root, "", 0)]
    seen: set[int] = set()
    while stack:
        ctx.check()
        st, rel, depth = stack.pop()
        mode, kind = st["mode"], stat.S_IFMT(st["mode"])
        meta = {"mtime": st["mtime"]}
        if kind == stat.S_IFDIR:
            if st["ino"] in seen or depth > MAX_DEPTH:
                ctx.warn(f"directory loop or nesting too deep at {rel or '/'}")
                continue
            seen.add(st["ino"])
            if rel:
                ctx.add_dir(rel, mode=mode & 0o7777)
            kids = []
            try:
                for nm, ino in fs.entries(st):
                    if not nm or "/" in nm or nm in (".", ".."):
                        continue
                    try:
                        kids.append((fs.inode(ino), f"{rel}/{nm}" if rel else nm, depth + 1))
                    except _Bad as ex:
                        ctx.warn(f"{rel}/{nm}: {ex}")
            except _Bad as ex:
                ctx.warn(f"directory {rel or '/'}: {ex}")
            stack.extend(reversed(kids))
        elif kind == stat.S_IFLNK:
            try:
                if st["size"] > MAX_SYMLINK:
                    raise _Bad("symlink too long")
                if st["size"] < 256 and not st["nblocks"]:
                    tgt = st["raw"][256:256 + st["size"]]
                else:
                    tgt = b"".join(fs.content(st, None, rel))
                    if len(tgt) < st["size"]:
                        raise _Bad("short symlink")
            except _Bad as ex:
                ctx.warn(f"symlink {rel}: {ex}")
                ctx.add_other(rel, "truncated", mode=mode & 0o7777)
                continue
            ctx.add_symlink(rel, tgt.split(b"\0", 1)[0], mode=mode & 0o7777, meta=meta)
        elif kind == stat.S_IFREG:
            try:
                mapped = sum(e[1] for e in fs.extents(st) if not e[3] & XAD_NOTRECORDED) * fs.bs
            except _Bad:
                mapped = 0
            add_sparse_stream(ctx, rel, st["size"], mapped, fs.content(st, ctx, rel), mode=mode & 0o7777, meta=meta)
        else:
            what = {stat.S_IFCHR: "device", stat.S_IFBLK: "device", stat.S_IFIFO: "fifo",
                    stat.S_IFSOCK: "socket"}.get(kind, "unknown")
            ctx.add_other(rel, what, mode=mode & 0o7777)


class Jfs(Handler):
    name = "jfs"
    fmt = "jfs"
    magics = [(SB_OFF, b"JFS1")]
    is_filesystem = True
    carvable = False
    priority = 47

    def probe(self, f, offset, size):
        sb = parse_sb(read_at(f, offset + SB_OFF, 128))
        if sb is None:
            return None
        total = sb["size"]
        return self.match(offset, total if total <= size - offset else None, version=sb["version"],
                          block_size=sb["bsize"], size_bytes=total)

    def extract(self, src: Path, offset: int, length: int | None, ctx: ExtractContext, m: Match) -> None:
        with open(src, "rb") as f:
            f.seek(0, 2)
            fsize = f.tell()
            end = fsize if length is None else min(fsize, offset + length)
            sb = parse_sb(read_at(f, offset + SB_OFF, 128))
            if sb is None:
                raise NotThisFormat("jfs: no valid superblock")
            ctx.meta.update({"block_size": sb["bsize"], "label": sb["label"], "jfs_version": sb["version"],
                             "state": sb["state"]})
            fs = _Jfs(f, offset, end, sb)
            if sb["size"] > fs.limit:
                ctx.warn("jfs: image is shorter than the file system it describes")
            if sb["state"] != 0:
                ctx.warn(f"jfs: volume state {sb['state']:#x} (not cleanly unmounted); the log is not replayed")
            try:
                fs.load_imap()
                _emit(ctx, fs)
            except (_Bad, OSError, struct.error) as ex:
                if ctx.entries:
                    ctx.warn(f"jfs tree truncated: {ex}")
                    return
                ctx.add_other("jfs-volume", "jfs")
                ctx.warn(f"jfs: volume {sb['label']!r} not read: {ex}")


HANDLERS = [Jfs]
