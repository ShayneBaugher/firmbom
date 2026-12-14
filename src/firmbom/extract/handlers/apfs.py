"""APFS containers (macOS 10.13+ disk images, installers, iOS/macOS firmware volumes), read-only.

Read path: the container superblock ("NXSB", little-endian; the newest valid copy in the checkpoint descriptor
area wins), the container object map (virtual oid, xid -> physical block), each volume superblock ("APSB"), the
volume's object map, then the file-system B-tree. Its records, keyed by (object id, type), give inodes, directory
records, extended attributes and file extents. Handled: directories, files (extents, holes as zeros), symlinks
(the ``com.apple.fs.symlink`` xattr), hard links (directory records point at the shared inode), decmpfs
compressed files (zlib, LZVN, LZFSE; inline or in the resource fork). Sealed volumes and volumes with snapshots are
read through their current tree. Each volume becomes a directory named after the volume. Encrypted volumes are
reported and skipped.
"""

from __future__ import annotations

import struct
import zlib
from typing import Iterator

from ..base import Handler, NotThisFormat, read_at
from ._applecomp import AppleCompError
from ._fsio import MAX_DEPTH, add_stream, fit
from .hfsplus import _decmpfs
from .partitions import file_end

MAX_ITEMS = 3_000_000
MAX_TREE_DEPTH = 24
ROOT_DIR = 2
T_INODE, T_XATTR, T_FILE_EXTENT, T_DIR_REC = 3, 4, 8, 9
UF_COMPRESSED = 0x20
SYMLINK_XATTR = "com.apple.fs.symlink"
DECMPFS_XATTR = "com.apple.decmpfs"
RSRC_XATTR = "com.apple.ResourceFork"


class _Bad(Exception):
    pass


def fletcher64(b: bytes) -> int:
    m = 0xFFFFFFFF
    s1 = s2 = 0
    for w in struct.unpack(f"<{len(b) // 4}I", b):
        s1 = (s1 + w) % m
        s2 = (s2 + s1) % m
    lo = m - ((s1 + s2) % m)
    hi = m - ((s1 + lo) % m)
    return (hi << 32) | lo


def _sb_ok(b: bytes) -> bool:
    return len(b) >= 4096 and b[32:36] == b"NXSB" and struct.unpack_from("<Q", b, 0)[0] == fletcher64(b[8:])


def _nx_header(f, base: int) -> tuple[int, int]:
    b = read_at(f, base, 64)
    if len(b) < 64 or b[32:36] != b"NXSB":
        raise NotThisFormat("no NX superblock")
    bs, blocks = struct.unpack_from("<IQ", b, 36)
    if bs < 4096 or bs > 65536 or bs & (bs - 1) or blocks == 0:
        raise NotThisFormat("implausible NX superblock")
    return bs, blocks


class _Container:
    def __init__(self, f, base: int, end: int):
        self.f, self.base, self.end = f, base, end
        self.bs, self.blocks = _nx_header(f, base)

    def block(self, n: int) -> bytes:
        if n < 0 or n >= self.blocks:
            raise _Bad(f"block {n} outside the container")
        pos = self.base + n * self.bs
        b = read_at(self.f, pos, self.bs)
        if len(b) < self.bs:
            raise _Bad(f"block {n} lies past the end of the image")
        return b

    def superblock(self) -> bytes:
        best = self.block(0)
        best_x = struct.unpack_from("<Q", best, 16)[0] if _sb_ok(best) else -1
        if len(best) >= 120:
            desc_blocks = struct.unpack_from("<I", best, 104)[0] & 0x7FFFFFFF
            desc_base = struct.unpack_from("<Q", best, 112)[0]
            if not desc_base >> 63:
                for i in range(min(desc_blocks, 4096)):
                    try:
                        b = self.block(desc_base + i)
                    except _Bad:
                        break
                    if b[32:36] == b"NXSB" and _sb_ok(b):
                        x = struct.unpack_from("<Q", b, 16)[0]
                        if x > best_x:
                            best, best_x = b, x
        return best

    def nodes(self, root: int, resolve) -> Iterator[tuple[bytes, bytes, int]]:
        """Leaf records (key, value, level 0) of a B-tree whose child pointers go through ``resolve``."""
        stack = [(root, 0)]
        seen: set[int] = set()
        while stack:
            blk, depth = stack.pop()
            if depth > MAX_TREE_DEPTH or blk in seen:
                raise _Bad("B-tree too deep or cyclic")
            seen.add(blk)
            b = self.block(blk)
            flags, level, nkeys, toc_off, toc_len = struct.unpack_from("<HHIHH", b, 32)
            if nkeys > self.bs // 4:
                raise _Bad("B-tree node key count")
            fixed = flags & 4
            leaf = flags & 2
            toc = 56 + toc_off
            kbase = toc + toc_len
            vend = self.bs - (40 if flags & 1 else 0)
            kids = []
            for i in range(nkeys):
                if fixed:
                    ko, vo = struct.unpack_from("<HH", b, toc + 4 * i)
                    kl, vl = 16, (16 if leaf else 8)
                else:
                    ko, kl, vo, vl = struct.unpack_from("<HHHH", b, toc + 8 * i)
                    if not leaf:
                        vl = 8
                if vo == 0xFFFF or kbase + ko + kl > len(b) or vend - vo < 0:
                    continue
                key = b[kbase + ko:kbase + ko + kl]
                val = b[vend - vo:vend - vo + vl]
                if leaf:
                    yield key, val, 0
                else:
                    kids.append(resolve(struct.unpack_from("<Q", val, 0)[0]))
            for k in reversed(kids):
                stack.append((k, depth + 1))

    def omap(self, oid: int) -> dict[int, list[tuple[int, int]]]:
        """Object map at physical block ``oid``: virtual oid -> [(xid, paddr)]."""
        b = self.block(oid)
        tree = struct.unpack_from("<Q", b, 48)[0]
        out: dict[int, list[tuple[int, int]]] = {}
        n = 0
        for key, val, _l in self.nodes(tree, lambda x: x):
            if len(key) < 16 or len(val) < 16:
                continue
            o, x = struct.unpack_from("<QQ", key, 0)
            fl, _sz, paddr = struct.unpack_from("<IIQ", val, 0)
            if fl & 1:
                continue
            out.setdefault(o, []).append((x, paddr))
            n += 1
            if n > MAX_ITEMS:
                raise _Bad("object map too large")
        return out


def _lookup(om: dict, oid: int, xid: int) -> int:
    best = None
    for x, p in om.get(oid, ()):
        if x <= xid and (best is None or x > best[0]):
            best = (x, p)
    if best is None:
        raise _Bad(f"object {oid} not in the object map")
    return best[1]


class Apfs(Handler):
    name = "apfs"
    magics = [(32, b"NXSB")]
    is_filesystem = True
    carvable = False
    priority = 55

    def probe(self, f, offset, size):
        try:
            bs, blocks = _nx_header(f, offset)
        except (NotThisFormat, struct.error):
            return None
        return self.match(offset, min(bs * blocks, size - offset), block_size=bs, blocks=blocks)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = file_end(f, offset, length)
            c = _Container(f, offset, end)
            try:
                self._extract(c, ctx)
            except (_Bad, struct.error, IndexError, ValueError, OSError, zlib.error) as ex:
                if not ctx.entries:
                    raise NotThisFormat(f"apfs: {ex}") from ex
                ctx.warn(f"apfs tree truncated: {ex}")

    def _extract(self, c: _Container, ctx) -> None:
        sb = c.superblock()
        xid = struct.unpack_from("<Q", sb, 16)[0]
        omap_oid = struct.unpack_from("<Q", sb, 160)[0]
        fs_oids = [o for o in struct.unpack_from("<100Q", sb, 184) if o]
        com = c.omap(omap_oid)
        ctx.meta["apfs"] = {"block_size": c.bs, "blocks": c.blocks, "volumes": len(fs_oids), "xid": xid}
        vols = []
        for oid in fs_oids:
            try:
                vb = c.block(_lookup(com, oid, xid))
            except _Bad as ex:
                ctx.warn(f"apfs: volume object {oid}: {ex}")
                continue
            if vb[32:36] != b"APSB":
                ctx.warn(f"apfs: volume object {oid} is not a volume superblock")
                continue
            name = vb[704:960].split(b"\0")[0].decode("utf-8", "replace") or f"volume{len(vols) + 1}"
            vols.append((name.replace("/", "_"), vb))
        if not vols:
            raise _Bad("no volumes")
        for name, vb in vols:
            ctx.check()
            fs_flags = struct.unpack_from("<Q", vb, 264)[0]
            if not fs_flags & 1:
                ctx.add_dir(name)
                ctx.add_other(f"{name}/encrypted-volume", "apfs-encrypted")
                ctx.warn(f"apfs: volume {name!r} is encrypted; not read")
                continue
            try:
                self._volume(c, ctx, name, vb)
            except (_Bad, struct.error, IndexError, ValueError) as ex:
                ctx.warn(f"apfs: volume {name!r}: {ex}")

    def _volume(self, c: _Container, ctx, name: str, vb: bytes) -> None:
        vxid = struct.unpack_from("<Q", vb, 16)[0]
        vom_oid, root_oid = struct.unpack_from("<QQ", vb, 128)
        incompat = struct.unpack_from("<Q", vb, 56)[0]
        vom = c.omap(vom_oid)
        root = _lookup(vom, root_oid, vxid)
        inodes: dict[int, tuple] = {}
        kids: dict[int, list[tuple[str, int, int]]] = {}
        exts: dict[int, list[tuple[int, int, int]]] = {}
        xattrs: dict[int, dict[str, tuple]] = {}
        n = 0
        for key, val, _l in c.nodes(root, lambda o: _lookup(vom, o, vxid)):
            if len(key) < 8:
                continue
            h = struct.unpack_from("<Q", key, 0)[0]
            oid, typ = h & 0x0FFFFFFFFFFFFFFF, h >> 60
            n += 1
            if n > MAX_ITEMS:
                ctx.warn("apfs: record limit reached")
                break
            if n & 0xFFF == 0:
                ctx.check()
            if typ == T_INODE and len(val) >= 92:
                parent, private = struct.unpack_from("<QQ", val, 0)
                bsd = struct.unpack_from("<I", val, 68)[0]
                mode = struct.unpack_from("<H", val, 80)[0]
                size = None
                xf = val[92:]
                if len(xf) >= 4:
                    cnt, used = struct.unpack_from("<HH", xf, 0)
                    doff = 4 + 4 * cnt
                    for i in range(min(cnt, 32)):
                        xt, _xfl, xs = struct.unpack_from("<BBH", xf, 4 + 4 * i)
                        if xt == 8 and xs >= 8 and doff + 8 <= len(xf):
                            size = struct.unpack_from("<Q", xf, doff)[0]
                        doff += (xs + 7) & ~7
                inodes[oid] = (parent, private, mode, bsd, size)
            elif typ == T_DIR_REC and len(val) >= 18:
                nm = self._drec_name(key)
                if nm is None:
                    continue
                fid, _date, fl = struct.unpack_from("<QQH", val, 0)
                kids.setdefault(oid, []).append((nm, fid, fl & 0xF))
            elif typ == T_FILE_EXTENT and len(val) >= 16:
                la = struct.unpack_from("<Q", key, 8)[0]
                lf, pb = struct.unpack_from("<QQ", val, 0)
                exts.setdefault(oid, []).append((la, lf & ((1 << 56) - 1), pb))
            elif typ == T_XATTR and len(key) >= 10 and len(val) >= 4:
                nl = struct.unpack_from("<H", key, 8)[0]
                an = key[10:10 + nl].split(b"\0")[0].decode("utf-8", "replace")
                if an in (SYMLINK_XATTR, DECMPFS_XATTR, RSRC_XATTR):
                    fl, dl = struct.unpack_from("<HH", val, 0)
                    if fl & 2:
                        xattrs.setdefault(oid, {})[an] = ("inline", val[4:4 + dl])
                    elif fl & 1 and len(val) >= 4 + 8 + 8:
                        xoid, xsize = struct.unpack_from("<QQ", val, 4)
                        xattrs.setdefault(oid, {})[an] = ("stream", xoid, xsize)
        ctx.add_dir(name)
        stack = [(ROOT_DIR, name, 0)]
        seen = {ROOT_DIR}
        while stack:
            ctx.check()
            did, prefix, depth = stack.pop()
            if depth > MAX_DEPTH:
                ctx.warn("apfs: directory depth limit")
                continue
            for nm, fid, dtype in kids.get(did, []):
                rel = f"{prefix}/{nm.replace('/', '_')}"
                ino = inodes.get(fid)
                mode = (ino[2] if ino else 0)
                if dtype == 4 or (mode & 0o170000) == 0o040000:
                    ctx.add_dir(rel, mode & 0o7777 or None)
                    if fid not in seen:
                        seen.add(fid)
                        stack.append((fid, rel, depth + 1))
                    continue
                self._file(c, ctx, rel, fid, ino, dtype, exts, xattrs)
        ctx.meta["apfs"].setdefault("sealed", [])
        if incompat & 0x20:
            ctx.meta["apfs"]["sealed"].append(name)

    @staticmethod
    def _drec_name(key: bytes) -> str | None:
        if len(key) >= 12:
            nl = struct.unpack_from("<I", key, 8)[0] & 0x3FF
            if 12 + nl == len(key) or (nl and 12 + nl <= len(key) and key[12 + nl - 1] == 0):
                return key[12:12 + nl].split(b"\0")[0].decode("utf-8", "replace")
        if len(key) >= 10:
            nl = struct.unpack_from("<H", key, 8)[0]
            return key[10:10 + nl].split(b"\0")[0].decode("utf-8", "replace")
        return None

    def _stream(self, c: _Container, extents: list[tuple[int, int, int]], size: int) -> Iterator[bytes]:
        pos = 0
        for la, ln, pb in sorted(extents):
            if pos >= size:
                return
            if la > pos:
                gap = min(la, size) - pos
                yield from fit([], gap)
                pos += gap
            if la < pos:
                skip = pos - la
                la, ln = pos, ln - skip
                pb += skip // c.bs
                if ln <= 0:
                    continue
            n = min(ln, size - pos)
            if pb == 0:
                yield from fit([], n)
            else:
                left, at = n, c.base + pb * c.bs
                while left > 0:
                    k = min(1 << 20, left)
                    b = read_at(c.f, at, k) if at < c.end else b""
                    yield b + bytes(k - len(b))
                    at += k
                    left -= k
            pos += n

    def _file(self, c: _Container, ctx, rel: str, fid: int, ino, dtype: int, exts, xattrs) -> None:
        mode = ino[2] if ino else 0
        fmt = mode & 0o170000
        xa = xattrs.get(fid, {})
        perm = mode & 0o7777 or None
        if fmt == 0o120000 or dtype == 10:
            t = xa.get(SYMLINK_XATTR)
            if t and t[0] == "inline":
                ctx.add_symlink(rel, t[1].split(b"\0")[0], perm)
                return
        if fmt in (0o020000, 0o060000, 0o010000, 0o140000):
            ctx.add_other(rel, {0o020000: "chardev", 0o060000: "blockdev", 0o010000: "fifo", 0o140000: "socket"}[fmt])
            return
        if ino is None:
            ctx.warn(f"apfs: {rel}: inode {fid} missing")
            ctx.add_other(rel, "damaged")
            return
        _parent, private, _m, bsd, size = ino
        if bsd & UF_COMPRESSED and DECMPFS_XATTR in xa and xa[DECMPFS_XATTR][0] == "inline":
            def rsrc() -> bytes:
                r = xa.get(RSRC_XATTR)
                if r is None:
                    raise AppleCompError("resource fork missing")
                if r[0] == "inline":
                    return r[1]
                if r[2] > (1 << 30):
                    raise AppleCompError("resource fork too large")
                return b"".join(self._stream(c, exts.get(r[1], []), r[2]))
            try:
                usize, gen = _decmpfs(None, xa[DECMPFS_XATTR][1], rsrc, None)
            except AppleCompError as ex:
                ctx.warn(f"apfs: {rel}: {ex}; compressed content not read")
                ctx.add_other(rel, "decmpfs-unread")
                return

            def safe():
                try:
                    yield from gen
                except (AppleCompError, zlib.error, struct.error, ValueError, IndexError) as ex:
                    ctx.warn(f"apfs: {rel}: compressed data damaged ({ex}); padded with zeros")
            add_stream(ctx, rel, usize, safe(), mode=perm)
            return
        if size is None:
            size = sum(ln for _la, ln, _pb in exts.get(private, []))
        add_stream(ctx, rel, size, self._stream(c, exts.get(private, []), size), mode=perm)


HANDLERS = [Apfs]
