"""bcachefs volumes (one device, cleanly unmounted): subvolumes, snapshots, files, symlinks and extended attributes.

Layout from the Linux 6.8 sources of the file system (``fs/bcachefs``, see ``fs7_bcachefs_btree.py`` and
``fs7_bcachefs_vol.py`` for the files used); the on-disk format version this was written against and checked on is 1.4
(Ubuntu 6.8 kernel). Nothing is copied from those sources.

The superblock (sector 8) is checksummed; its ``clean`` section lists the root of every B-tree. The ``inodes``,
``dirents``, ``xattrs``, ``extents`` and ``reflink`` trees are read into tables (every node and bset is checked against
its checksum), the ``subvolumes`` and ``snapshots`` trees give each subvolume's snapshot and its ancestors, and the
tree is walked from subvolume 1. A directory entry of type subvolume opens that subvolume (a snapshot of another one
too) as a directory at the entry's path. Extents are read through their checksum (crc32c, crc64, xxhash) and
decompressed (lz4, gzip, zstd); a block that fails its checksum is zeros and a warning says so. Extended attributes
become members ``<path>#xattr/<name>``.

A volume that was not shut down cleanly has no ``clean`` section: its roots and newest updates are read from the
journal (``fs8_bcachefs_journal.py``).

Named closed, with the reason in a warning: encrypted volumes, volumes of several devices, journals the replay cannot
follow (blacklist, interior-node updates), format versions outside 1.0..1.4, big-endian volumes, inode
records older than ``inode_v3``.
"""

from __future__ import annotations

import struct

from ..base import Handler, NotThisFormat, read_at
from . import fs7_bcachefs_btree as B
from . import fs8_bcachefs_journal as J
from ._fsio import MAX_DEPTH, add_stream
from .fs7_bcachefs_btree import Bad, Closed
from .fs7_bcachefs_vol import Vol

MAGIC = bytes.fromhex("c68573f666ce90a9d96a60cf803df7ef")
VERSION_MIN, VERSION_MAX = (1 << 10), (1 << 10) | 4
MAX_ENTRIES = 2_000_000
MAX_XATTR = 1 << 20
SPECIAL = {0o010000: "fifo", 0o020000: "chardev", 0o060000: "blockdev", 0o140000: "socket"}


class Bcachefs(Handler):
    name = "bcachefs"
    fmt = "bcachefs"
    magics = [(4096 + 24, MAGIC)]
    is_filesystem = True
    carvable = False
    priority = 60

    def probe(self, f, offset, size):
        head = read_at(f, offset + 4096, B.SB_FIXED)
        if len(head) < B.SB_FIXED or head[24:40] != MAGIC:
            return None
        try:
            sb = B.find_sb(f, offset, size - offset)
        except Closed:
            return self.match(offset, None, encrypted=True)
        except Bad:
            return None
        return self.match(offset, None, version=f"{sb['version'] >> 10}.{sb['version'] & 0x3FF}",
                          devices=sb["nr_devices"], label=sb["label"])

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            avail = f.tell() - offset
            try:
                sb = B.find_sb(f, offset, avail)
            except Closed as ex:
                return self._closed(ctx, str(ex), {"encrypted": True})
            except Bad as ex:
                raise NotThisFormat(f"bcachefs: {ex}") from ex
            ctx.meta["bcachefs"] = info = {"version": f"{sb['version'] >> 10}.{sb['version'] & 0x3FF}",
                                            "label": sb["label"], "devices": sb["nr_devices"],
                                            "uuid": sb["uuid"].hex(), "block_size": sb["block_sectors"] * 512,
                                            "node_size": sb["node_sectors"] * 512}
            why = self._unsupported(sb)
            if why:
                return self._closed(ctx, why, info)
            try:
                tree = B.Tree(f, offset, avail, sb)
                extra = None
                if sb["clean"] and 6 in sb["fields"]:
                    roots = B.clean_roots(sb)
                else:  # not shut down cleanly: the roots and the newest updates are in the journal
                    roots, extra = J.replay(tree, sb, ctx.warn, frozenset(Vol.BTREES))
                    info["replayed_journal"] = True
                    ctx.warn("bcachefs: the volume was not shut down cleanly; the journal was replayed in memory")
                vol = Vol(tree, roots, ctx, extra)
                if tree.torn:
                    ctx.warn(f"bcachefs: {tree.torn} B-tree write(s) newer than the journal were ignored")
                self._walk(vol, ctx)
            except Closed as ex:
                self._closed(ctx, str(ex), info)
            except (Bad, struct.error, IndexError, KeyError, ValueError, OSError) as ex:
                if not ctx.entries:
                    raise NotThisFormat(f"bcachefs: {ex}") from ex
                ctx.warn(f"bcachefs: reading stopped ({ex})")

    @staticmethod
    def _unsupported(sb: dict) -> str | None:
        if sb["encryption"] or B.CSUM_CHACHA80 in (sb["csum_type"],) or 2 in sb["fields"]:
            return "encrypted volume"
        if sb["big_endian"]:
            return "big-endian volume"
        if sb["nr_devices"] != 1:
            return f"volume of {sb['nr_devices']} devices: the data is spread over files that are not given"
        if not VERSION_MIN <= sb["version"] <= VERSION_MAX:
            return (f"format version {sb['version'] >> 10}.{sb['version'] & 0x3FF} is outside the 1.0..1.4 "
                    "this reader is written for")
        return None

    @staticmethod
    def _closed(ctx, why: str, info: dict) -> None:
        ctx.add_other("bcachefs-volume", "bcachefs-unread")
        ctx.warn(f"bcachefs: {why}")
        info["closed"] = why

    def _walk(self, vol: Vol, ctx) -> None:
        if 1 not in vol.subvols:
            raise Bad("no root subvolume")
        snap, root = vol.subvols[1]
        stack = [(root, "", 0, snap)]
        seen = {(snap, root)}
        n = 0
        while stack:
            ctx.check()
            inum, prefix, depth, snap = stack.pop()
            rank = vol.rank(snap)
            self._xattrs(vol, ctx, inum, prefix, rank)
            if depth > MAX_DEPTH:
                ctx.warn(f"bcachefs: {prefix}: directory depth limit")
                continue
            for name, k in reversed(vol.entries(inum, rank)):
                n += 1
                if n > MAX_ENTRIES:
                    ctx.warn("bcachefs: entry limit reached")
                    return
                rel = f"{prefix}/{name.replace('/', '_')}" if prefix else name.replace("/", "_")
                dtype = k.val[8]
                if dtype == 16:  # a subvolume or a snapshot of one
                    child = struct.unpack_from("<I", k.val, 0)[0]
                    sv = vol.subvols.get(child)
                    if sv is None:
                        ctx.warn(f"bcachefs: {rel}: subvolume {child} is not in the subvolume tree")
                        ctx.add_other(rel, "bcachefs-unread")
                        continue
                    ctx.add_dir(rel)
                    if sv not in seen:
                        seen.add(sv)
                        stack.append((sv[1], rel, depth + 1, sv[0]))
                    continue
                target = struct.unpack_from("<Q", k.val, 0)[0]
                if self._entry(vol, ctx, rel, target, rank):
                    if (snap, target) not in seen:
                        seen.add((snap, target))
                        stack.append((target, rel, depth + 1, snap))

    def _entry(self, vol: Vol, ctx, rel: str, inum: int, rank: dict) -> bool:
        """Add one directory entry; True when it is a directory whose entries are to be read."""
        try:
            ino = vol.inode(inum, rank)
        except (Closed, Bad, struct.error) as ex:
            ctx.warn(f"bcachefs: {rel}: inode not read ({ex})")
            ctx.add_other(rel, "bcachefs-unread")
            return False
        if ino is None:
            ctx.warn(f"bcachefs: {rel}: entry points at inode {inum}, which does not exist here")
            ctx.add_other(rel, "bcachefs-unread")
            return False
        fmt, perm = ino.mode & 0o170000, (ino.mode & 0o7777) or None
        if fmt == 0o040000:
            ctx.add_dir(rel, perm)
            return True
        self._xattrs(vol, ctx, inum, rel, rank)
        if fmt == 0o120000:
            data = b"".join(vol.file_chunks(inum, rank, min(ino.size, 4096), ctx.warn))[:ino.size]
            ctx.add_symlink(rel, data.split(b"\0")[0], perm)
        elif fmt in SPECIAL:
            ctx.add_other(rel, SPECIAL[fmt], perm)
        elif fmt == 0o100000:
            add_stream(ctx, rel, ino.size, vol.file_chunks(inum, rank, ino.size, ctx.warn), mode=perm)
        else:
            ctx.add_other(rel, "bcachefs-unread")
            ctx.warn(f"bcachefs: {rel}: unknown file type {fmt:o}")
        return False

    @staticmethod
    def _xattrs(vol: Vol, ctx, inum: int, rel: str, rank: dict) -> None:
        for name, val in vol.xattr_list(inum, rank):
            if len(val) <= MAX_XATTR:
                ctx.add_file(f"{rel}#xattr/{name.replace('/', '_')}", val)


HANDLERS = [Bcachefs]
