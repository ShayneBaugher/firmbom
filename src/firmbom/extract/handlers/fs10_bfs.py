"""BFS, the "boot file system" of SCO UnixWare / UNIX System V (also used for boot partitions of SCO systems).

Layout as in the Linux ``fs/bfs`` driver (``bfs.h``; read to learn the structure, nothing copied) and the util-linux
``mkfs.bfs`` tool: 512-byte blocks, little endian. Block 0 is the superblock (magic 0x1BADFACE, ``s_start`` = byte
offset of the first data block, which is also the end of the inode table, ``s_end`` = byte offset of the last byte of
the volume, then two 6-byte names). The inode table follows from block 1: 64-byte inodes, the first one is the root
directory (inode number 2); an inode holds its number, ``sblock``/``eblock`` (first and last block of one contiguous
extent), ``eoffset`` (absolute byte offset of the last byte of the file, so the size is
``eoffset + 1 - sblock * 512``), the type (1 file, 2 directory), mode, owner, link count and three times. The only
directory is the root: 16-byte entries (``u16`` inode number, 14-byte name, zero padded). Files are contiguous.
"""

from __future__ import annotations

import stat
import struct
from pathlib import Path
from typing import Any, Iterator

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from . import _fsio

BS = 512
MAGIC = 0x1BADFACE
INODE = 64
ROOT_INO = 2
VT_REG, VT_DIR = 1, 2
MAX_INODES = 1 << 16
MAX_DIR_BYTES = 4 << 20


class _Bad(Exception):
    pass


def _super(sb: bytes, avail: int) -> dict[str, Any]:
    if len(sb) < 64 or struct.unpack_from("<I", sb, 0)[0] != MAGIC:
        raise _Bad("no BFS magic")
    start, end = struct.unpack_from("<II", sb, 4)
    if start < BS + INODE or (start - BS) % INODE:
        raise _Bad("bad data start")
    n = (start - BS) // INODE
    if n > MAX_INODES or end < start:
        raise _Bad("bad volume end")
    return {"start": start, "end": end, "inodes": n, "fsname": sb[28:34].split(b"\0", 1)[0].decode("latin-1"),
            "volume": sb[34:40].split(b"\0", 1)[0].decode("latin-1")}


class _Vol:
    def __init__(self, f: Any, base: int, avail: int):
        self.f, self.base, self.avail = f, base, avail
        self.sb = _super(read_at(f, base, BS), avail)
        self.length = min(self.sb["end"] + 1, avail)
        self.root = self.inode(ROOT_INO)
        if self.root["vtype"] != VT_DIR:
            raise _Bad("the root inode is not a directory")

    def inode(self, ino: int) -> dict[str, Any]:
        if ino < ROOT_INO or ino - ROOT_INO >= self.sb["inodes"]:
            raise _Bad(f"inode {ino} is outside the table")
        raw = read_at(self.f, self.base + BS + INODE * (ino - ROOT_INO), INODE)
        if len(raw) < INODE:
            raise _Bad("inode table truncated")
        num, _unused, sblock, eblock, eoffset, vtype, mode, uid, gid, nlink, atime, mtime, ctime = \
            struct.unpack_from("<HHIIIIIIIIIII", raw, 0)
        if num != ino:
            raise _Bad(f"inode slot {ino} holds number {num}")
        size = (eoffset + 1 - sblock * BS) & 0xFFFFFFFF  # an empty file stores eoffset 0xFFFFFFFF with sblock 0
        if size >= 1 << 31:
            size = -1
        return {"ino": ino, "sblock": sblock, "eblock": eblock, "size": size, "vtype": vtype, "mode": mode,
                "uid": uid, "gid": gid, "nlink": nlink, "mtime": mtime}

    def check_extent(self, ino: dict[str, Any]) -> None:
        sb, eb, size = ino["sblock"], ino["eblock"], ino["size"]
        if size < 0 or eb < sb and size:
            raise _Bad("bad extent")
        if size and (sb * BS < self.sb["start"] or sb * BS + size > self.length or size > (eb - sb + 1) * BS):
            raise _Bad("extent outside the volume")

    def chunks(self, ino: dict[str, Any]) -> Iterator[bytes]:
        return _fsio.read_region(self.f, self.base + ino["sblock"] * BS, ino["size"])


def _entries(vol: _Vol) -> Iterator[tuple[bytes, int]]:
    root = vol.root
    vol.check_extent(root)
    if root["size"] > MAX_DIR_BYTES:
        raise _Bad("root directory too large")
    raw = read_at(vol.f, vol.base + root["sblock"] * BS, root["size"])
    for pos in range(0, len(raw) - 15, 16):
        ino = struct.unpack_from("<H", raw, pos)[0]
        name = raw[pos + 2: pos + 16].split(b"\0", 1)[0]
        if ino and name:
            yield name, ino


class Bfs(Handler):
    name = "bfs"
    fmt = "bfs"
    magics = [(0, struct.pack("<I", MAGIC))]
    is_filesystem = True
    carvable = True
    priority = 44

    def probe(self, f, offset, size):
        avail = size - offset
        if avail < 2 * BS:
            return None
        try:
            vol = _Vol(f, offset, avail)
            for name, ino in list(_entries(vol))[:8]:
                vol.inode(ino)  # the slot must hold its own number
        except (_Bad, struct.error):
            return None
        return self.match(offset, vol.length, **vol.sb)

    def extract(self, src: Path, offset: int, length: int | None, ctx: ExtractContext, m: Match) -> None:
        with open(src, "rb") as f:
            f.seek(0, 2)
            avail = f.tell() - offset
            try:
                vol = _Vol(f, offset, avail if length is None else min(avail, length))
            except _Bad as ex:
                raise NotThisFormat(str(ex)) from ex
            ctx.consumed = vol.length
            ctx.meta["bfs"] = {k: vol.sb[k] for k in ("inodes", "fsname", "volume")}
            if vol.sb["end"] + 1 > avail:
                ctx.warn(f"bfs: the volume claims {vol.sb['end'] + 1} bytes, {avail} present")
            try:
                names = list(_entries(vol))
            except _Bad as ex:
                raise NotThisFormat(f"bfs root directory: {ex}") from ex
            for name, ino in names:
                ctx.check()
                nm = name.decode("utf-8", "surrogateescape")
                if "/" in nm or nm in (".", ".."):
                    continue
                try:
                    node = vol.inode(ino)
                    vol.check_extent(node)
                except _Bad as ex:
                    ctx.warn(f"bfs {nm}: {ex}")
                    ctx.add_other(nm, "damaged")
                    continue
                mode = node["mode"] & 0o7777
                if node["vtype"] == VT_REG or stat.S_ISREG(node["mode"]):
                    _fsio.add_stream(ctx, nm, node["size"], vol.chunks(node), mode=mode, meta={"mtime": node["mtime"]})
                elif node["vtype"] == VT_DIR:
                    ctx.add_dir(nm, mode=mode)
                else:
                    ctx.add_other(nm, "unknown", mode=mode)


HANDLERS = [Bfs]
