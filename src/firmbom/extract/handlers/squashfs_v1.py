"""Pure-Python reader for SquashFS 1.0 images (squashfs-tools 1.x, 2002-2004, Linux 2.4 / 2.6.1 era).

Layout: the squashfs 1.3r3 release (https://sourceforge.net/projects/squashfs/files/squashfs/squashfs1.3r3/),
files ``squashfs-tools/squashfs_fs.h`` (structures, ``SQUASHFS_SWAP_*`` bit positions) and the kernel patch
``linux-2.6.1/squashfs1.3r3-patch`` (``read_data``, ``squashfs_read_inode``). Read to learn the layout, not copied.

What the 1.0 format is, as far as this reader needs it (all multi-byte fields little or big endian per image, bitfields
LSB-first in little-endian images and MSB-first in big-endian ones, the same rule as the 2.x reader):

* superblock, 51 bytes, packed: magic, inode count, bytes used, uid table start, gid table start, inode table start,
  directory table start (u32 each), major and minor (u16), block size (u16, always a power of two up to 32768), its
  log2 (u16), flags (u8), uid count (u8), gid count (u8), mkfs time (u32), root inode reference (u64: metadata block
  offset << 16 | offset inside the block).
* metadata blocks (inode table, directory table): a u16 header (bit 15 set: stored, else zlib; low 15 bits: stored
  length) and, with the CHECK flag, one marker byte 0xff after it; at most 8192 bytes uncompressed. Records span blocks.
* inode header, 3 bytes packed: type (4 bits), mode (12), uid index (4), gid index (4). Types 1..5 are directory, file,
  symlink, block device, character device; types 6..10 and 11..15 repeat them with the uid index offset by 16 and 32
  (the uid table has up to 48 entries); type 0 is a pipe or socket (one more byte: its type 6 or 7 and the uid group).
  A gid index of 15 means "same as the uid". Ownership is not decoded: it carries nothing the scan needs.
* file inode: mtime u32, first data block position u32 (absolute in the image), file size u32, then one u16 per data
  block of ``block_size`` bytes: bit 15 set means stored uncompressed, the low 15 bits the stored length (0 with the bit
  set means a full 32768 byte block). There are no fragments: the last block is short.
* directory inode: file size (19 bits, the listing length) and offset (13 bits) in one u32, mtime u32, directory table
  block (24 bits). Listing: header (entries - 1: 8 bits, inode table block: 24 bits), then per entry offset (13 bits),
  type (3), name length - 1 (8) and the name.
* symlink inode: length u16 and the target. Device inode: rdev u16 (major << 8 | minor).

Bounds: every read is checked against the image, metadata chains and listings are capped, block lists are capped,
output of a block is capped at the block size before it is allocated, and a directory loop is cut by inode reference.
"""

from __future__ import annotations

import struct
import zlib
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator

from ..base import ExtractContext, LimitExceeded
from .squashfs_legacy import _Bad, _bits, _ChunkStream, _join, _name

SUPER_SIZE = 51
META_MAX = 8192
BLOCK_MAX = 32768
MAX_DEPTH = 256
MAX_SPAN = 16 << 20
MAX_DIR_BYTES = 16 << 20
MAX_BLOCKLIST = 8 << 20
META_CACHE = 64
UID_TABLE_MAX = 64
LITTLE_MAGICS = (b"hsqs", b"shsq", b"hsqt", b"sqlz")
BIG_MAGICS = (b"sqsh", b"qshs", b"tqsh")

_KINDS = {1: "dir", 2: "file", 3: "symlink", 4: "device", 5: "device"}


@dataclass
class V1Super:
    be: bool
    inodes: int
    bytes_used: int
    inode_table: int
    dir_table: int
    block_size: int
    flags: int
    root_block: int
    root_off: int
    mkfs_time: int

    @property
    def check(self) -> bool:
        return bool(self.flags & 4)


def parse_v1_superblock(head: bytes, size: int) -> V1Super:
    """The 1.0 superblock, validated against the image size; raises _Bad when it is not one."""
    if len(head) < SUPER_SIZE:
        raise _Bad("superblock truncated")
    magic = bytes(head[:4])
    if magic in LITTLE_MAGICS:
        be = False
    elif magic in BIG_MAGICS:
        be = True
    else:
        raise _Bad("no squashfs magic")
    e = ">" if be else "<"
    inodes, bytes_used, _uid, _gid, inode_table, dir_table = struct.unpack_from(e + "6I", head, 4)
    major, minor, block_size, block_log = struct.unpack_from(e + "4H", head, 28)
    flags, _nuid, _ngid = head[36], head[37], head[38]
    (mkfs_time,) = struct.unpack_from(e + "I", head, 39)
    (root,) = struct.unpack_from(e + "Q", head, 43)
    if major != 1 or minor != 0:
        raise _Bad(f"squashfs {major}.{minor} is not 1.0")
    if block_size < 512 or block_size > BLOCK_MAX or block_size & (block_size - 1) or (1 << block_log) != block_size:
        raise _Bad(f"block size {block_size} is not a power of two in range")
    if inodes == 0:
        raise _Bad("no inodes")
    if not SUPER_SIZE <= inode_table < dir_table < bytes_used or dir_table >= size or inode_table >= size:
        raise _Bad("table offsets outside the image")
    return V1Super(be, inodes, bytes_used, inode_table, dir_table, block_size, flags, root >> 16, root & 0xFFFF,
                   mkfs_time)


@dataclass
class _Node:
    kind: str
    mode: int
    mtime: int
    key: tuple[int, int]
    size: int = 0
    start: int = 0
    list_blk: int = 0
    list_off: int = 0
    dir_blk: int = 0
    dir_off: int = 0
    target: bytes = b""


class _V1Reader:
    def __init__(self, f: BinaryIO, base: int, size: int, sb: V1Super):
        self.f = f
        self.base = base
        self.size = size
        self.sb = sb
        self.cache: OrderedDict[int, tuple[bytes, int]] = OrderedDict()
        self.nodes: dict[tuple[int, int], _Node] = {}

    def _read(self, pos: int, n: int) -> bytes:
        if pos < 0 or n < 0 or pos + n > self.size:
            raise _Bad(f"read of {n} bytes at {pos} is outside the image")
        self.f.seek(self.base + pos)
        data = self.f.read(n)
        if len(data) != n:
            raise _Bad("short read")
        return data

    def _u16(self, b: bytes, pos: int = 0) -> int:
        return int.from_bytes(b[pos:pos + 2], "big" if self.sb.be else "little")

    def _u32(self, b: bytes, pos: int = 0) -> int:
        if len(b) < pos + 4:
            raise _Bad("field beyond the record")
        return int.from_bytes(b[pos:pos + 4], "big" if self.sb.be else "little")

    def _meta(self, pos: int) -> tuple[bytes, int]:
        """Decoded metadata block at ``pos`` and the position of the next one."""
        hit = self.cache.get(pos)
        if hit is not None:
            self.cache.move_to_end(pos)
            return hit
        hdr_len = 3 if self.sb.check else 2
        hdr = self._read(pos, hdr_len)
        word = self._u16(hdr)
        if self.sb.check and hdr[2] != 0xFF:
            raise _Bad("metadata block marker byte is wrong")
        stored = word & 0x7FFF
        if stored == 0 or stored > META_MAX:
            raise _Bad(f"metadata block of {stored} bytes")
        raw = self._read(pos + hdr_len, stored)
        if word & 0x8000:
            data = raw
        else:
            d = zlib.decompressobj()
            try:
                data = d.decompress(raw, META_MAX + 1)
            except zlib.error as ex:
                raise _Bad(f"metadata block does not inflate: {ex}") from ex
            if len(data) > META_MAX or not d.eof:
                raise _Bad("metadata block is not a complete stream within 8 KiB")
        if not data:
            raise _Bad("empty metadata block")
        out = (data, pos + hdr_len + stored)
        self.cache[pos] = out
        if len(self.cache) > META_CACHE:
            self.cache.popitem(last=False)
        return out

    def _span(self, table: int, blk: int, off: int, n: int) -> bytes:
        """``n`` bytes of a metadata table starting at block offset ``blk`` and byte ``off`` inside its decoded block."""
        if n < 0 or n > MAX_SPAN:
            raise _Bad(f"record of {n} bytes")
        data, nxt = self._meta(table + blk)
        if off > len(data):
            raise _Bad("offset beyond the metadata block")
        out = bytearray(data[off:])
        blocks = n // 256 + 4  # a real chain has blocks of 8 KiB; a hostile one of 1-byte blocks is cut here
        while len(out) < n:
            blocks -= 1
            if blocks < 0:
                raise _Bad("metadata chain of tiny blocks")
            data, nxt = self._meta(nxt)
            out += data
        return bytes(out[:n])

    def node(self, blk: int, off: int) -> _Node:
        key = (blk, off)
        hit = self.nodes.get(key)
        if hit is not None:
            return hit
        tbl = self.sb.inode_table
        be = self.sb.be
        base = self._span(tbl, blk, off, 5)
        itype = _bits(base, 0, 4, be)
        mode = _bits(base, 4, 12, be)
        if itype == 0:
            ipc = self._span(tbl, blk, off, 4)[3]
            sub = (ipc >> 4) if be else (ipc & 0xF)
            if sub not in (6, 7):
                raise _Bad(f"pipe/socket inode of type {sub}")
            nd = _Node("fifo" if sub == 6 else "socket", mode, 0, key)
        else:
            basic = (itype - 1) % 5 + 1
            kind = _KINDS[basic]
            nd = self._decode(kind, itype, basic, mode, blk, off, key)
        if len(self.nodes) > 1 << 20:
            self.nodes.clear()
        self.nodes[key] = nd
        return nd

    def _decode(self, kind: str, itype: int, basic: int, mode: int, blk: int, off: int, key: tuple[int, int]) -> _Node:
        tbl = self.sb.inode_table
        be = self.sb.be
        if kind == "dir":
            rec = self._span(tbl, blk, off, 14)
            size = _bits(rec[3:7], 0, 19, be)
            doff = _bits(rec[3:7], 19, 13, be)
            return _Node("dir", mode, self._u32(rec, 7), key, size=size, dir_blk=_bits(rec[11:14], 0, 24, be),
                         dir_off=doff)
        if kind == "file":
            rec = self._span(tbl, blk, off, 15)
            return _Node("file", mode, self._u32(rec, 3), key, size=self._u32(rec, 11), start=self._u32(rec, 7),
                         list_blk=blk, list_off=off + 15)
        if kind == "symlink":
            rec = self._span(tbl, blk, off, 5)
            n = self._u16(rec, 3)
            if n == 0 or n > 4096:
                raise _Bad(f"symlink of {n} bytes")
            return _Node("symlink", mode, 0, key, target=self._span(tbl, blk, off, 5 + n)[5:])
        rec = self._span(tbl, blk, off, 5)
        return _Node("device", mode, 0, key, size=self._u16(rec, 3))

    # -- file data ------------------------------------------------------------
    def _file_iter(self, ctx: ExtractContext, nd: _Node) -> Iterator[bytes]:
        bs = self.sb.block_size
        count = (nd.size + bs - 1) // bs
        if count * 2 > MAX_BLOCKLIST:
            raise _Bad(f"block list of {count} entries")
        table = self._span(self.sb.inode_table, nd.list_blk, nd.list_off, count * 2) if count else b""
        pos = nd.start
        left = nd.size
        for i in range(count):
            ctx.check()
            word = self._u16(table, i * 2)
            need = min(bs, left)
            stored = word & 0x7FFF
            if word & 0x8000:
                stored = stored or BLOCK_MAX
                chunk = self._read(pos, stored)
            else:
                if stored == 0:
                    raise _Bad("data block of length 0")
                d = zlib.decompressobj()
                try:
                    chunk = d.decompress(self._read(pos, stored), bs + 1)
                except zlib.error as ex:
                    raise _Bad(f"data block does not inflate: {ex}") from ex
                if not d.eof:
                    raise _Bad("data block is not a complete stream")
            if len(chunk) != need:
                raise _Bad(f"data block has {len(chunk)} bytes, expected {need}")
            pos += stored
            left -= need
            yield chunk

    # -- directories ----------------------------------------------------------
    def _listing(self, nd: _Node) -> list[tuple[bytes, int, int]]:
        if nd.size > MAX_DIR_BYTES:
            raise _Bad(f"directory listing of {nd.size} bytes")
        raw = self._span(self.sb.dir_table, nd.dir_blk, nd.dir_off, nd.size)
        be = self.sb.be
        out: list[tuple[bytes, int, int]] = []
        i = 0
        while i < len(raw):
            if i + 4 > len(raw):
                raise _Bad("directory header beyond the listing")
            count = _bits(raw[i:i + 4], 0, 8, be) + 1
            start = _bits(raw[i:i + 4], 8, 24, be)
            i += 4
            for _ in range(count):
                if i + 3 > len(raw):
                    raise _Bad("directory entry beyond the listing")
                eoff = _bits(raw[i:i + 3], 0, 13, be)
                sz = _bits(raw[i:i + 3], 16, 8, be) + 1
                name = raw[i + 3:i + 3 + sz]
                if len(name) != sz:
                    raise _Bad("directory name beyond the listing")
                i += 3 + sz
                out.append((name, start, eoff))
        return out

    def walk(self, ctx: ExtractContext) -> None:
        root = self.node(self.sb.root_block, self.sb.root_off)
        if root.kind != "dir":
            raise _Bad("root inode is not a directory")
        seen = {root.key}
        stack: list[tuple[_Node, str, int]] = [(root, "", 0)]
        first = True
        while stack:
            d, prefix, depth = stack.pop()
            try:
                entries = self._listing(d)
            except (_Bad, struct.error) as ex:
                if first:
                    raise _Bad(f"root listing unreadable: {ex}") from ex
                ctx.warn(f"squashfs 1.0 directory {prefix or '/'} unreadable: {ex}")
                continue
            first = False
            for name, blk, off in entries:
                ctx.check()
                if not name or b"/" in name or b"\0" in name or name in (b".", b".."):
                    ctx.warn(f"squashfs 1.0 directory {prefix or '/'}: skipped unusable name {name[:40]!r}")
                    continue
                rel = _join(prefix, _name(name))
                try:
                    nd = self.node(blk, off)
                    mt = {"mtime": nd.mtime} if nd.mtime > 0 else {}
                    if nd.kind == "dir":
                        if nd.key in seen:
                            ctx.warn(f"squashfs 1.0 directory loop at {rel}")
                            continue
                        seen.add(nd.key)
                        ctx.add_dir(rel, mode=nd.mode)
                        if depth + 1 < MAX_DEPTH:
                            stack.append((nd, rel, depth + 1))
                        else:
                            ctx.warn(f"squashfs 1.0 directory depth limit at {rel}")
                    elif nd.kind == "file":
                        ctx.add_file(rel, _ChunkStream(self._file_iter(ctx, nd)), mode=nd.mode, meta=mt)
                    elif nd.kind == "symlink":
                        ctx.add_symlink(rel, _name(nd.target), mode=nd.mode, meta=mt)
                    else:
                        ctx.add_other(rel, nd.kind, mode=nd.mode)
                except LimitExceeded:
                    raise
                except Exception as ex:  # noqa: BLE001 - one bad entry must not stop the image
                    ctx.warn(f"squashfs 1.0 entry {rel}: {type(ex).__name__}: {ex}")


def read_v1_image(path: Path, offset: int, length: int | None, ctx: ExtractContext) -> dict:
    """Read the 1.0 image at ``offset`` into ``ctx``. Raises before adding anything when the superblock or the root
    directory is unreadable, so the caller can report the image as unread without partial output."""
    with open(path, "rb") as f:
        f.seek(0, 2)
        avail = max(0, f.tell() - offset)
        size = avail if length is None else min(length, avail)
        f.seek(offset)
        sb = parse_v1_superblock(f.read(SUPER_SIZE), size)
        _V1Reader(f, offset, size, sb).walk(ctx)
    return {"version": "1.0", "endian": "big" if sb.be else "little", "block_size": sb.block_size,
            "inodes": sb.inodes, "bytes_used": sb.bytes_used}
