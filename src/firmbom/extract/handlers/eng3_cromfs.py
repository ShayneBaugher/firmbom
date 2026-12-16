"""NuttX CROMFS (compressed read-only file system), little- and big-endian volumes.

Layout from NuttX's image generator and driver (Apache-2.0, https://github.com/apache/nuttx, ``tools/gencromfs.c`` and
``fs/cromfs/``), read through the public unblob reader as a cross-check: a 20-byte volume header (u32 magic ``CROM`` stored in the
volume's own byte order, u16 node count, u16 block count, u32 root node offset, u32 image size, u32 block size), nodes of 20
bytes (u16 mode, u16 padding = 0, u32 name offset, u32 file size, u32 next-sibling offset, u32 data offset) with names as
NUL-terminated strings elsewhere in the image. A directory's data offset is its first child, which is a link node named
``.``; a link node (mode S_IFLNK) with another name is a hard link (to a file) or a directory link, its data offset the
target node. File data is a chain of blocks, each ``ZV``, a kind byte (0 stored, 1 LZF), a big-endian u16 length and, for
kind 1, a big-endian u16 decoded size. Stored sizes of every block must add up to the file size, the block count may not
be exceeded, every node is visited once and a path appears once; the format has no checksum, so these structural
checks and the exact LZF output size are the verification.
"""

from __future__ import annotations

import struct

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from ..codecs import CodecError, lzf

MAGIC_LE, MAGIC_BE = b"CROM", b"MORC"
HEADER = 20
NODE = 20
MAX_NAME = 256
S_IFMT, S_IFDIR, S_IFREG, S_IFLNK = 0o170000, 0o040000, 0o100000, 0o120000


class Volume:
    def __init__(self, f, offset: int, end: int):
        h = read_at(f, offset, HEADER)
        if len(h) < HEADER or h[:4] not in (MAGIC_LE, MAGIC_BE):
            raise NotThisFormat("not CROMFS")
        self.e = "<" if h[:4] == MAGIC_LE else ">"
        _, self.nodes, self.blocks, self.root, self.size, self.block_size = struct.unpack_from(f"{self.e}4sHHIII", h)
        if (not self.nodes or self.size < HEADER + NODE + 2 or offset + self.size > end
                or self.nodes > (self.size - HEADER) // (NODE + 2) or not HEADER <= self.root <= self.size - NODE
                or not 0 < self.block_size <= 1 << 20):
            raise NotThisFormat("bad CROMFS volume header")
        self.f, self.base = f, offset
        self.cache: dict[int, tuple] = {}

    def node(self, off: int):
        got = self.cache.get(off)
        if got is not None:
            return got
        if len(self.cache) >= self.nodes:
            raise NotThisFormat("more CROMFS nodes than the header states")
        if not HEADER <= off <= self.size - NODE:
            raise NotThisFormat("CROMFS node offset outside the image")
        mode, pad, name_off, fsize, peer, data = struct.unpack(f"{self.e}HHIIII", read_at(self.f, self.base + off, NODE))
        if pad or not 0 < name_off < self.size:
            raise NotThisFormat("bad CROMFS node")
        raw = read_at(self.f, self.base + name_off, min(MAX_NAME, self.size - name_off))
        name, sep, _ = raw.partition(b"\0")
        if not sep or not name:
            raise NotThisFormat("unterminated CROMFS name")
        got = (mode, name.decode("utf-8", "surrogateescape"), fsize, peer, data)
        self.cache[off] = got
        return got

    def root_ok(self) -> None:
        mode, name, _, _, data = self.node(self.root)
        if name != "." or mode & S_IFMT != S_IFLNK or data != self.root:
            raise NotThisFormat("bad CROMFS root node")

    def file_blocks(self, size: int, data_off: int):
        """Yield the decoded blocks of one file."""
        remaining, off, count = size, data_off, 0
        while remaining:
            h = read_at(self.f, self.base + off, 7)
            if len(h) < 5 or h[:2] != b"ZV" or h[2] not in (0, 1):
                raise NotThisFormat("bad CROMFS block header")
            length = struct.unpack_from(">H", h, 3)[0]
            hsize, dec = 5, length
            if h[2] == 1:
                if len(h) < 7:
                    raise NotThisFormat("truncated CROMFS block")
                hsize, dec = 7, struct.unpack_from(">H", h, 5)[0]
            count += 1
            if not 0 < dec <= min(self.block_size, remaining) or not length or count > self.blocks:
                raise NotThisFormat("bad CROMFS block size")
            data = read_at(self.f, self.base + off + hsize, length)
            if len(data) != length:
                raise NotThisFormat("truncated CROMFS block")
            if h[2] == 1:
                try:
                    data = lzf.decompress(data, dec)
                except CodecError as e:
                    raise NotThisFormat(f"CROMFS LZF block: {e}") from None
                if len(data) != dec:
                    raise NotThisFormat("CROMFS LZF block decodes to the wrong size")
            yield data
            off += hsize + length
            remaining -= dec


class Cromfs(Handler):
    name = "cromfs"
    fmt = "cromfs"
    magics = [(0, MAGIC_LE), (0, MAGIC_BE)]
    is_filesystem = True
    priority = 50

    def probe(self, f, offset, size):
        try:
            v = Volume(f, offset, size)
            v.root_ok()
        except (NotThisFormat, struct.error):
            return None
        return self.match(offset, v.size, nodes=v.nodes, order="little" if v.e == "<" else "big")

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            v = Volume(f, offset, offset + (length or 0))
            v.root_ok()
            paths: dict[int, str] = {}
            written: dict[int, str] = {}
            links: list[tuple[str, int]] = []
            seen: set[int] = set()
            # (node offset, parent directory path), a stack; siblings are chained, directories point at their first child
            stack = [(v.root, "", "")]
            while stack:
                ctx.check()
                off, parent, _ = stack.pop()
                if off in seen:
                    raise NotThisFormat("CROMFS directory cycle or shared node")
                seen.add(off)
                mode, name, fsize, peer, data = v.node(off)
                if peer:
                    stack.append((peer, parent, ""))
                if name in (".", ".."):
                    continue
                if "/" in name or "\\" in name:
                    raise NotThisFormat("CROMFS name holds a path separator")
                rel = f"{parent}/{name}" if parent else name
                if rel in paths.values():
                    raise NotThisFormat("duplicate CROMFS path")
                paths[off] = rel
                kind = mode & S_IFMT
                if kind == S_IFDIR:
                    ctx.add_dir(rel, mode & 0o7777)
                    if data:
                        stack.append((data, rel, ""))
                elif kind == S_IFREG:
                    ctx.add_file(rel, b"".join(v.file_blocks(fsize, data)) if fsize else b"", mode=mode & 0o7777)
                    written[off] = rel
                elif kind == S_IFLNK:
                    links.append((rel, data))
                else:
                    ctx.warn(f"{rel}: CROMFS node mode {oct(mode)} is not supported")
                    ctx.add_other(rel, f"mode {oct(mode)}")
            for rel, target in links:
                seen_t: set[int] = set()
                while True:  # follow a chain of links to the node they name
                    if target in seen_t:
                        raise NotThisFormat("CROMFS link cycle")
                    seen_t.add(target)
                    tmode, tname, tsize, _, tdata = v.node(target)
                    if tmode & S_IFMT != S_IFLNK:
                        break
                    if tname in (".", ".."):
                        raise NotThisFormat("CROMFS link to a directory opener")
                    target = tdata
                if tmode & S_IFMT == S_IFREG:
                    ctx.add_file(rel, b"".join(v.file_blocks(tsize, tdata)) if tsize else b"", mode=tmode & 0o7777,
                                 meta={"hardlink_of": paths.get(target, "")})
                elif tmode & S_IFMT == S_IFDIR and target in paths:
                    ctx.add_symlink(rel, "/" + paths[target])
                else:
                    ctx.warn(f"{rel}: CROMFS link target not readable")
            ctx.meta["cromfs"] = {"nodes": v.nodes, "block_size": v.block_size, "order": "little" if v.e == "<" else "big"}
            ctx.consumed = v.size


HANDLERS = [Cromfs]
