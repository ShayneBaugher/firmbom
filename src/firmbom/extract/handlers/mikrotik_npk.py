"""MikroTik RouterOS package (.npk), RouterOS 6 and 7.

Layout (little endian). The header and container types come from the OpenWrt ``firmware-utils`` source
``npk_pack_kernel.c`` (GPL-3.0-only; ``npk_header_t``, ``container_header_t``, ``NPK_MAGIC_BYTES`` 0xBAD0F11E,
``NPK_ZLIB_COMPRESSED_DATA`` 4, ``NPK_SQUASH_FS_IMAGE`` 21, ``SQUASHFS_ALIGNMENT`` 0x1000; read at
https://lxr.openwrt.org/source/firmware-utils/src/npk_pack_kernel.c). The file-container object layout was
checked by hand against the zlib container of a public RouterOS 7.15.3 smips package (``bin/bash`` decodes to an
ELF file, and the object sizes walk to the next object exactly):

- package header: u32 magic 0xBAD0F11E (bytes 1E F1 D0 BA on disk), u32 length of all containers that follow;
- containers, back to back: u16 container type, u32 payload length, payload;
- type 4 (zlib file container): one zlib stream of file objects, each object a 30-byte header
  {u16 mode (st_mode low 16 bits, 0x81ed regular 0755), 6 bytes (ids, not used), u32 mtime, u32 unknown, u32 ctime,
  4 zero bytes, u32 data size, u16 name length}, the name, then the data;
- type 21 (squashfs image): the payload starts at a 0x1000 boundary and begins with the ``hsqs`` superblock magic.

Metadata containers: 1 (name, RouterOS 7), 18 (name, RouterOS 6), 2 (description), 16 (architecture),
23 (source revision), 24 (channel). They are recorded on the node as ``npk_*`` fields.

The squashfs payload is emitted as ``squashfs.img``; the zlib file objects are emitted under ``npk-files/``.
Symlink objects are read as their target (bounded); anything else is recorded as an ``other`` entry.
"""

from __future__ import annotations

import struct
import zlib
from typing import BinaryIO

from ..base import Handler, NotThisFormat, Window, read_at

NPK_MAGIC = 0xBAD0F11E
NPK_HEADER = 8
CONTAINER_HEADER = 6  # u16 type + u32 length, packed
MAX_CONTAINERS = 256
TYPE_ZLIB = 4
TYPE_SQUASHFS = 21
META_TYPES = {1: "name", 18: "name", 2: "description", 16: "architecture", 23: "revision", 24: "channel"}
META_MAX = 256  # a metadata field longer than this is not a name; it is ignored
OBJ_HEADER = 30
MAX_NAME = 4096
MAX_LINK = 4096
CHUNK = 1 << 16
S_IFMT, S_IFDIR, S_IFREG, S_IFLNK = 0o170000, 0o040000, 0o100000, 0o120000


def _cstr(b: bytes) -> str:
    return b.split(b"\0", 1)[0].decode("utf-8", "replace").strip()


def _containers(f: BinaryIO, offset: int, total: int):
    """Yield (type, payload offset relative to the package, payload length), bounds-checked."""
    pos = NPK_HEADER
    for _ in range(MAX_CONTAINERS):
        if pos + CONTAINER_HEADER > total:
            return
        ctype, clen = struct.unpack("<HI", read_at(f, offset + pos, CONTAINER_HEADER))
        body = pos + CONTAINER_HEADER
        if body + clen > total:
            raise NotThisFormat("npk container runs past the package")
        yield ctype, body, clen
        pos = body + clen


class _Inflate:
    """A forward-only reader over a zlib stream read from ``raw``; output is produced on demand, never all at once."""

    def __init__(self, raw: BinaryIO):
        self.raw = raw
        self.d = zlib.decompressobj()
        self.buf = b""
        self.input_done = False

    def read(self, n: int) -> bytes:
        out = []
        while n > 0:
            if self.buf:
                take, self.buf = self.buf[:n], self.buf[n:]
                out.append(take)
                n -= len(take)
                continue
            if self.d.eof:
                break
            if self.d.unconsumed_tail:
                chunk = self.d.unconsumed_tail
            else:
                if self.input_done:
                    break
                chunk = self.raw.read(CHUNK)
                if not chunk:
                    self.input_done = True
                    break
            self.buf = self.d.decompress(chunk, CHUNK)
        return b"".join(out)

    def exact(self, n: int) -> bytes:
        data = self.read(n)
        if len(data) != n:
            raise NotThisFormat("npk file container ends inside an object")
        return data


class Npk(Handler):
    name = "mikrotik-npk"
    magics = [(0, struct.pack("<I", NPK_MAGIC))]
    is_filesystem = False
    priority = 60

    def probe(self, f, offset, size):
        hdr = read_at(f, offset, NPK_HEADER)
        if len(hdr) < NPK_HEADER:
            return None
        magic, plen = struct.unpack("<II", hdr)
        if magic != NPK_MAGIC or plen < CONTAINER_HEADER:
            return None
        total = NPK_HEADER + plen
        if total > size - offset:
            return None
        first = read_at(f, offset + NPK_HEADER, CONTAINER_HEADER)
        if len(first) < CONTAINER_HEADER:
            return None
        _, clen = struct.unpack("<HI", first)
        if NPK_HEADER + CONTAINER_HEADER + clen > total:
            return None
        return self.match(offset, total)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            _magic, plen = struct.unpack("<II", read_at(f, offset, NPK_HEADER))
            total = NPK_HEADER + plen
            if length is not None:
                total = min(total, length)
            meta: dict[str, str] = {}
            squash: tuple[int, int] | None = None
            zlibs: list[tuple[int, int]] = []
            try:
                for ctype, body, clen in _containers(f, offset, total):
                    if ctype == TYPE_SQUASHFS and clen and squash is None:
                        # the first image wins; RouterOS 6 packages also carry empty type-21 entries
                        squash = (body, clen)
                    elif ctype == TYPE_ZLIB:
                        zlibs.append((body, clen))
                    elif ctype in META_TYPES and clen <= META_MAX:
                        key = META_TYPES[ctype]
                        val = _cstr(read_at(f, offset + body, clen))
                        if val and key not in meta:
                            meta[key] = val
            except NotThisFormat as ex:
                ctx.warn(f"mikrotik npk: {ex}")
            if meta:
                ctx.meta.update({f"npk_{k}": v for k, v in meta.items()})
            for body, clen in zlibs:
                self._file_container(f, offset + body, clen, ctx)
            if squash is None:
                if not zlibs:
                    raise NotThisFormat("npk without a squashfs or file container")
                return
            sq_off, sq_len = squash
            if read_at(f, offset + sq_off, 4) != b"hsqs":
                ctx.warn("mikrotik npk: squashfs container does not start with the squashfs magic")
                return
            f.seek(offset + sq_off)
            ctx.add_file("squashfs.img", f, length=sq_len, meta={"partition": "squashfs"})

    def _file_container(self, f: BinaryIO, at: int, clen: int, ctx) -> None:
        stream = _Inflate(Window(f, at, clen))
        count = 0
        while True:
            head = stream.read(OBJ_HEADER)
            if not head:
                break
            if len(head) != OBJ_HEADER:
                ctx.warn("mikrotik npk: file container ends inside an object header")
                break
            mode = struct.unpack_from("<H", head, 0)[0]
            size = struct.unpack_from("<I", head, 24)[0]
            name_len = struct.unpack_from("<H", head, 28)[0]
            if name_len == 0 or name_len > MAX_NAME:
                ctx.warn("mikrotik npk: file container object with a bad name length")
                break
            name = stream.exact(name_len).decode("utf-8", "replace")
            parts = [p for p in name.split("/") if p not in ("", ".")]
            if not parts or ".." in parts:
                ctx.warn(f"mikrotik npk: object name outside the package: {name[:80]!r}")
                # the data still has to be consumed to reach the next object
                self._skip(stream, size)
                continue
            rel = "npk-files/" + "/".join(parts)
            kind = mode & S_IFMT
            perm = mode & 0o7777
            count += 1
            if kind == S_IFDIR:
                ctx.add_dir(rel)
                continue
            if kind == S_IFLNK:
                if size > MAX_LINK:
                    ctx.warn(f"mikrotik npk: symlink {rel} longer than a path")
                    self._skip(stream, size)
                    continue
                target = stream.exact(size).decode("utf-8", "replace")
                ctx.add_symlink(rel, target)
                continue
            if kind != S_IFREG:
                self._skip(stream, size)
                ctx.add_other(rel, "npk-object")
                continue
            ctx.add_file(rel, _Limited(stream, size), mode=perm, length=size)
        if count == 0:
            ctx.warn("mikrotik npk: empty file container")

    @staticmethod
    def _skip(stream: _Inflate, size: int) -> None:
        left = size
        while left > 0:
            got = stream.read(min(left, CHUNK))
            if not got:
                raise NotThisFormat("npk file container ends inside an object")
            left -= len(got)


class _Limited:
    """A read-only view of exactly ``size`` bytes of an ``_Inflate`` stream (what add_file reads)."""

    def __init__(self, stream: _Inflate, size: int):
        self.stream = stream
        self.left = size

    def read(self, n: int = -1) -> bytes:
        if self.left <= 0:
            return b""
        want = self.left if n is None or n < 0 else min(n, self.left)
        data = self.stream.read(want)
        self.left -= len(data)
        if not data and want:
            raise NotThisFormat("npk file container ends inside an object")
        return data

    def readable(self) -> bool:
        return True


HANDLERS = [Npk]
