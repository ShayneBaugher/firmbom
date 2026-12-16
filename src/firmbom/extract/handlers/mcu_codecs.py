"""Containers around the small codecs of ``extract/codecs`` that have a real header of their own.

The codecs themselves (heatshrink, FastLZ, LZJB, bare LZF, bare LZ4 blocks, LZSS) are streams without a header: they
are not carved here, other handlers call them. Two containers can be recognised on their own:

- **qpress** archive (Lasse Mikkel Reinhold's ``qpress``, whose source documents the layout in the comment at the top
  of ``qpress.cpp``; http://www.quicklz.com/): ``"qpress10"`` + u64 chunk size, then ``D`` + u32 n + name + NUL (enter a
  directory), ``U`` (leave it) and ``F`` + u32 n + name + NUL (a file) followed by data blocks ``"NEWBNEWB"`` + u64
  recovery information + u32 adler32 of the packet + a QuickLZ packet, ended by ``"ENDSENDS"`` + u64. Every packet's
  adler32 is checked before it is decoded and each decoded chunk may not exceed the stated chunk size.
- **lzf** block file (the ``lzf`` tool of liblzf, ``lzf.c``): blocks ``"ZV\\0"`` + u16 compressed length + u16 original
  length + LZF data, or ``"ZV\\1"`` + u16 length + stored bytes (big endian). A block is accepted only when it decodes
  to exactly its stated length.
"""

from __future__ import annotations

import struct
import zlib
from pathlib import Path
from typing import BinaryIO, Iterator

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from ..codecs import CodecError, lzf, quicklz
from .partitions import GenReader

QP_MAGIC = b"qpress10"
QP_MAX_CHUNK = 512 << 20
QP_MAX_NAME = 4096
QP_OVERHEAD = 400


def _out_name(m: Match, ext: str) -> str:
    name = (m.info.get("inner_name") or m.info.get("src_name") or "data").split("/")[-1]
    if name.lower().endswith(ext) and len(name) > len(ext):
        return name[: -len(ext)]
    if name.startswith("@0x"):
        return "decompressed"
    return name + ".out"


# ------------------------------------------------------------------------------------------------ qpress
class _QpressReader:
    def __init__(self, f: BinaryIO, base: int, end: int):
        self.f, self.base, self.end = f, base, end
        hdr = self.read(0, 16)
        if hdr[:8] != QP_MAGIC:
            raise NotThisFormat("no qpress header")
        self.chunk = struct.unpack_from("<Q", hdr, 8)[0]
        if not 1 <= self.chunk <= QP_MAX_CHUNK:
            raise NotThisFormat("qpress chunk size out of range")
        self.pos = 16

    def read(self, pos: int, n: int) -> bytes:
        if pos < 0 or n < 0 or self.base + pos + n > self.end:
            raise CodecError("qpress: read past the end of the archive")
        return read_at(self.f, self.base + pos, n)

    def name(self) -> bytes:
        n = struct.unpack("<I", self.read(self.pos + 1, 4))[0]
        if n > QP_MAX_NAME:
            raise CodecError("qpress: name too long")
        raw = self.read(self.pos + 5, n + 1)
        if raw[-1] != 0:
            raise CodecError("qpress: name is not terminated")
        self.pos += 5 + n + 1
        return raw[:-1]

    def packets(self) -> Iterator[bytes]:
        """The decoded chunks of the file whose header was just read, up to and including its ENDSENDS trailer."""
        while True:
            tag = self.read(self.pos, 8)
            if tag == b"ENDSENDS":
                self.read(self.pos + 8, 8)
                self.pos += 16
                return
            if tag != b"NEWBNEWB":
                raise CodecError("qpress: block marker missing")
            want = struct.unpack("<I", self.read(self.pos + 16, 4))[0]
            head = self.read(self.pos + 20, 9)
            _hdr, csize, dsize, _lvl, _comp = quicklz.header(head)  # (a 3-byte header also fits the nine bytes read)
            if csize > self.chunk + QP_OVERHEAD or dsize > self.chunk:
                raise CodecError("qpress: packet larger than the chunk size")
            packet = self.read(self.pos + 20, csize)
            if zlib.adler32(packet) != want:
                raise CodecError("qpress: packet checksum mismatch")
            if head[0] & 0x30:
                raise CodecError("qpress: packet uses a streaming buffer")
            out = quicklz.decompress(packet, self.chunk)
            self.pos += 20 + csize
            yield out


class Qpress(Handler):
    name = "qpress"
    fmt = "qpress"
    magics = [(0, QP_MAGIC)]
    isolate = True

    def probe(self, f, offset, size):
        if size - offset < 16 + 6 + 16:
            return None
        try:
            rd = _QpressReader(f, offset, size)
            first = rd.read(16, 1)
            if first not in (b"D", b"F"):
                return None
            rd.name()
        except (NotThisFormat, CodecError, struct.error):
            return None
        return self.match(offset, None)

    def extract(self, src: Path, offset: int, length: int | None, ctx: ExtractContext, m: Match) -> None:
        with open(src, "rb") as f:
            f.seek(0, 2)
            fsize = f.tell()
            end = fsize if length is None else min(fsize, offset + length)
            rd = _QpressReader(f, offset, end)
            ctx.meta["chunk_size"] = rd.chunk
            stack: list[str] = []
            files = 0
            try:
                while rd.pos < end - offset:
                    ctx.check()
                    kind = rd.read(rd.pos, 1)
                    if kind == b"D":
                        stack.append(rd.name().decode("utf-8", "surrogateescape"))
                        ctx.add_dir("/".join(stack))
                    elif kind == b"U":
                        if stack:
                            stack.pop()
                        rd.pos += 1
                    elif kind == b"F":
                        nm = rd.name().decode("utf-8", "surrogateescape")
                        rel = "/".join(stack + [nm])
                        self._file(ctx, rd, rel)
                        files += 1
                    else:
                        raise CodecError("qpress: unknown entry type")
            except CodecError as ex:
                if not ctx.entries:
                    raise NotThisFormat(str(ex)) from ex
                ctx.warn(f"qpress archive damaged after {files} file(s): {ex}")
            ctx.consumed = rd.pos

    @staticmethod
    def _file(ctx: ExtractContext, rd: _QpressReader, rel: str) -> None:
        failure: list[str] = []
        it = rd.packets()
        try:
            first = next(it, b"")
        except CodecError as ex:  # nothing of the file is verified: record it as damaged, not as an empty file
            ctx.add_other(rel, "damaged")
            raise CodecError(f"{rel}: {ex}") from ex

        def gen() -> Iterator[bytes]:
            yield first
            try:
                yield from it
            except CodecError as ex:
                failure.append(str(ex))

        ctx.add_file(rel, GenReader(gen()))
        if failure:
            ctx.warn(f"{rel}: {failure[0]}; the file is cut at the damaged block")
            raise CodecError(failure[0])


# ------------------------------------------------------------------------------------------------ lzf blocks
def _lzf_block(f: BinaryIO, pos: int, end: int) -> tuple[int, bytes] | None:
    """(length of the block, its decoded bytes) at ``pos``, or None when it is not a valid block."""
    head = read_at(f, pos, 7)
    if head[:2] != b"ZV" or len(head) < 5:
        return None
    if head[2] == 0:
        if len(head) < 7:
            return None
        clen, ulen = struct.unpack(">HH", head[3:7])
        if not clen or not ulen or pos + 7 + clen > end:
            return None
        body = read_at(f, pos + 7, clen)
        try:
            out = lzf.decompress(body, ulen)
        except CodecError:
            return None
        return (7 + clen, out) if len(out) == ulen else None
    if head[2] == 1:
        n = struct.unpack(">H", head[3:5])[0]
        if not n or pos + 5 + n > end:
            return None
        return 5 + n, read_at(f, pos + 5, n)
    return None


class LzfBlocks(Handler):
    name = "lzf_blocks"
    fmt = "lzf"
    uses_source_name = True
    magics = [(0, b"ZV\x00"), (0, b"ZV\x01")]
    priority = 40

    def probe(self, f, offset, size):
        blk = _lzf_block(f, offset, size)
        if blk is None:
            return None
        n, _out = blk
        if read_at(f, offset, 3)[2] == 1:
            # a stored block is 5 bytes of header: demand that it is followed by another block or the end of the file
            nxt = offset + n
            if nxt != size and _lzf_block(f, nxt, size) is None:
                return None
        return self.match(offset, None)

    def extract(self, src: Path, offset: int, length: int | None, ctx: ExtractContext, m: Match) -> None:
        with open(src, "rb") as f:
            f.seek(0, 2)
            fsize = f.tell()
            end = fsize if length is None else min(fsize, offset + length)
            pos = offset
            parts: list[bytes] = []
            total = 0
            while pos < end:
                ctx.check()
                blk = _lzf_block(f, pos, end)
                if blk is None:
                    break
                pos += blk[0]
                total += len(blk[1])
                if total > ctx.budget.file_room()[0]:
                    raise ctx.budget.overrun(*ctx.budget.file_room()[1:])
                parts.append(blk[1])
            if not parts:
                raise NotThisFormat("lzf: no valid block")
            ctx.consumed = pos - offset
            if pos < end and length is None:
                ctx.warn("lzf: data after the last valid block was left alone")
            ctx.add_file(_out_name(m, ".lzf"), b"".join(parts))


HANDLERS = [Qpress, LzfBlocks]
