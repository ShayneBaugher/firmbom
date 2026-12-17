"""ARM Linux ``zImage`` (``arm-zimage``): the self-extracting 32-bit ARM kernel.

Layout (Linux ``arch/arm/boot/compressed/head.S`` and ``Documentation/arch/arm/booting.rst``): a decompressor stub
that begins with eight ``mov r0, r0`` words and a branch, a table at byte 0x24 of ``0x016f2818`` (the magic), then
the little-endian words ``start`` (0x28, the address the image is linked at, normally 0) and ``end`` (0x2c, the
address of its last byte plus one). The image is ``end - start`` bytes long (a device tree may be appended after it).
The compressed kernel (``piggy.data``) follows the stub code inside that range.

The payload is located by its own stream header: gzip (``1f 8b 08``) or xz (``fd 37 7a 58 5a 00``), tried in file
order in the first MiB after the table. A stream counts only when it decodes to its end and its own check agrees
(gzip CRC-32 and length; xz block and index checks). Members: ``decompressor-stub.bin`` (the bytes before the
stream), ``Image`` (the decoded kernel, a raw ARM Linux image) and ``tail.bin`` (bytes between the stream's end and
the end of the image, when there are some). When no gzip or xz stream decodes (LZMA-alone, LZO, LZ4 and zstd
payloads are not read here), the bytes after the table are written as ``zimage-body.bin`` with a warning so the
carver can still look at them."""

from __future__ import annotations

import gzip
import lzma
import struct
import zlib

from ..base import CHUNK, ExtractContext, Handler, NotThisFormat, read_at

MAGIC = b"\x18\x28\x6f\x01"
HEAD = 0x30
SEARCH = 1 << 20
MAX_CANDIDATES = 24
STREAMS = ((b"\x1f\x8b\x08", "gzip"), (b"\xfd7zXZ\x00", "xz"))


def _bounds(f, offset: int, size: int):
    head = read_at(f, offset, HEAD)
    if len(head) < HEAD or head[0x24:0x28] != MAGIC:
        return None
    start, end = struct.unpack_from("<II", head, 0x28)
    length = end - start
    if end <= start or length <= HEAD or length > size - offset:
        return None
    return length


def _seed(comp: bytes) -> bytes:
    """A small zImage around ``comp`` (a fuzzing seed)."""
    body = b"\x00\x00\xa0\xe1" * 8 + b"\x05\x00\x00\xea" + MAGIC + b"\0" * 8 + bytes(range(256)) * 2 + comp + b"\0" * 4
    return body[:0x28] + struct.pack("<II", 0, len(body)) + body[0x30:]


def _pieces(dec, kind: str, chunk: bytes):
    """Output of one more input chunk, at most 1 MiB at a time."""
    if kind == "gzip":
        data = chunk
        while data and not dec.eof:
            yield dec.decompress(data, 1 << 20)
            data = dec.unconsumed_tail
        return
    yield dec.decompress(chunk, 1 << 20)
    while not dec.eof and not dec.needs_input:
        yield dec.decompress(b"", 1 << 20)


def _decode(f, base: int, pos: int, end: int, kind: str, ctx: ExtractContext):
    """Decode the stream at ``base + pos`` (image ends at ``end``): (output path, source bytes used) or None."""
    dec = zlib.decompressobj(31) if kind == "gzip" else lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
    out = ctx.tempdir() / f"zimage-{pos}.out"
    total = fed = 0
    try:
        with open(out, "wb") as o:
            f.seek(base + pos)
            while not dec.eof:
                ctx.check()
                chunk = f.read(min(CHUNK, end - pos - fed))
                if not chunk:
                    return None
                fed += len(chunk)
                for part in _pieces(dec, kind, chunk):
                    total += len(part)
                    if total > ctx.budget.file_room()[0]:
                        raise ctx.budget.overrun(*ctx.budget.file_room()[1:])
                    o.write(part)
    except (zlib.error, lzma.LZMAError, EOFError):
        return None
    return (out, fed - len(dec.unused_data)) if total else None


class ArmZImage(Handler):
    name = "arm-zimage"
    fmt = "arm-zimage"
    magics = [(0x24, MAGIC)]
    carvable = False  # four bytes at a fixed offset: only a whole file is offered to it
    priority = 40

    # for bench/fuzz.py: a gzip and an xz payload behind a small stub
    fuzz_seeds = (_seed(gzip.compress(b"Linux version 1.0 " * 40, mtime=0)),
                  _seed(lzma.compress(b"Linux version 1.0 " * 40, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32)))

    def probe(self, f, offset, size):
        length = _bounds(f, offset, size)
        return None if length is None else self.match(offset, length)

    def extract(self, src, offset, length, ctx: ExtractContext, m):
        with open(src, "rb") as f:
            size = f.seek(0, 2)
            total = _bounds(f, offset, size)
            if total is None:
                raise NotThisFormat("arm zImage table")
            region = read_at(f, offset + HEAD, min(SEARCH, total - HEAD))
            found = []
            for magic, kind in STREAMS:
                p = region.find(magic)
                while p >= 0 and len(found) < MAX_CANDIDATES:
                    found.append((p, kind))
                    p = region.find(magic, p + 1)
            for p, kind in sorted(found):
                pos = HEAD + p
                done = _decode(f, offset, pos, total, kind, ctx)
                if done is None:
                    continue
                out, used = done
                ctx.add_file("decompressor-stub.bin", read_at(f, offset, pos))
                ctx.add_file("Image", out, meta={"compression": kind})
                if total - pos - used > 0:
                    ctx.add_file("tail.bin", read_at(f, offset + pos + used, total - pos - used))
                ctx.meta.update(compression=kind, payload_offset=pos, payload_bytes=used, image_bytes=total)
                ctx.consumed = total
                return
            ctx.warn("arm-zimage: no gzip or xz stream decodes (other payload compressions are not read)")
            ctx.add_file("zimage-body.bin", read_at(f, offset + HEAD, total - HEAD))
            ctx.meta.update(compression="unknown", image_bytes=total)
            ctx.consumed = total


HANDLERS = [ArmZImage]
