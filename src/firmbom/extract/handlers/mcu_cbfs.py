"""coreboot CBFS (the firmware file system inside coreboot flash images, ``LARCHIVE`` file headers).

Layout (``src/commonlib/bsd/include/commonlib/bsd/cbfs_serialized.h`` and ``util/cbfstool/cbfs_image.c`` of coreboot; every
field is big-endian):

- a file starts with ``"LARCHIVE"``, u32 data length, u32 type, u32 attributes offset, u32 data offset, then the NUL-ended
  name; the data lies ``offset`` bytes after the file's start. The next file starts at the next multiple of 64 (counted from
  the first file) after the data. Type 0xFFFFFFFF (null) is free space and type 0 a deleted file.
- attributes sit between the name and the data: ``{u32 tag, u32 length}`` and a body. ``BCZL`` carries the compression
  (0 none, 1 LZMA, 2 LZ4 frame, 3 zstd) and the size after decompression, ``hsaH`` a vboot hash (u32 algorithm, 1 SHA-1, 2 SHA-256, 3 SHA-512, then the digest)
  of the data as stored, ``StgH`` the stage header (load address, entry offset, memory size).
- x86 images end with a master header (``"ORBC"``, version, ROM size, boot block size, alignment, offset of the first file,
  architecture) whose position is the signed 32-bit offset stored in the last four bytes of the image. Images of other
  architectures usually have no header: the first file is where the CBFS region starts.

The handler is reached from the first ``LARCHIVE`` it sees, which is the first file of the region.
"""

from __future__ import annotations

import hashlib
import lzma
import struct
from pathlib import Path

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from ..codecs import CodecError, lz4block

FILE_MAGIC = b"LARCHIVE"
HEADER_MAGIC = b"ORBC"
ALIGN = 64
FILE_HEADER = 24
MAX_NAME = 1024
MAX_ATTR = 0x10000
MAX_FILES = 20_000
MAX_JUNK_STEPS = 4096

TYPE_DELETED, TYPE_NULL = 0, 0xFFFFFFFF
T_COMPRESSION, T_HASH, T_STAGE = 0x42435A4C, 0x68736148, 0x53746748
COMPRESSIONS = {0: "none", 1: "lzma", 2: "lz4", 3: "zstd"}
HASHES = {1: ("sha1", 20), 2: ("sha256", 32), 3: ("sha512", 64), 4: ("sha224", 28), 5: ("sha384", 48)}
TYPES = {
    0x01: "bootblock", 0x02: "cbfs header", 0x10: "legacy stage", 0x11: "stage", 0x20: "payload", 0x21: "fit payload",
    0x30: "option rom", 0x40: "boot splash", 0x50: "raw", 0x51: "vsa", 0x52: "mbi", 0x53: "microcode", 0x54: "intel fit",
    0x60: "fsp", 0x61: "mrc", 0x62: "mma", 0x63: "efi", 0x70: "struct", 0x80: "amd firmware", 0xAA: "cmos default",
    0xAB: "spd", 0xAC: "mrc cache", 0x1AA: "cmos layout",
}
ARCHITECTURES = {1: "x86", 0x10: "arm", 0xAA64: "aarch64", 0x100: "mips", 0xC001D0DE: "riscv", 0x407570FF: "ppc64",
                 0xFFFFFFFF: "unknown"}


class _Entry:
    __slots__ = ("pos", "length", "type", "attr_off", "offset", "name", "compression", "decomp_size", "hash", "stage")

    def __init__(self) -> None:
        self.compression = 0
        self.decomp_size: int | None = None
        self.hash: tuple[int, bytes] | None = None
        self.stage: dict[str, int] | None = None


def _parse_attributes(blob: bytes, e: _Entry) -> bool:
    pos = 0
    while pos + 8 <= len(blob):
        tag, length = struct.unpack_from(">II", blob, pos)
        if tag in (0, 0xFFFFFFFF):
            break
        if length < 8 or length % 4 or pos + length > len(blob):
            return False
        body = blob[pos + 8:pos + length]
        if tag == T_COMPRESSION and len(body) >= 8:
            e.compression, e.decomp_size = struct.unpack_from(">II", body)
        elif tag == T_HASH and len(body) >= 4:
            e.hash = (struct.unpack_from(">I", body)[0], body[4:])
        elif tag == T_STAGE and len(body) >= 16:
            load, entry, memlen = struct.unpack_from(">QII", body)
            e.stage = {"load_address": load, "entry_offset": entry, "memory_size": memlen}
        pos += length
    return True


def parse_entry(f, base: int, pos: int, end: int) -> _Entry | None:
    """The file header at absolute offset ``pos`` (data lies inside ``end``), or None when it is not a plausible one."""
    head = read_at(f, pos, FILE_HEADER)
    if len(head) < FILE_HEADER or head[:8] != FILE_MAGIC:
        return None
    e = _Entry()
    e.pos = pos
    e.length, e.type, e.attr_off, e.offset = struct.unpack_from(">IIII", head, 8)
    if e.offset < FILE_HEADER + 1 or e.offset > MAX_ATTR + MAX_NAME + FILE_HEADER or pos + e.offset + e.length > end:
        return None
    meta = read_at(f, pos + FILE_HEADER, e.offset - FILE_HEADER)
    nul = meta.find(b"\0")
    if nul < 0 or nul > MAX_NAME:
        return None
    e.name = meta[:nul].decode("utf-8", "surrogateescape")
    if e.attr_off:
        if e.attr_off < FILE_HEADER or e.attr_off >= e.offset:
            return None
        if not _parse_attributes(meta[e.attr_off - FILE_HEADER:], e):
            return None
    return e


def _next_pos(base: int, e: _Entry) -> int:
    rel = e.pos - base + e.offset + e.length
    return base + (rel + ALIGN - 1) // ALIGN * ALIGN


def walk(f, base: int, end: int):
    """Entries from the first file at ``base``; yields _Entry and stops after a long run of non-entries."""
    pos, junk = base, 0
    while pos + FILE_HEADER <= end:
        e = parse_entry(f, base, pos, end)
        if e is None:
            junk += 1
            pos += ALIGN
            if junk > MAX_JUNK_STEPS:
                return
            continue
        junk = 0
        yield e
        pos = _next_pos(base, e)


def master_header(f, base: int, end: int) -> dict | None:
    """Fields of the master header located through the pointer in the last four bytes of the region."""
    if end - base < 64:
        return None
    rel = struct.unpack("<i", read_at(f, end - 4, 4))[0]  # the pointer is little-endian, the header big-endian
    pos = end + rel
    if not (base <= pos <= end - 36):
        return None
    h = read_at(f, pos, 32)
    if len(h) < 32 or h[:4] != HEADER_MAGIC:
        return None
    _m, version, romsize, boot, align, offset, arch, _pad = struct.unpack(">8I", h)
    if version not in (0x31313131, 0x31313132) or align != ALIGN:
        return None
    return {"version": h[4:8].decode("ascii"), "rom_size": romsize,
            "bootblock_size": boot, "first_file_offset": offset, "architecture": ARCHITECTURES.get(arch, hex(arch))}


# ------------------------------------------------------------------------------------------------------ decoding

def _lz4_frame(data: bytes, max_out: int) -> bytes:
    if len(data) < 7 or data[:4] != b"\x04\x22\x4d\x18":
        raise CodecError("lz4: not a frame")
    flg = data[4]
    if flg >> 6 != 1:
        raise CodecError("lz4: unknown frame version")
    pos = 6
    content_size = None
    if flg & 0x08:
        content_size = struct.unpack_from("<Q", data, pos)[0]
        pos += 8
    if flg & 0x01:
        pos += 4
    pos += 1  # header checksum
    out = bytearray()
    while True:
        if pos + 4 > len(data):
            raise CodecError("lz4: truncated frame")
        word = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        if word == 0:
            break
        size = word & 0x7FFFFFFF
        if pos + size > len(data):
            raise CodecError("lz4: truncated block")
        block = data[pos:pos + size]
        pos += size + (4 if flg & 0x10 else 0)
        if word & 0x80000000:
            out += block
        else:
            if not flg & 0x20:
                raise CodecError("lz4: dependent blocks are not supported")
            out += lz4block.decompress(block, max_out - len(out))
        if len(out) > max_out:
            raise CodecError("lz4: output limit")
    if content_size is not None and content_size != len(out):
        raise CodecError("lz4: content size mismatch")
    return bytes(out)


def _lzma(data: bytes, max_out: int) -> bytes:
    d = lzma.LZMADecompressor(lzma.FORMAT_ALONE)
    try:
        out = d.decompress(data, max_out + 1)
    except lzma.LZMAError as ex:
        raise CodecError(f"lzma: {ex}") from ex
    if len(out) > max_out:
        raise CodecError("lzma: output limit")
    return out


def decode(e: _Entry, stored: bytes, max_out: int) -> bytes | None:
    """The file's content after decompression; None for zstd without a decoder. Raises CodecError when it is damaged."""
    if e.compression == 0:
        return stored
    limit = min(max_out, e.decomp_size) if e.decomp_size is not None else max_out
    if e.compression == 1:
        out = _lzma(stored, limit)
    elif e.compression == 2:
        out = _lz4_frame(stored, limit)
    elif e.compression == 3:
        try:
            import zstandard
        except ImportError:
            return None
        try:
            out = zstandard.ZstdDecompressor().decompressobj().decompress(stored)
        except zstandard.ZstdError as ex:
            raise CodecError(f"zstd: {ex}") from ex
    else:
        raise CodecError(f"unknown compression {e.compression}")
    if e.decomp_size is not None and len(out) != e.decomp_size:
        raise CodecError(f"decompressed size {len(out)} differs from the recorded {e.decomp_size}")
    return out


def hash_state(e: _Entry, stored: bytes) -> str | None:
    if e.hash is None:
        return None
    algo, digest = e.hash
    if algo not in HASHES:
        return "unknown-algorithm"
    name, size = HASHES[algo]
    if len(digest) < size:
        return "short"
    return "ok" if hashlib.new(name, stored).digest() == digest[:size] else "mismatch"


# ------------------------------------------------------------------------------------------------------ handler

class Cbfs(Handler):
    name = "cbfs"
    fmt = "cbfs"
    magics = [(0, FILE_MAGIC)]
    is_filesystem = True
    priority = 55

    def probe(self, f, offset, size):
        first = parse_entry(f, offset, offset, size)
        if first is None:
            return None
        last = first
        for i, e in enumerate(walk(f, offset, size)):
            last = e
            if i >= MAX_FILES:
                break
        extent = last.pos + last.offset + last.length - offset
        if master_header(f, offset, size):  # the region runs on to the trailing master header (and any boot block)
            extent = size - offset
        return self.match(offset, extent, first_file=first.name)

    def extract(self, src: Path, offset: int, length: int | None, ctx: ExtractContext, m: Match) -> None:
        with open(src, "rb") as f:
            f.seek(0, 2)
            end = f.tell() if length is None else min(f.tell(), offset + length)
            if parse_entry(f, offset, offset, end) is None:
                raise NotThisFormat("cbfs first file")
            hdr = master_header(f, offset, end)
            if hdr:
                ctx.meta["master_header"] = hdr
            made_dirs: set[str] = set()
            files, last_end = 0, offset
            for e in walk(f, offset, end):
                ctx.check()
                last_end = e.pos + e.offset + e.length
                if e.type in (TYPE_NULL, TYPE_DELETED):
                    continue
                files += 1
                if files > MAX_FILES:
                    ctx.warn("cbfs: too many files; stopped")
                    break
                self._file(ctx, f, e, made_dirs)
            ctx.consumed = last_end - offset

    @staticmethod
    def _rel(name: str) -> str | None:
        parts = [p for p in name.replace("\\", "/").split("/") if p not in ("", ".")]
        if not parts or ".." in parts:
            return None
        return "/".join(parts)

    def _file(self, ctx: ExtractContext, f, e: _Entry, made_dirs: set[str]) -> None:
        rel = self._rel(e.name)
        if rel is None:
            ctx.warn(f"cbfs: skipped a file named {e.name!r}")
            return
        parts = rel.split("/")
        for i in range(1, len(parts)):
            d = "/".join(parts[:i])
            if d not in made_dirs:
                made_dirs.add(d)
                ctx.add_dir(d)
        stored = read_at(f, e.pos + e.offset, e.length)
        info: dict = {"cbfs_type": TYPES.get(e.type, hex(e.type)), "compression": COMPRESSIONS.get(e.compression, "?")}
        if e.stage:
            info["stage"] = e.stage
        state = hash_state(e, stored)
        if state:
            info["hash"] = state
            if state == "mismatch":
                ctx.warn(f"cbfs: {rel} does not match its recorded hash")
        room = ctx.budget.file_room()[0]
        try:
            data = decode(e, stored, room)
        except CodecError as ex:
            ctx.warn(f"cbfs: {rel}: {ex}")
            ctx.add_file(rel + ".compressed", stored, meta=info)
            return
        if data is None:
            ctx.warn(f"cbfs: {rel} is zstd compressed and no decoder is available; stored as is")
            ctx.add_file(rel + ".zst", stored, meta=info)
            return
        if e.decomp_size is not None and e.compression:
            info["decompressed_size"] = e.decomp_size
        ctx.add_file(rel, data, meta=info)


HANDLERS = [Cbfs]
