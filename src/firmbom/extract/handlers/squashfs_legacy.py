"""Pure-Python reader for SquashFS images the library in fs_a.py cannot read.

Covered:
  - SquashFS 2.0/2.1 and 3.0/3.1, both byte orders. Metadata and data blocks are zlib. Where a block does
    not decode as zlib, LZMA-alone, raw LZMA1 with the common default properties (lc=3, lp=0, pb=2, 8 MiB
    dictionary) and the vendor 5-byte-header LZMA1 block (props byte + dictionary size + raw stream; the
    shsq variant) are tried, in that order, and whichever worked first is tried first for the next block.
  - Vendor magics shsq, qshs, sqlz, tqsh and hsqt (binwalk's list): same 2.x/3.x layout with a vendor magic.
    The byte order is not fixed by the magic: each order is tried and the first whose superblock is sane and
    whose first metadata block decodes is used (MAGIC_ORDER). Only the shsq layout is verified against a real
    image (DVRF v0.3); the others are unverified.
  - SquashFS 4.0, big-endian: gzip, xz, LZMA-alone, lz4 (when the ``lz4`` module imports) and zstd (when
    ``zstandard`` imports). lzo is not implemented and raises Unsupported; the caller then uses the external tool.

Not covered: SquashFS 1.x (its inode and directory layouts differ; skipped), and little-endian 4.0, which
stays on PySquashfsImage. This module can read little-endian 4.0 too, which the tests use as a cross-check.

Layout notes (the authoritative source is squashfs-tools 3.4 read_fs.c / unsquashfs.c and 2.2 squashfs_fs.h):
  - Bitfields in v2/v3 inodes and directory headers are read MSB-first on big-endian images and LSB-first on
    little-endian images (the SQUASHFS_SWAP_* macros). ``_bits`` implements both orders.
  - Metadata blocks carry a 2-byte header: bit 15 set means stored uncompressed, low 15 bits are the size.
    Inode and directory records may span metadata blocks; ``_span`` follows the chain.
  - A data block-list entry is a 24-bit stored size plus bit 24 for "stored uncompressed"; zero is a hole.
  - A directory's file_size counts 3 bytes more than its listing.

Bounds: metadata blocks are at most 8 KiB, data blocks at most the image block size (1 MiB at most), every
read is checked against the image size, metadata chains are capped, a block list is capped at 8 MiB, a
directory listing at 16 MiB, directory depth at MAX_DIR_DEPTH, directory loops are cut by inode position,
and codec output is capped before it is allocated (LZMA dictionaries are limited with memlimit).
Malformed data raises _Bad or Unsupported; read_image() raises before adding any entry when the superblock or
the root directory is unreadable, so the caller can fall back to the external tool without duplicates.
"""

from __future__ import annotations

import io
import lzma
import stat as stmod
import struct
import zlib
from collections import OrderedDict
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import BinaryIO, Callable, Iterator

from ..base import ExtractContext, LimitExceeded

MAX_DIR_DEPTH = 256  # matches fs_a.MAX_DIR_DEPTH
MAX_META = 8192
MAX_TABLE_SHIFT = 0x2000  # a metadata block is at most 8 KiB, so a shift of two blocks is the most this searches
SHIFT_SEARCH_HEADERS = 1 << 18  # block headers the whole shift search may read (a real inode table: a few thousand)
MAX_DATA = 1 << 20
MIN_BLOCK = 512
MAX_BLOCKLIST_BYTES = 8 << 20
MAX_DIR_BYTES = 16 << 20
MAX_SPAN = 32 << 20
META_CACHE = 64
FRAG_CACHE = 8
NO_FRAGMENT = 0xFFFFFFFF
PAGE = 4096
LZMA_MEMLIMIT = 64 << 20
XZ_MEMLIMIT = 256 << 20

_S_TYPES = {
    1: stmod.S_IFDIR, 2: stmod.S_IFREG, 3: stmod.S_IFLNK, 4: stmod.S_IFBLK, 5: stmod.S_IFCHR,
    6: stmod.S_IFIFO, 7: stmod.S_IFSOCK, 8: stmod.S_IFDIR, 9: stmod.S_IFREG,
}
# v4 extended inode types map to their basic type for kind and mode
_V4_BASIC = {8: 1, 9: 2, 10: 3, 11: 4, 12: 5, 13: 6, 14: 7}
_V4_COMPRESSION = {1: "gzip", 2: "lzma", 4: "xz", 5: "lz4", 6: "zstd"}


class _Bad(Exception):
    """Internal: a structure inside the image is malformed or points outside it."""


class Unsupported(Exception):
    """The image is recognised but uses something this reader does not implement (for example lzo)."""


# --------------------------------------------------------------------------- bit and byte helpers

def _bits(b: bytes, pos: int, n: int, be: bool) -> int:
    """A bitfield of ``n`` bits at bit ``pos`` of the structure starting at ``b[0]``, in squashfs's order."""
    first = pos >> 3
    last = (pos + n - 1) >> 3
    chunk = b[first:last + 1]
    if len(chunk) != last - first + 1:
        raise _Bad("bitfield outside the structure")
    width = len(chunk) * 8
    if be:
        v = int.from_bytes(chunk, "big")
        shift = width - (pos & 7) - n
    else:
        v = int.from_bytes(chunk, "little")
        shift = pos & 7
    return (v >> shift) & ((1 << n) - 1)


def _name(raw: bytes) -> str:
    return raw.decode("utf-8", "surrogateescape")


def _join(prefix: str, name: str) -> str:
    return f"{prefix}/{name}" if prefix else name


# --------------------------------------------------------------------------- codecs

def _zlib_decode(payload: bytes, max_out: int, expected: int | None) -> bytes:
    d = zlib.decompressobj()
    out = d.decompress(payload, max_out + 1)
    if len(out) > max_out or not d.eof:
        raise _Bad("zlib: not a complete stream within the block bound")
    return out


def _lzma_alone_decode(payload: bytes, max_out: int, expected: int | None) -> bytes:
    d = lzma.LZMADecompressor(lzma.FORMAT_ALONE, memlimit=LZMA_MEMLIMIT)
    out = d.decompress(payload, max_out + 1)
    if len(out) > max_out or not d.eof:
        raise _Bad("lzma-alone: not a complete stream within the block bound")
    return out


_RAW_FILTERS = [{"id": lzma.FILTER_LZMA1, "lc": 3, "lp": 0, "pb": 2, "dict_size": 8 << 20}]


def _dict(dict_size: int, max_out: int) -> int:
    """The LZMA dictionary to allocate: the declared size, but never more than a block of output can use (the decoder
    reserves the whole dictionary up front, and a hostile header may claim 64 MiB for every block)."""
    return min(max(dict_size, 4096), max(4096, -(-max_out // 4096) * 4096), 64 << 20)


def _lzma_v4_decode(payload: bytes, max_out: int, expected: int | None) -> bytes:
    """SquashFS 4.0 compression id 2 ("lzma"). Two block layouts are seen on OpenWrt-era images:
    the 13-byte header of the LZMA-alone format (properties byte, 32-bit dictionary size, 64-bit uncompressed size)
    followed by a raw LZMA1 stream, and the 5-byte header of the squashfs-lzma patch (properties byte, 32-bit
    dictionary size) followed by the raw stream with no size field. The 13-byte form is tried first; a block that
    does not decode in it is decoded in the 5-byte form (a CPE510 v3 image: properties 0x6d, dictionary 16 MiB)."""
    try:
        return _lzma_v4_13(payload, max_out, expected)
    except (_Bad, lzma.LZMAError) as first:
        try:
            return _lzma_hdr5_decode(payload, max_out, expected)
        except (_Bad, lzma.LZMAError):
            raise first from None


def _lzma_v4_13(payload: bytes, max_out: int, expected: int | None) -> bytes:
    if len(payload) < 14:
        raise _Bad("lzma: block shorter than its header")
    props = payload[0]
    if props >= 9 * 5 * 5:
        raise _Bad("lzma: bad properties byte")
    lc, rest = props % 9, props // 9
    lp, pb = rest % 5, rest // 5
    (dict_size,) = struct.unpack_from("<I", payload, 1)
    (usize,) = struct.unpack_from("<Q", payload, 5)
    filters = [{"id": lzma.FILTER_LZMA1, "lc": lc, "lp": lp, "pb": pb,
                "dict_size": _dict(dict_size, max_out)}]
    d = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=filters)
    out = d.decompress(payload[13:], max_out + 1)
    if len(out) > max_out or (usize != 0xFFFFFFFFFFFFFFFF and len(out) > usize):
        raise _Bad("lzma: block longer than its declared size")
    if expected is not None and len(out) < expected:
        raise _Bad("lzma: block shorter than its declared size")
    return out


def _lzma_raw_decode(payload: bytes, max_out: int, expected: int | None) -> bytes:
    d = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[{**_RAW_FILTERS[0], "dict_size": _dict(8 << 20, max_out)}])
    if expected is not None:
        # a raw LZMA1 stream may carry no end marker, so the output length is the only bound: stop at it
        out = d.decompress(payload, expected)
        if len(out) < expected:
            raise _Bad("lzma-raw: stream ends before the block's length")
        return out
    out = d.decompress(payload, max_out + 1)
    if len(out) > max_out or not d.eof:
        raise _Bad("lzma-raw: not a complete stream within the block bound")
    return out


def _lzma_hdr5_decode(payload: bytes, max_out: int, expected: int | None) -> bytes:
    """Vendor squashfs-3 LZMA block (shsq and the other vendor magics): a 5-byte header (properties byte, 32-bit
    dictionary size) followed by a raw LZMA1 stream with no size field. Checked against the first metadata
    block of DVRF v0.3 (properties 0x5d, dictionary 64 KiB, stream from byte 5). With no expected length the
    block ends at the end marker or at the output bound."""
    if len(payload) < 6:
        raise _Bad("lzma5: block shorter than its header")
    props = payload[0]
    if props >= 9 * 5 * 5:
        raise _Bad("lzma5: bad properties byte")
    lc, rest = props % 9, props // 9
    lp, pb = rest % 5, rest // 5
    (dict_size,) = struct.unpack_from("<I", payload, 1)
    filters = [{"id": lzma.FILTER_LZMA1, "lc": lc, "lp": lp, "pb": pb,
                "dict_size": _dict(dict_size, max_out)}]
    d = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=filters)
    if expected is not None:
        out = d.decompress(payload[5:], expected)
        if len(out) < expected:
            raise _Bad("lzma5: block shorter than its declared size")
        return out
    out = d.decompress(payload[5:], max_out)
    if not out:
        raise _Bad("lzma5: no output")
    return out


def _xz_decode(payload: bytes, max_out: int, expected: int | None) -> bytes:
    d = lzma.LZMADecompressor(lzma.FORMAT_XZ, memlimit=XZ_MEMLIMIT)
    out = d.decompress(payload, max_out + 1)
    if len(out) > max_out or not d.eof:
        raise _Bad("xz: not a complete stream within the block bound")
    return out


def _lz4_decode(payload: bytes, max_out: int, expected: int | None) -> bytes:
    import lz4.block as lz4_block  # noqa: PLC0415 - optional dependency
    try:
        return lz4_block.decompress(payload, uncompressed_size=max_out)
    except Exception as ex:  # noqa: BLE001 - the library raises its own error type
        raise _Bad(f"lz4: {ex}") from ex


def _zstd_decode(payload: bytes, max_out: int, expected: int | None) -> bytes:
    import zstandard  # noqa: PLC0415 - optional dependency
    try:
        return zstandard.ZstdDecompressor().decompress(payload, max_output_size=max_out)
    except Exception as ex:  # noqa: BLE001
        raise _Bad(f"zstd: {ex}") from ex


_LEGACY_CODECS: dict[str, Callable[[bytes, int, int | None], bytes]] = {
    "zlib": _zlib_decode,
    "lzma-alone": _lzma_alone_decode,
    "lzma-raw": _lzma_raw_decode,
    "lzma-hdr5": _lzma_hdr5_decode,
}


def _v4_codec(comp: int) -> Callable[[bytes, int, int | None], bytes]:
    if comp == 1:
        return _zlib_decode
    if comp == 2:
        return _lzma_v4_decode
    if comp == 4:
        return _xz_decode
    if comp == 5:
        try:
            import lz4.block  # noqa: F401, PLC0415
        except ImportError as ex:
            raise Unsupported("lz4 compression and the lz4 module is not installed") from ex
        return _lz4_decode
    if comp == 6:
        try:
            import zstandard  # noqa: F401, PLC0415
        except ImportError as ex:
            raise Unsupported("zstd compression and the zstandard module is not installed") from ex
        return _zstd_decode
    if comp == 3:
        raise Unsupported("lzo compression (no lzo module is available)")
    raise Unsupported(f"compression id {comp}")


# --------------------------------------------------------------------------- superblock

@dataclass
class Super:
    major: int
    minor: int
    be: bool
    inodes: int
    block_size: int
    block_log: int
    fragments: int
    flags: int
    root_block: int
    root_off: int
    bytes_used: int
    inode_table: int
    dir_table: int
    frag_table: int
    compression: int = 0  # v4 only
    check: bool = False  # v2/v3 CHECK flag: metadata headers are 3 bytes
    mkfs_time: int = 0
    table_shift: int = 0  # bytes the table pointers, and the block pointers in the index tables, are short by
    extra: dict = field(default_factory=dict)

    @property
    def endian(self) -> str:
        return "big" if self.be else "little"

    @property
    def version(self) -> str:
        return f"{self.major}.{self.minor}"


# Byte orders to try for each magic, in order. The standard magics fix the order. The vendor magics (the set
# binwalk's squashfs signature lists) do not say it, so both orders are tried and the first one whose superblock
# is plausible AND whose first metadata block decodes (trial in parse_superblock) is used. On DVRF v0.3 "shsq"
# is little-endian; the "qshs" mirror of "sqsh" is tried big-endian first.
MAGIC_ORDER: dict[bytes, tuple[bool, ...]] = {
    b"hsqs": (False,), b"sqsh": (True,),
    b"shsq": (False, True), b"qshs": (True, False), b"sqlz": (False, True),
    b"tqsh": (False, True), b"hsqt": (False, True),
}


def parse_superblock(head: bytes, size: int, trial: Callable[["Super"], bool] | None = None) -> Super:
    """Parse and sanity-check a 2.x, 3.x or 4.0 superblock. ``size`` is the image size in bytes. ``trial`` is
    applied only for vendor magics (more than one byte order): it must accept the superblock's first metadata
    block."""
    if len(head) < 119:  # the longest superblock read here (v2/v3); v4 needs 96
        raise _Bad("superblock truncated")
    orders = MAGIC_ORDER.get(bytes(head[:4]))
    if orders is None:
        raise _Bad("no squashfs magic")
    last: _Bad = _Bad("no byte order fits")
    for be in orders:
        try:
            sb = _parse_superblock_as(head, size, be)
        except _Bad as ex:
            last = ex
            continue
        if len(orders) > 1 and trial is not None and not trial(sb):
            last = _Bad("first metadata block does not decode in this byte order")
            continue
        return sb
    raise last


def _parse_superblock_as(head: bytes, size: int, be: bool) -> Super:
    e = ">" if be else "<"
    major, minor = struct.unpack_from(e + "HH", head, 28)
    inodes = struct.unpack_from(e + "I", head, 4)[0]
    if major in (2, 3):
        root = struct.unpack_from(e + "Q", head, 43)[0]
        if minor > 1:
            raise _Bad(f"squashfs {major}.{minor} is not read here")
        block_size = struct.unpack_from(e + "I", head, 51)[0]
        block_log = struct.unpack_from(e + "H", head, 34)[0]
        flags = head[36]
        fragments = struct.unpack_from(e + "I", head, 55)[0]
        mkfs_time = struct.unpack_from(e + "I", head, 39)[0]
        if major == 2:
            bytes_used, inode_table, dir_table, frag_table = (
                struct.unpack_from(e + "I", head, 8)[0], struct.unpack_from(e + "I", head, 20)[0],
                struct.unpack_from(e + "I", head, 24)[0], struct.unpack_from(e + "I", head, 59)[0])
        else:
            bytes_used, inode_table, dir_table, frag_table = (
                struct.unpack_from(e + "Q", head, 63)[0], struct.unpack_from(e + "Q", head, 87)[0],
                struct.unpack_from(e + "Q", head, 95)[0], struct.unpack_from(e + "Q", head, 103)[0])
        sb = Super(major, minor, be, inodes, block_size, block_log, fragments, flags, root >> 16, root & 0xFFFF,
                   bytes_used, inode_table, dir_table, frag_table, check=bool(flags & 0x04), mkfs_time=mkfs_time)
    elif major == 4:
        root = struct.unpack_from(e + "Q", head, 32)[0]
        block_size, fragments, comp, block_log, flags = struct.unpack_from(e + "IIHHH", head, 12)
        bytes_used = struct.unpack_from(e + "Q", head, 40)[0]
        inode_table = struct.unpack_from(e + "Q", head, 64)[0]
        dir_table = struct.unpack_from(e + "Q", head, 72)[0]
        frag_table = struct.unpack_from(e + "Q", head, 80)[0]
        mkfs_time = struct.unpack_from(e + "I", head, 8)[0]
        sb = Super(major, minor, be, inodes, block_size, block_log, fragments, flags, root >> 16, root & 0xFFFF,
                   bytes_used, inode_table, dir_table, frag_table, compression=comp, mkfs_time=mkfs_time)
    else:
        raise _Bad(f"squashfs major version {major} is not read here")
    if minor > 1 and major != 4:
        raise _Bad("bad minor version")
    if not (MIN_BLOCK <= sb.block_size <= MAX_DATA) or sb.block_size & (sb.block_size - 1):
        raise _Bad(f"block size {sb.block_size} is not a power of two in range")
    if (1 << sb.block_log) != sb.block_size:
        raise _Bad("block_log does not match block size")
    if sb.inodes == 0:
        raise _Bad("no inodes")
    if not (0 < sb.inode_table < sb.bytes_used and 0 < sb.dir_table < sb.bytes_used):
        raise _Bad("table offsets outside bytes_used")
    if sb.bytes_used <= 0 or sb.bytes_used > (1 << 48):
        raise _Bad("bytes_used out of range")
    if sb.inode_table >= size or sb.dir_table >= size:
        raise _Bad("tables start beyond the image")
    if major == 4 and (sb.compression < 1 or sb.compression > 6):
        raise Unsupported(f"compression id {sb.compression}")
    return sb


def _shifted(sb: Super, delta: int) -> Super:
    """The superblock with its table pointers moved by ``delta`` bytes (an absent fragment table stays absent)."""
    frag = sb.frag_table if sb.frag_table == 0xFFFFFFFFFFFFFFFF else sb.frag_table + delta
    return replace(sb, inode_table=sb.inode_table + delta, dir_table=sb.dir_table + delta, frag_table=frag,
                   table_shift=sb.table_shift + delta)


def _trial_first_meta(f: BinaryIO, base: int, size: int, sb: Super) -> bool:
    """Vendor magics: the first inode-table metadata block must decode with one of the codecs."""
    try:
        data, _ = _Reader(f, base, size, sb)._meta(sb.inode_table)
    except (_Bad, lzma.LZMAError, zlib.error, struct.error, OSError, ValueError):
        return False
    return len(data) > 0


def probe_legacy(head: bytes, remaining: int, f: BinaryIO | None = None, base: int = 0) -> dict | None:
    """Superblock check for fs_a.Squashfs.probe. None when the bytes are not a plausible 2.x/3.x image. With ``f``
    (the file) and ``base`` (the image offset), a vendor magic also needs its first metadata block to decode."""
    def trial(sb: Super) -> bool:
        return f is not None and _trial_first_meta(f, base, remaining, sb)

    try:
        sb = parse_superblock(head, remaining, trial)
    except (_Bad, struct.error):
        return None
    if sb.major not in (2, 3):
        return None
    length = min(remaining, (sb.bytes_used + PAGE - 1) & ~(PAGE - 1))
    return {
        "version": sb.version, "major": sb.major, "endian": "<" if not sb.be else ">", "block_size": sb.block_size,
        "compression": "zlib", "compression_name": "zlib, lzma-alone or lzma-raw per block", "inodes": sb.inodes,
        "bytes_used": sb.bytes_used, "truncated": sb.bytes_used > remaining, "length": length,
    }


# --------------------------------------------------------------------------- reader

@dataclass
class Node:
    kind: str  # dir | file | symlink | device | fifo | socket | unknown
    mode: int
    mtime: int
    key: tuple[int, int]
    size: int = 0
    start: int = 0  # file: absolute image position of the first data block
    frag: int = NO_FRAGMENT
    frag_off: int = 0
    nblocks: int = 0
    blocks_at: tuple[int, int] = (0, 0)  # (metadata block position, offset) of the block list
    dir_block: int = 0
    dir_off: int = 0
    target: bytes = b""


class _ChunkStream(io.RawIOBase):
    """Adapts a bytes iterator to a readable stream for ctx.add_file."""

    def __init__(self, chunks: Iterator[bytes]):
        self.chunks = chunks
        self.buf = b""
        self.done = False

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:  # type: ignore[override]
        while not self.buf and not self.done:
            try:
                self.buf = next(self.chunks)
            except StopIteration:
                self.done = True
        n = min(len(b), len(self.buf))
        b[:n] = self.buf[:n]
        self.buf = self.buf[n:]
        return n


class _Reader:
    def __init__(self, f: BinaryIO, base: int, size: int, sb: Super):
        self.f = f
        self.base = base
        self.size = size
        self.sb = sb
        self.e = ">" if sb.be else "<"
        self.v4 = sb.major == 4
        self.order = ["zlib", "lzma-alone", "lzma-raw", "lzma-hdr5"]
        self.v4_decode = _v4_codec(sb.compression) if self.v4 else None
        self.meta_cache: OrderedDict[int, tuple[bytes, int]] = OrderedDict()
        self.frag_cache: OrderedDict[int, bytes] = OrderedDict()

    # -- bounded access ------------------------------------------------------
    def _read(self, pos: int, n: int) -> bytes:
        if pos < 0 or n < 0 or pos + n > self.size:
            raise _Bad(f"read of {n} bytes at {pos:#x} is outside the image ({self.size:#x} bytes)")
        self.f.seek(self.base + pos)
        data = self.f.read(n)
        if len(data) != n:
            raise _Bad(f"short read at {pos:#x}")
        return data

    def _u(self, b: bytes, pos: int, fmt: str) -> int:
        return struct.unpack_from(self.e + fmt, b, pos)[0]

    # -- codecs ---------------------------------------------------------------
    def _decode(self, payload: bytes, max_out: int, expected: int | None) -> bytes:
        if self.v4_decode is not None:
            return self.v4_decode(payload, max_out, expected)
        last: Exception | None = None
        for name in list(self.order):
            try:
                out = _LEGACY_CODECS[name](payload, max_out, expected)
            except (_Bad, lzma.LZMAError, zlib.error) as ex:
                last = ex.with_traceback(None)  # a kept traceback would keep each failed decoder's dictionary alive
                continue
            if self.order[0] != name:  # sticky: the codec that worked is tried first for the next block
                self.order.remove(name)
                self.order.insert(0, name)
            return out
        raise _Bad(f"no codec decodes the block ({last})")

    # -- table placement ------------------------------------------------------
    def _chain_lands(self, start: int, end: int, budget: list[int]) -> bool:
        """Header-only walk of a metadata block chain from ``start``: True when, in one of the two header byte orders,
        the blocks end exactly at ``end`` (the next table) and there is at least one block. ``budget`` is the number
        of headers the whole shift search may still read; it is decremented here."""
        for e in (self.e, "<" if self.e == ">" else ">"):
            pos, steps = start, 0
            try:
                while pos < end and steps < 1 << 16:
                    if budget[0] <= 0:
                        return False
                    budget[0] -= 1
                    (c,) = struct.unpack(e + "H", self._read(pos, 2))
                    size = c & 0x7FFF
                    if size == 0 or size > MAX_META + 64:
                        break
                    pos += 2 + size
                    steps += 1
            except (_Bad, struct.error):
                continue
            if pos == end and steps:
                return True
        return False

    def resolve_table_shift(self) -> Super:
        """The superblock's table pointers (inode, directory, fragment index) are used as they are when the first
        inode-table metadata block decodes. When it does not, the pointers may all be short by one constant (the
        tables sit a little after the offsets the superblock records; seen on an AVM big-endian xz image, where the
        blocks decode at +0x1000). The shift is searched in 2-byte steps up to MAX_TABLE_SHIFT and accepted only when
        the chain from the shifted inode table lands exactly on the shifted directory table and its first block
        decodes. Returns the superblock to read with (the original when nothing fits)."""
        sb = self.sb
        if not self.v4:
            return sb
        try:
            self._meta(sb.inode_table)
            return sb  # the first inode block decodes where the superblock says: the tables are where they are
        except (_Bad, lzma.LZMAError, zlib.error, struct.error):
            pass
        # the search reads at most this many block headers in all: a hostile image whose chains are long runs of
        # tiny blocks would otherwise cost 4096 shifts x 65536 headers
        budget = [SHIFT_SEARCH_HEADERS]
        for delta in range(2, MAX_TABLE_SHIFT + 1, 2):
            if budget[0] <= 0:
                break
            inode, dirt = sb.inode_table + delta, sb.dir_table + delta
            if dirt >= self.size or not self._chain_lands(inode, dirt, budget):
                continue
            probe = _Reader(self.f, self.base, self.size, sb)
            probe.sb = _shifted(sb, delta)
            try:
                probe._meta(inode)
            except (_Bad, lzma.LZMAError, zlib.error, struct.error):
                continue
            return probe.sb
        return sb

    # -- metadata -------------------------------------------------------------
    def _meta_order(self) -> str | None:
        """The byte order of the 16-bit metadata block headers: the one under which the chain of block sizes,
        walked from the start of the inode table, lands exactly on the start of the directory table. A decoder
        cannot decide it (an XZ or LZMA decoder stops at its stream end and ignores the next block's bytes).
        None when neither or both orders fit (the per-block trial in _meta then decides)."""
        fits = []
        for e in (self.e, "<" if self.e == ">" else ">"):
            pos, end, steps = self.sb.inode_table, self.sb.dir_table, 0
            try:
                while pos < end and steps < 1 << 16:
                    (c,) = struct.unpack(e + "H", self._read(pos, 2))
                    size = c & 0x7FFF
                    if size == 0 or size > MAX_META + 64:
                        break
                    pos += 2 + size
                    steps += 1
            except Exception:  # noqa: BLE001 - a read past the end: this order does not fit
                continue
            if pos == end and steps:
                fits.append(e)
        return fits[0] if len(fits) == 1 else None

    def _meta(self, pos: int) -> tuple[bytes, int]:
        """The decompressed metadata block at ``pos`` and the position of the block after it."""
        hit = self.meta_cache.get(pos)
        if hit is not None:
            return hit
        hdr = 3 if (self.sb.check and not self.v4) else 2
        raw = self._read(pos, 2)
        # Big-endian 4.0 images from some vendor tools keep the 16-bit metadata header little-endian: the first
        # block decides which order this image uses (the superblock's order is tried first), and it then holds
        meta_e = getattr(self, "meta_e", None)
        if meta_e is None and self.v4:
            # False (not None) when the walk settles nothing, so it is not repeated on every uncached block
            meta_e = self.meta_e = self._meta_order() or False
        orders = [meta_e] if meta_e else ([self.e, "<" if self.e == ">" else ">"] if self.v4 else [self.e])
        last: Exception | None = None
        found: list[tuple[str, bool, bytes, int]] = []
        for e in orders:
            (c,) = struct.unpack(e + "H", raw)
            compressed = not (c & 0x8000)
            size = c & 0x7FFF
            try:
                if size == 0 or (not compressed and size > MAX_META):
                    raise _Bad(f"metadata block at {pos:#x} has size {size}")
                payload = self._read(pos + hdr, size)
                data = self._decode(payload, MAX_META, None) if compressed else payload
            except (_Bad, lzma.LZMAError, zlib.error) as ex:
                last = ex.with_traceback(None)  # a kept traceback would keep each failed decoder's dictionary alive
                continue
            found.append((e, compressed, data, size))
            if meta_e or compressed:
                break  # a block that decodes compressed settles it; an "uncompressed" reading may be the wrong order
        if not found:
            raise last if isinstance(last, _Bad) else _Bad(f"metadata block at {pos:#x}: {last}")
        # prefer the reading under which the block was compressed and decoded (mksquashfs compresses metadata
        # unless told not to); otherwise the first order that gave a block
        e, compressed, data, size = next((f for f in found if f[1]), found[0])
        if not meta_e and compressed:
            self.meta_e = e  # only a decoded compressed block fixes the order for the rest of the image
        if len(data) > MAX_META:
            raise _Bad("metadata block larger than 8 KiB")
        out = (data, pos + hdr + size)
        self.meta_cache[pos] = out
        if len(self.meta_cache) > META_CACHE:
            self.meta_cache.popitem(last=False)
        return out

    def _span(self, pos: int, off: int, n: int) -> bytes:
        """``n`` bytes of the uncompressed metadata stream that starts at block ``pos`` plus ``off``."""
        if n <= 0:
            return b""
        if n > MAX_SPAN:
            raise _Bad(f"metadata read of {n} bytes is too large")
        out = bytearray()
        cur = pos
        hops = 0
        data, nxt = self._meta(cur)
        # an offset past this block's end is a record that starts here and reaches into the next block
        # (a block-list position, for one, is inode offset + inode size): follow the chain to the block it is in
        while off > len(data):
            off -= len(data)
            cur = nxt
            data, nxt = self._meta(cur)
            hops += 1
            if hops > 64:
                raise _Bad("metadata chain does not end")
        while True:
            out += data[off:off + (n - len(out))]
            if len(out) >= n:
                return bytes(out)
            cur, off = nxt, 0
            hops += 1
            if hops > n + 64:
                raise _Bad("metadata chain does not end")
            data, nxt = self._meta(cur)

    # -- inodes ---------------------------------------------------------------
    def node(self, blk: int, off: int) -> Node:
        pos = self.sb.inode_table + blk
        if self.v4:
            return self._node_v4(pos, off, (blk, off))
        return self._node_legacy(pos, off, (blk, off))

    def _node_legacy(self, pos: int, off: int, key: tuple[int, int]) -> Node:
        be = self.sb.be
        head = self._span(pos, off, 4)
        typ = _bits(head, 0, 4, be)
        perms = _bits(head, 4, 12, be)
        if typ not in _S_TYPES:
            raise _Bad(f"inode type {typ}")
        if self.sb.major == 3:
            lengths = {1: 28, 8: 31, 2: 32, 9: 40, 3: 18, 4: 18, 5: 18, 6: 16, 7: 16}
            b = self._span(pos, off, lengths[typ])
            mode = _S_TYPES.get(typ, 0) | perms
            mtime = self._u(b, 4, "I")
            if typ == 1:
                return Node("dir", mode, mtime, key, size=_bits(b, 128, 19, be),
                            dir_block=self._u(b, 20, "I"), dir_off=_bits(b, 147, 13, be))
            if typ == 8:
                return Node("dir", mode, mtime, key, size=_bits(b, 128, 27, be),
                            dir_block=self._u(b, 21, "I"), dir_off=_bits(b, 155, 13, be))
            if typ == 2:
                size = self._u(b, 28, "I")
                frag = self._u(b, 20, "I")
                return self._file(mode, mtime, key, size, frag, self._u(b, 24, "I"),
                                  self._u(b, 12, "Q"), (pos, off + 32))
            if typ == 9:
                size = self._u(b, 32, "Q")
                frag = self._u(b, 24, "I")
                return self._file(mode, mtime, key, size, frag, self._u(b, 28, "I"),
                                  self._u(b, 16, "Q"), (pos, off + 40))
            if typ == 3:
                tlen = self._u(b, 16, "H")
                target = self._span(pos, off, 18 + tlen)[18:18 + tlen]
                return Node("symlink", mode, mtime, key, target=target)
            if typ in (4, 5):
                return Node("device", mode, mtime, key)
            if typ == 6:
                return Node("fifo", mode, mtime, key)
            if typ == 7:
                return Node("socket", mode, mtime, key)
            raise _Bad(f"inode type {typ}")
        # squashfs 2.x: no per-inode inode number, mtime only for dirs and regular files
        # squashfs 2.x has no LREG (type 9); an unknown length is malformed data, not a crash
        lengths = {1: 16, 8: 18, 2: 24, 3: 6, 4: 6, 5: 6, 6: 4, 7: 4}
        if typ not in lengths:
            raise _Bad(f"inode type {typ} is not in squashfs 2.x")
        b = self._span(pos, off, lengths[typ])
        mode = _S_TYPES.get(typ, 0) | perms
        if typ == 1:
            return Node("dir", mode, self._u(b, 8, "I"), key, size=_bits(b, 32, 19, be),
                        dir_block=_bits(b, 96, 24, be), dir_off=_bits(b, 51, 13, be))
        if typ == 8:
            return Node("dir", mode, self._u(b, 9, "I"), key, size=_bits(b, 32, 27, be),
                        dir_block=_bits(b, 104, 24, be), dir_off=_bits(b, 59, 13, be))
        if typ == 2:
            return self._file(mode, self._u(b, 4, "I"), key, self._u(b, 20, "I"), self._u(b, 12, "I"),
                              self._u(b, 16, "I"), self._u(b, 8, "I"), (pos, off + 24))
        if typ == 3:
            tlen = self._u(b, 4, "H")
            target = self._span(pos, off, 6 + tlen)[6:6 + tlen]
            return Node("symlink", mode, 0, key, target=target)
        if typ in (4, 5):
            return Node("device", mode, 0, key)
        if typ == 6:
            return Node("fifo", mode, 0, key)
        return Node("socket", mode, 0, key)

    def _node_v4(self, pos: int, off: int, key: tuple[int, int]) -> Node:
        common = self._span(pos, off, 16)
        typ = self._u(common, 0, "H")
        perms = self._u(common, 2, "H") & 0xFFF
        mtime = self._u(common, 8, "I")
        basic = _V4_BASIC.get(typ, typ)
        if not 1 <= basic <= 7:
            raise _Bad(f"inode type {typ}")
        mode = _S_TYPES[basic] | perms
        if typ == 1:
            b = self._span(pos, off, 32)
            return Node("dir", mode, mtime, key, size=self._u(b, 24, "H"), dir_block=self._u(b, 16, "I"),
                        dir_off=self._u(b, 26, "H"))
        if typ == 8:
            b = self._span(pos, off, 40)
            return Node("dir", mode, mtime, key, size=self._u(b, 20, "I"), dir_block=self._u(b, 24, "I"),
                        dir_off=self._u(b, 34, "H"))
        if typ == 2:
            b = self._span(pos, off, 32)
            return self._file(mode, mtime, key, self._u(b, 28, "I"), self._u(b, 20, "I"), self._u(b, 24, "I"),
                              self._u(b, 16, "I"), (pos, off + 32))
        if typ == 9:
            b = self._span(pos, off, 56)
            return self._file(mode, mtime, key, self._u(b, 24, "Q"), self._u(b, 44, "I"), self._u(b, 48, "I"),
                              self._u(b, 16, "Q"), (pos, off + 56))
        if typ in (3, 10):
            b = self._span(pos, off, 24)
            tlen = self._u(b, 20, "I")
            target = self._span(pos, off, 24 + tlen)[24:24 + tlen]
            return Node("symlink", mode, mtime, key, target=target)
        if basic in (4, 5):
            return Node("device", mode, mtime, key)
        if basic == 6:
            return Node("fifo", mode, mtime, key)
        return Node("socket", mode, mtime, key)

    def _file(self, mode: int, mtime: int, key: tuple[int, int], size: int, frag: int, frag_off: int,
              start: int, blocks_at: tuple[int, int]) -> Node:
        bs_log = self.sb.block_log
        if frag == NO_FRAGMENT:
            nblocks = (size + self.sb.block_size - 1) >> bs_log
        else:
            nblocks = size >> bs_log
        return Node("file", mode, mtime, key, size=size, start=start, frag=frag, frag_off=frag_off,
                    nblocks=nblocks, blocks_at=blocks_at)

    # -- data -----------------------------------------------------------------
    def _block_list(self, nd: Node) -> tuple[int, ...]:
        count = nd.nblocks
        if count == 0:
            return ()
        if count * 4 > MAX_BLOCKLIST_BYTES:
            raise _Bad(f"block list of {count} entries is too large")
        pos, off = nd.blocks_at
        raw = self._span(pos, off, count * 4)
        return struct.unpack(self.e + f"{count}I", raw)

    def _read_block_data(self, pos: int, stored: int, uncompressed: bool, need: int, exact: bool = True) -> bytes:
        """The decoded block; ``need`` bytes at least. ``exact`` means the block decodes to exactly ``need``
        (file blocks); a fragment block holds several tails, so its full length is not known from the inode."""
        bs = self.sb.block_size
        if stored == 0 or stored > bs:
            raise _Bad(f"data block of {stored} stored bytes")
        raw = self._read(pos, stored)
        data = raw if uncompressed else self._decode(raw, bs, need if exact else None)
        if len(data) < need:
            raise _Bad(f"data block decodes to {len(data)} bytes, {need} needed")
        return data

    def _frag_entry(self, idx: int) -> tuple[int, int]:
        if idx >= self.sb.fragments:
            raise _Bad(f"fragment {idx} is beyond the fragment table")
        esz, iw = (8, 4) if self.sb.major == 2 else (16, 8)
        blk_no, in_off = divmod(idx * esz, MAX_META)
        ptr = self._u(self._read(self.sb.frag_table + blk_no * iw, iw), 0, "I" if iw == 4 else "Q")
        data, _ = self._meta(ptr + self.sb.table_shift)  # the index holds block positions in the same stale frame
        if in_off + esz > len(data):
            raise _Bad("fragment entry beyond its metadata block")
        if esz == 8:
            return self._u(data, in_off, "I"), self._u(data, in_off + 4, "I")
        return self._u(data, in_off, "Q"), self._u(data, in_off + 8, "I")

    def _fragment(self, idx: int, need: int) -> bytes:
        hit = self.frag_cache.get(idx)
        if hit is None:
            start, raw_size = self._frag_entry(idx)
            try:
                hit = self._read_block_data(start, raw_size & 0xFFFFFF, bool(raw_size & (1 << 24)), need, exact=False)
            except (_Bad, lzma.LZMAError, zlib.error):
                if not self.sb.table_shift:
                    raise
                # the data after the stale gap sits where the table pointers say plus the same shift
                hit = self._read_block_data(start + self.sb.table_shift, raw_size & 0xFFFFFF,
                                            bool(raw_size & (1 << 24)), need, exact=False)
            self.frag_cache[idx] = hit
            if len(self.frag_cache) > FRAG_CACHE:
                self.frag_cache.popitem(last=False)
        if len(hit) < need:
            raise _Bad("fragment shorter than its tail")
        return hit

    def _file_iter(self, ctx: ExtractContext, nd: Node) -> Iterator[bytes]:
        bs = self.sb.block_size
        pos = nd.start
        left = nd.size
        for entry in self._block_list(nd):
            ctx.check()
            need = min(bs, left)
            if entry == 0:
                chunk = bytes(need)  # a hole
            else:
                stored = entry & 0xFFFFFF
                chunk = self._read_block_data(pos, stored, bool(entry & (1 << 24)), need)[:need]
                pos += stored
            left -= need
            yield chunk
        if nd.frag != NO_FRAGMENT:
            tail = self._fragment(nd.frag, nd.frag_off + left)[nd.frag_off:nd.frag_off + left]
            if len(tail) != left:
                raise _Bad("fragment tail is short")
            left = 0
            yield tail
        if left:
            raise _Bad("block list ends before the file size")

    # -- directories ----------------------------------------------------------
    def _listing(self, nd: Node) -> list[tuple[bytes, int, int, int]]:
        """(name, inode block, inode offset, type) for each entry of a directory."""
        # file_size counts 3 marker bytes from squashfs 3.0 on (unsquashfs: "size = data + bytes - 3");
        # squashfs 2.x directories carry exactly the listing (unsquashfs 3.4 squashfs_opendir_2: "size = data + bytes")
        n = nd.size - (0 if self.sb.major == 2 else 3)
        if n < 0 or n > MAX_DIR_BYTES:
            raise _Bad(f"directory listing of {n} bytes")
        raw = self._span(self.sb.dir_table + nd.dir_block, nd.dir_off, n)
        out: list[tuple[bytes, int, int, int]] = []
        i = 0
        be = self.sb.be
        while i < len(raw):
            if self.v4:
                if i + 12 > len(raw):
                    raise _Bad("directory header beyond the listing")
                count = self._u(raw, i, "I") + 1
                start = self._u(raw, i + 4, "I")
                i += 12
                for _ in range(count):
                    if i + 8 > len(raw):
                        raise _Bad("directory entry beyond the listing")
                    eoff = self._u(raw, i, "H")
                    typ = self._u(raw, i + 4, "H")
                    sz = self._u(raw, i + 6, "H") + 1
                    name = raw[i + 8:i + 8 + sz]
                    if len(name) != sz:
                        raise _Bad("directory name beyond the listing")
                    i += 8 + sz
                    out.append((name, start, eoff, _V4_BASIC.get(typ, typ)))
            elif self.sb.major == 3:
                if i + 9 > len(raw):
                    raise _Bad("directory header beyond the listing")
                count = raw[i] + 1
                start = self._u(raw, i + 1, "I")
                i += 9
                for _ in range(count):
                    if i + 5 > len(raw):
                        raise _Bad("directory entry beyond the listing")
                    eoff = _bits(raw[i:i + 5], 0, 13, be)
                    typ = _bits(raw[i:i + 5], 13, 3, be)
                    sz = _bits(raw[i:i + 5], 16, 8, be) + 1
                    name = raw[i + 5:i + 5 + sz]
                    if len(name) != sz:
                        raise _Bad("directory name beyond the listing")
                    i += 5 + sz
                    out.append((name, start, eoff, typ))
            else:
                if i + 4 > len(raw):
                    raise _Bad("directory header beyond the listing")
                count = _bits(raw[i:i + 4], 0, 8, be) + 1
                start = _bits(raw[i:i + 4], 8, 24, be)
                i += 4
                for _ in range(count):
                    if i + 3 > len(raw):
                        raise _Bad("directory entry beyond the listing")
                    eoff = _bits(raw[i:i + 3], 0, 13, be)
                    typ = _bits(raw[i:i + 3], 13, 3, be)
                    sz = _bits(raw[i:i + 3], 16, 8, be) + 1
                    name = raw[i + 3:i + 3 + sz]
                    if len(name) != sz:
                        raise _Bad("directory name beyond the listing")
                    i += 3 + sz
                    out.append((name, start, eoff, typ))
        return out

    # -- tree -----------------------------------------------------------------
    def walk(self, ctx: ExtractContext) -> None:
        root = self.node(self.sb.root_block, self.sb.root_off)
        if root.kind != "dir":
            raise _Bad("root inode is not a directory")
        seen: set[tuple[int, int]] = {root.key}
        stack: list[tuple[Node, str, int]] = [(root, "", 0)]
        while stack:
            d, prefix, depth = stack.pop()
            try:
                entries = self._listing(d)
            except (_Bad, struct.error) as ex:
                if not ctx.entries:
                    raise _Bad(f"root listing unreadable: {ex}") from ex
                ctx.warn(f"squashfs directory {prefix or '/'} unreadable: {ex}")
                continue
            for name, blk, off, _typ in entries:
                ctx.check()
                if not name or b"/" in name or b"\0" in name or name in (b".", b".."):
                    ctx.warn(f"squashfs directory {prefix or '/'}: skipped unusable name {name[:40]!r}")
                    continue
                rel = _join(prefix, _name(name))
                try:
                    nd = self.node(blk, off)
                    mt = {"mtime": nd.mtime} if nd.mtime > 0 else {}
                    if nd.kind == "dir":
                        if nd.key in seen:
                            ctx.warn(f"squashfs directory loop at {rel}")
                            continue
                        seen.add(nd.key)
                        ctx.add_dir(rel, mode=nd.mode)
                        if depth + 1 < MAX_DIR_DEPTH:
                            stack.append((nd, rel, depth + 1))
                        else:
                            ctx.warn(f"squashfs directory depth limit at {rel}")
                    elif nd.kind == "file":
                        ctx.add_file(rel, _ChunkStream(self._file_iter(ctx, nd)), mode=nd.mode, meta=mt)
                    elif nd.kind == "symlink":
                        ctx.add_symlink(rel, nd.target, mode=nd.mode, meta=mt)
                    else:
                        ctx.add_other(rel, {"device": "device", "fifo": "fifo", "socket": "socket"}.get(nd.kind, "unknown"),
                                      mode=nd.mode)
                except LimitExceeded:
                    raise
                except Exception as ex:  # noqa: BLE001 - one bad entry must not stop the image
                    ctx.warn(f"squashfs entry {rel}: {type(ex).__name__}: {ex}")


def read_image(path: Path, offset: int, length: int | None, ctx: ExtractContext) -> dict:
    """Read the 2.x/3.x/4.0-BE image at ``offset`` into ``ctx``. Raises before adding entries when the
    superblock or the root directory cannot be read; malformed entries later become warnings."""
    with open(path, "rb") as f:
        f.seek(0, 2)
        avail = max(0, f.tell() - offset)
        size = avail if length is None else min(length, avail)
        f.seek(offset)
        head = f.read(128)
        def trial(s: Super) -> bool:
            return _trial_first_meta(f, offset, size, s)

        sb = parse_superblock(head, size, trial)
        rd = _Reader(f, offset, size, sb)
        sb = rd.resolve_table_shift()
        if sb is not rd.sb:
            rd = _Reader(f, offset, size, sb)
        rd.walk(ctx)
    return {"version": sb.version, "endian": sb.endian, "block_size": sb.block_size,
            "compression": "zlib/lzma" if sb.major < 4 else _V4_COMPRESSION.get(sb.compression, "?"),
            "inodes": sb.inodes, "bytes_used": sb.bytes_used}
