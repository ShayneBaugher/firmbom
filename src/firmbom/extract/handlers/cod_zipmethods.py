"""Zip members stored with a method Python's ``zipfile`` does not decode.

Methods handled here (APPNOTE 6.3.10, section 4.4.5): 1 Shrink, 2-5 Reduce, 6 Implode (``cod3_zipold``), 9 Deflate64, 10 PKWARE
DCL implode (``codecs.dcl``), 93 Zstandard, 95 XZ, 98 PPMd var. I (``codecs.ppmd8``; restore methods 0 and 1, model up to 64 MiB). Each member is read raw
(local header, then the compressed bytes), decoded in memory within the file budget, and accepted only when its
CRC-32 and size agree with the central directory. Methods that stay closed are named by ``why_closed``. No handler of
its own.
"""

from __future__ import annotations

import io
import lzma
import struct
import zipfile
import zlib

from ..base import LimitExceeded
from ..codecs import dcl, ppmd8
from . import cod3_zipold
from .cod_inflate import InflateError, inflate

HANDLERS: list = []

MAX_RAW = 512 << 20  # the largest compressed member read into memory
CLOSED = {
    18: "IBM TERSE (no public decoder)",
    19: "IBM LZ77 z/Architecture (no public decoder)", 97: "WavPack (not decoded)",
    99: "AES-encrypted (password needed)",
}
HANDLED = (1, 2, 3, 4, 5, 6, 9, 10, 93, 95, 98)
MAX_PPMD_OUT = 8 << 20  # the pure Python PPMd decoder runs at about 50 KB/s: larger members are named, not decoded


class MemberError(Exception):
    pass


def raw_bytes(fp, zi: zipfile.ZipInfo) -> bytes:
    fp.seek(zi.header_offset)
    h = fp.read(30)
    if len(h) < 30 or h[:4] != b"PK\x03\x04":
        raise MemberError("local header missing")
    nlen, xlen = struct.unpack_from("<HH", h, 26)
    if zi.compress_size > MAX_RAW:
        raise MemberError("compressed member too large to read into memory")
    fp.seek(zi.header_offset + 30 + nlen + xlen)
    data = fp.read(zi.compress_size)
    if len(data) != zi.compress_size:
        raise MemberError("member data cut short")
    return data


def decode(method: int, raw: bytes, usize: int, limit: int, flags: int = 0, tick=None) -> bytes:
    """The decoded member; MemberError when the method is not handled or the data is damaged. ``tick`` (the context's
    ``check``) is called every 4,096 output bytes of the slow pure Python decoders; what it raises (a time limit)
    passes through."""
    if usize > limit:
        raise MemberError("member larger than the file budget")
    try:
        if method == 1:
            return cod3_zipold.unshrink(raw, usize)
        if 2 <= method <= 5:
            return cod3_zipold.unreduce(raw, usize, method - 1)
        if method == 6:
            return cod3_zipold.explode(raw, usize, flags)
        if method == 9:
            out, _ = inflate(raw, True, usize)
            return out
        if method == 10:
            return dcl.decompress(raw, usize)
        if method == 98:
            if usize > MAX_PPMD_OUT:
                raise MemberError(f"PPMd var. I member of {usize} bytes is over the {MAX_PPMD_OUT >> 20} MiB limit "
                                  "of the pure Python decoder")
            return ppmd8.decode_zip(raw, usize, tick)
        if method == 93:
            import zstandard

            r = zstandard.ZstdDecompressor(max_window_size=1 << 27).stream_reader(io.BytesIO(raw), read_across_frames=True)
            return r.read(usize + 1)
        if method == 95:
            d = lzma.LZMADecompressor(lzma.FORMAT_XZ, memlimit=256 << 20)
            return d.decompress(raw, usize + 1)
    except (InflateError, lzma.LZMAError, ImportError, Exception) as e:  # noqa: BLE001 - any decoder failure
        if isinstance(e, LimitExceeded):
            raise  # the engine's own limit is not a damaged member
        raise MemberError(f"method {method}: {e}") from e
    raise MemberError(CLOSED.get(method, f"compression method {method} is not decoded"))


def overlapping(infos: list[zipfile.ZipInfo]) -> dict[int, str]:
    """Entries whose local header starts inside the bytes of an earlier entry (id(info) -> the earlier entry's name).

    A zip whose central directory points many entries at the same compressed bytes, or at headers hidden inside
    another member's data, makes one small stream expand once per entry (the "overlapping files" zip bomb). Each entry
    is measured with a lower bound of its extent (30 bytes, its name and its compressed size; the real local header
    may have an extra field) so that an honest archive, whose entries follow each other, never overlaps."""
    out: dict[int, str] = {}
    end = 0
    owner = ""
    for zi in sorted(infos, key=lambda z: (z.header_offset, z.orig_filename)):
        if zi.is_dir() or not zi.compress_size:
            continue
        if zi.header_offset < end:
            out[id(zi)] = owner
            continue
        # zipfile decodes a name without the UTF-8 flag (bit 11) as CP437, which maps every byte, so encoding it back
        # gives the stored length; a flagged name was decoded as UTF-8. Measuring a CP437 name as UTF-8 would make it
        # longer than it is and an honest next entry would look overlapped.
        name_len = len(zi.orig_filename.encode("utf-8" if zi.flag_bits & 0x800 else "cp437", "replace"))
        end = zi.header_offset + 30 + name_len + zi.compress_size
        owner = zi.filename
    return out


def member(fp, zi: zipfile.ZipInfo, limit: int, tick=None) -> bytes:
    data = decode(zi.compress_type, raw_bytes(fp, zi), zi.file_size, limit, zi.flag_bits, tick)
    if len(data) != zi.file_size or zlib.crc32(data) != zi.CRC:
        raise MemberError("decoded member does not match its size and CRC-32")
    return data
