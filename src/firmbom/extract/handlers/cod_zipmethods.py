"""Zip members stored with a method Python's ``zipfile`` does not decode.

Methods handled here (APPNOTE 6.3.10, section 4.4.5): 9 Deflate64, 93 Zstandard, 95 XZ. Each member is read raw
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

from .cod_inflate import InflateError, inflate

HANDLERS: list = []

MAX_RAW = 512 << 20  # the largest compressed member read into memory
CLOSED = {
    1: "Shrink (not decoded: no verified decoder yet)",
    2: "Reduce (not decoded)", 3: "Reduce (not decoded)", 4: "Reduce (not decoded)", 5: "Reduce (not decoded)",
    6: "Implode (not decoded)", 10: "PKWARE DCL implode (not decoded)", 18: "IBM TERSE (no public decoder)",
    19: "IBM LZ77 z/Architecture (no public decoder)", 97: "WavPack (not decoded)",
    98: "PPMd var. I (not decoded)", 99: "AES-encrypted (password needed)",
}
HANDLED = (9, 93, 95)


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


def decode(method: int, raw: bytes, usize: int, limit: int) -> bytes:
    """The decoded member; MemberError when the method is not handled or the data is damaged."""
    if usize > limit:
        raise MemberError("member larger than the file budget")
    try:
        if method == 9:
            out, _ = inflate(raw, True, usize)
            return out
        if method == 93:
            import zstandard

            r = zstandard.ZstdDecompressor(max_window_size=1 << 27).stream_reader(io.BytesIO(raw), read_across_frames=True)
            return r.read(usize + 1)
        if method == 95:
            d = lzma.LZMADecompressor(lzma.FORMAT_XZ, memlimit=256 << 20)
            return d.decompress(raw, usize + 1)
    except (InflateError, lzma.LZMAError, ImportError, Exception) as e:  # noqa: BLE001 - any decoder failure
        raise MemberError(f"method {method}: {e}") from e
    raise MemberError(CLOSED.get(method, f"compression method {method} is not decoded"))


def member(fp, zi: zipfile.ZipInfo, limit: int) -> bytes:
    data = decode(zi.compress_type, raw_bytes(fp, zi), zi.file_size, limit)
    if len(data) != zi.file_size or zlib.crc32(data) != zi.CRC:
        raise MemberError("decoded member does not match its size and CRC-32")
    return data
