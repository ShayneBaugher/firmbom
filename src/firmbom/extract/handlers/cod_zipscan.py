"""Zip members read from their local file headers, for archives whose central directory is missing or damaged
(a cut download, a flash dump that ends early, a zip streamed without its directory).

The local headers are walked in order (APPNOTE 6.3.10, 4.3.7 and 4.3.9). A member whose sizes are in a trailing data
descriptor (general-purpose bit 3) is delimited by decoding its deflate or bzip2 stream; a stored member with a
descriptor cannot be delimited and ends the walk. A member is emitted when its CRC-32 agrees; the last, cut-short member
is emitted as the prefix that decodes, under `<name>.partial`, with a warning. No handler of its own.
"""

from __future__ import annotations

import bz2
import struct
import zlib

from ..base import read_at

HANDLERS: list = []

LOCAL = b"PK\x03\x04"
RAW_MAX = 256 << 20  # the largest compressed member read into memory


def _name(raw: bytes, flags: int) -> str:
    if flags & 0x800:
        return raw.decode("utf-8", "replace")
    try:
        return raw.decode("utf-8")
    except UnicodeError:
        return raw.decode("cp437")


def _sizes(extra: bytes, csize: int, usize: int) -> tuple[int, int]:
    """Zip64 sizes from the extra field when the 32-bit ones say 0xFFFFFFFF."""
    i = 0
    while i + 4 <= len(extra):
        tag, ln = struct.unpack_from("<HH", extra, i)
        if tag == 1:
            body = extra[i + 4:i + 4 + ln]
            k = 0
            if usize == 0xFFFFFFFF and len(body) >= k + 8:
                usize = struct.unpack_from("<Q", body, k)[0]
                k += 8
            if csize == 0xFFFFFFFF and len(body) >= k + 8:
                csize = struct.unpack_from("<Q", body, k)[0]
            break
        i += 4 + ln
    return csize, usize


def _decode(f, at: int, end: int, method: int, csize: int | None, limit: int) -> tuple[bytes, int, bool]:
    """(data, compressed length consumed, stream ended cleanly) of the member data at ``at``."""
    if method == 0:
        if csize is None:
            raise ValueError("stored member without a size")
        data = read_at(f, at, min(csize, max(end - at, 0)))
        return data, len(data), len(data) == csize
    if csize is not None and csize > RAW_MAX:
        raise ValueError("member too large to read into memory")
    avail = end - at if csize is None else min(csize, end - at)
    raw = read_at(f, at, min(avail, RAW_MAX))
    if method == 8:
        d = zlib.decompressobj(-15)
        try:
            out = d.decompress(raw, limit + 1)
        except zlib.error:
            out = b""
        if len(out) > limit:
            raise ValueError("member larger than the file budget")
        return out, len(raw) - len(d.unused_data), bool(d.eof)
    if method == 12:
        d2 = bz2.BZ2Decompressor()
        try:
            out = d2.decompress(raw)
        except (OSError, ValueError, EOFError):
            return b"", len(raw), False
        return out, len(raw) - len(d2.unused_data), bool(d2.eof)
    raise ValueError(f"method {method}")


def scan(f, start: int, end: int, ctx) -> int:
    """Emit every member found from ``start``; returns how many were emitted."""
    pos, n = start, 0
    limit = ctx.budget.file_room()[0]
    while pos + 30 <= end:
        ctx.check()
        h = read_at(f, pos, 30)
        if h[:4] != LOCAL:
            break
        _ver, flags, method, _t, _d, crc, csize, usize, nlen, xlen = struct.unpack_from("<HHHHHIIIHH", h, 4)
        raw_name = read_at(f, pos + 30, nlen)
        extra = read_at(f, pos + 30 + nlen, xlen)
        if len(raw_name) < nlen or len(extra) < xlen:
            break
        name = _name(raw_name, flags)
        csize, usize = _sizes(extra, csize, usize)
        at = pos + 30 + nlen + xlen
        unknown = bool(flags & 8) and csize == 0
        if name.endswith("/"):
            ctx.add_dir(name)
            pos = at
            continue
        if flags & 1:
            if unknown:
                ctx.warn(f"{name}: encrypted with no stored size: the walk ends here")
                break
            ctx.add_other(name, "encrypted")
            pos = at + csize
            n += 1
            continue
        try:
            data, used, clean = _decode(f, at, end, method, None if unknown else csize, limit)
        except ValueError as e:
            ctx.warn(f"{name}: not decoded ({e}); the walk ends here")
            ctx.add_other(name, "unsupported-compression")
            break
        nxt = at + used
        if flags & 8 and clean:
            d = read_at(f, nxt, 24)
            if d[:4] == b"PK\x07\x08":
                d = d[4:]
                nxt += 4
            if len(d) >= 12:
                crc = struct.unpack_from("<I", d, 0)[0]
                z64 = len(d) >= 20 and struct.unpack_from("<Q", d, 4)[0] == used and struct.unpack_from("<Q", d, 12)[0] == len(data)
                nxt += 20 if z64 else 12
        if clean:
            if zlib.crc32(data) != crc:
                ctx.warn(f"{name}: CRC-32 mismatch, member not emitted")
            else:
                ctx.add_file(name, data)
                n += 1
        else:
            ctx.warn(f"{name}: cut short or damaged after {len(data)} bytes; the prefix that decodes is kept as .partial")
            ctx.add_file(name + ".partial", data, meta={"partial": True})
            n += 1
            break
        pos = nxt
    return n
