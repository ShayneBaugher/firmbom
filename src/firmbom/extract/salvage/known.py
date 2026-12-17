"""Compressed streams whose extent is stated by their own framing, read without decoding them.

A stream decompressor that is stopped by a size limit (a 8 GiB disk image inside an ``.xz``) leaves a file that is
one compressed stream from byte 0 to its end. Carving such a file for inner formats finds nothing but chance magics
inside compressed bytes and costs minutes, so the engine asks here first whether the whole file is a known stream, and
if so names the limit and stops.

* xz: the stream footer and index (https://tukaani.org/xz/xz-file-format.txt, sections 2.1.2 and 4): walked backwards
  over stream padding and concatenated streams; every stream's index CRC32 and flags are checked.
* zstd: frame and block headers (RFC 8878, sections 3.1.1 and 3.1.1.2): walked forwards, block header by block header,
  to the end of each frame; skippable frames (section 3.1.2) are stepped over.
"""

from __future__ import annotations

import struct
import zlib
from pathlib import Path
from typing import BinaryIO

XZ_MAGIC = b"\xfd7zXZ\x00"
ZSTD_MAGIC = 0xFD2FB37D
MAX_XZ_STREAMS = 4096
MAX_XZ_INDEX = 16 << 20
MAX_ZSTD_BLOCKS = 8_000_000


def _varint(buf: bytes, pos: int) -> tuple[int, int] | None:
    value = 0
    for i in range(9):
        if pos >= len(buf):
            return None
        b = buf[pos]
        pos += 1
        value |= (b & 0x7F) << (7 * i)
        if not b & 0x80:
            return value, pos
    return None


def _xz_stream_before(f: BinaryIO, end: int) -> tuple[int, int | None] | None:
    """(length of the stream that ends at ``end``, its uncompressed size), from its footer and index."""
    if end < 24:
        return None
    f.seek(end - 12)
    foot = f.read(12)
    if len(foot) != 12 or foot[10:12] != b"YZ":
        return None
    crc, backward, flags = struct.unpack("<IIH", foot[:10])
    if zlib.crc32(foot[4:10]) != crc:
        return None
    index_len = (backward + 1) * 4
    if index_len > MAX_XZ_INDEX or index_len + 24 > end:
        return None
    f.seek(end - 12 - index_len)
    index = f.read(index_len)
    if len(index) != index_len or index[0] != 0 or struct.unpack("<I", index[-4:])[0] != zlib.crc32(index[:-4]):
        return None
    count = _varint(index, 1)
    if count is None:
        return None
    n, pos = count
    blocks = 0
    uncompressed = 0
    for _ in range(n):
        rec = _varint(index, pos)
        if rec is None:
            return None
        unpadded, pos = rec
        rec = _varint(index, pos)
        if rec is None:
            return None
        size, pos = rec
        blocks += (unpadded + 3) & ~3
        uncompressed += size
        if pos > index_len - 4:
            return None
    if any(index[pos:index_len - 4]):  # index padding is zeros
        return None
    length = 12 + blocks + index_len + 12
    if length > end:
        return None
    f.seek(end - length)
    head = f.read(12)
    if head[:6] != XZ_MAGIC or head[6:8] != foot[8:10]:
        return None
    return length, uncompressed


def xz_extent(f: BinaryIO, size: int) -> dict | None:
    """The streams of an .xz file that are all there is in it (trailing zero padding allowed): their count and
    uncompressed size, or None when the file is not exactly a chain of well-formed streams."""
    end = size
    f.seek(max(0, end - 4096))
    tail = f.read(4096)
    stripped = len(tail) - len(tail.rstrip(b"\x00"))
    if stripped == len(tail):
        return None
    end -= stripped - stripped % 4  # padding is a multiple of four bytes; the footer ends the data
    streams = 0
    total = 0
    while end > 0:
        got = _xz_stream_before(f, end)
        if got is None:
            return None
        length, unc = got
        streams += 1
        total += unc or 0
        end -= length
        if end > 0:  # stream padding between concatenated streams
            while end >= 4:
                f.seek(end - 4)
                if f.read(4) != b"\x00\x00\x00\x00":
                    break
                end -= 4
        if streams > MAX_XZ_STREAMS:
            return None
    if end != 0:
        return None
    return {"format": "xz", "streams": streams, "uncompressed": total}


def _zstd_frame_end(f: BinaryIO, pos: int, size: int) -> tuple[int, int | None] | None:
    """(end of the zstd frame at ``pos``, its declared content size or None)."""
    f.seek(pos)
    head = f.read(14)
    if len(head) < 6:
        return None
    magic = struct.unpack_from("<I", head)[0]
    if 0x184D2A50 <= magic <= 0x184D2A5F:
        n = struct.unpack_from("<I", head, 4)[0]
        return (pos + 8 + n, None) if pos + 8 + n <= size else None
    if magic != ZSTD_MAGIC:
        return None
    fhd = head[4]
    if fhd & 0x08:  # reserved bit
        return None
    single = bool(fhd & 0x20)
    fcs_flag = fhd >> 6
    dict_len = (0, 1, 2, 4)[fhd & 3]
    fcs_len = (1 if single else 0, 2, 4, 8)[fcs_flag]
    hdr = 5 + (0 if single else 1) + dict_len + fcs_len
    if len(head) < hdr:
        return None
    content = None
    if fcs_len:
        at = hdr - fcs_len
        content = int.from_bytes(head[at:hdr], "little") + (256 if fcs_len == 2 else 0)
    pos += hdr
    window, wbase = b"", 0  # block headers are read from a 1 MiB window: a seek and read per block costs ~60 us
    for _ in range(MAX_ZSTD_BLOCKS):
        at = pos - wbase
        if at < 0 or at + 3 > len(window):
            f.seek(pos)
            window, wbase, at = f.read(1 << 20), pos, 0
        if at + 3 > len(window):
            return None
        v = window[at] | window[at + 1] << 8 | window[at + 2] << 16
        last, kind, n = v & 1, (v >> 1) & 3, v >> 3
        if kind == 3:
            return None
        pos += 3 + (1 if kind == 1 else n)
        if pos > size:
            return None
        if last:
            if fhd & 0x04:
                pos += 4
            return (pos, content) if pos <= size else None
    return None


def zstd_extent(f: BinaryIO, size: int) -> dict | None:
    pos = 0
    frames = 0
    total: int | None = 0
    while pos < size:
        got = _zstd_frame_end(f, pos, size)
        if got is None:
            return None
        pos, content = got
        frames += 1
        total = None if content is None or total is None else total + content
        if frames > 1_000_000:
            return None
    if pos != size or frames == 0:
        return None
    return {"format": "zstd", "streams": frames, "uncompressed": total}


def known_stream(path: Path, size: int) -> dict | None:
    """What the framing says about a whole-file xz or zstd stream (``format``, ``streams``, ``uncompressed`` bytes or
    None), or None when the file is not exactly such a stream."""
    try:
        with open(path, "rb") as f:
            magic = f.read(6)
            if magic == XZ_MAGIC:
                return xz_extent(f, size)
            if magic[:4] == struct.pack("<I", ZSTD_MAGIC):
                return zstd_extent(f, size)
    except (OSError, struct.error, ValueError):
        return None
    return None
