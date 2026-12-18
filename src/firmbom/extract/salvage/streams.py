"""Compressed streams with no usable header: raw LZMA, raw deflate, zlib with a damaged header.

A header-less stream has no magic to find, so a cheap structural test picks the offsets worth decoding and the result
is kept only when something other than "it decoded" agrees:

- raw LZMA behind a 5-byte properties + dictionary-size header (no 8-byte size): the properties byte is at most 224,
  the dictionary size is 2^n or 2^n + 2^(n-1), and the range coder's first byte is zero. The stream must end with its
  end marker, or hold a validated format;
- raw deflate (also what is left of a zlib stream whose 2-byte header is damaged, or a gzip stream whose header is
  gone): the first 4 KiB must decode without error. The stream must end cleanly and be followed by a matching
  Adler-32 (zlib) or CRC-32 + length (gzip) trailer, or hold a validated format.

Offsets tried: 0 to 32, every 4th byte up to 256, every 16th up to 4 KiB, every 512th up to 64 KiB, at most ATTEMPTS decodes
per file. A decode that fails or is not confirmed is reported in the node's meta (``stream_attempts``), never
emitted as content.
"""

from __future__ import annotations

import lzma
import os
import struct
import time
import zlib
from pathlib import Path

HEADER_WINDOW = 64 << 10
ATTEMPTS = 24  # full decodes per file
PROBE_IN = 4096  # input a raw-deflate candidate must decode without error
MIN_OUT = 512
CHUNK = 1 << 20


def offsets(size: int) -> list[int]:
    s = set(range(0, 33)) | set(range(36, 256, 4)) | set(range(256, 4096, 16)) | set(range(4096, HEADER_WINDOW + 1, 512))
    return sorted(o for o in s if o + 16 <= size)


def _dict_ok(d: int) -> bool:
    """A dictionary size an encoder writes: 2^n or 2^n + 2^(n-1), from 4 KiB to 1 GiB."""
    if not 1 << 12 <= d <= 1 << 30:
        return False
    n = d.bit_length() - 1
    return d == 1 << n or d == (1 << n) + (1 << (n - 1))


def lzma_candidates(buf: bytes, size: int) -> list[tuple[int, dict]]:
    """[(offset, filter parameters)] where a props byte, a dictionary size and a zero range-coder byte line up."""
    out = []
    for o in offsets(min(size, len(buf))):
        if o + 6 > len(buf):
            break
        p = buf[o]
        if p > 224 or buf[o + 5] != 0:
            continue
        d = struct.unpack_from("<I", buf, o + 1)[0]
        if not _dict_ok(d):
            continue
        lc, rest = p % 9, p // 9
        if lc + rest % 5 > 4:
            continue  # liblzma decodes only lc + lp <= 4 for LZMA1 as well
        out.append((o, {"id": lzma.FILTER_LZMA1, "dict_size": d, "lc": lc, "lp": rest % 5, "pb": rest // 5}))
    return out


def deflate_candidates(buf: bytes, size: int) -> list[int]:
    """Offsets where raw deflate decodes the first PROBE_IN bytes without error."""
    out = []
    for o in offsets(min(size, len(buf))):
        if (buf[o] >> 1) & 3 == 3:
            continue  # block type 3 does not exist
        d = zlib.decompressobj(-15)
        try:
            d.decompress(buf[o:o + PROBE_IN], 1 << 16)
        except zlib.error:
            continue
        out.append(o)
    return out


class WorkClock:
    """The time a speculative decode may use: the work allowance of ``Limits.allowance`` (CPU seconds of this process
    plus its I/O at the nominal rate, so time spent waiting for a busy disk is not counted) under the wall ceiling
    (three times the allowance). ``expired()`` is what the decode loops poll; it is read at most every 0.25 s."""

    def __init__(self, limits, source_length: int):
        from ..base import Budget
        self.wall_s = limits.wall_seconds(source_length)
        self._budget = Budget(limits, source_length=source_length)
        self._wall_end = time.monotonic() + self.wall_s
        self._read_at = 0.0
        self._over = False

    @property
    def work_limit_s(self) -> float:
        return self._budget.work_limit_s

    def expired(self) -> bool:
        if self._over:
            return True
        now = time.monotonic()
        if now > self._wall_end:
            self._over = True
        elif now - self._read_at >= 0.25:
            self._read_at = now
            self._over = self._budget.work_seconds() > self._budget.work_limit_s
        return self._over


def _past(deadline) -> bool:
    """``deadline`` is a monotonic time, or a ``WorkClock``."""
    return deadline.expired() if isinstance(deadline, WorkClock) else time.monotonic() >= deadline


class Decoded:
    """The result of one decode attempt: bytes written to ``path``, how much input was used, how it ended."""

    def __init__(self, path: Path, written: int, used: int, eof: bool, trailer: str | None):
        self.path, self.written, self.used, self.eof, self.trailer = path, written, used, eof, trailer
        self.partial = False  # only the first part of a longer stream was decoded (``decode_lzma(partial=True)``)


def decode_lzma(src: Path, offset: int, flt: dict, dst: Path, cap: int, deadline: float,
                partial: bool = False) -> Decoded | None:
    """With ``partial``, a stream that outgrows ``cap`` is not refused: the first ``cap`` + 1 bytes are kept and the
    result has ``partial`` set (the caller decides whether the stream is worth decoding to its end)."""
    try:
        d = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[flt])
    except (lzma.LZMAError, ValueError):
        return None
    written = read = 0
    with open(src, "rb") as f, open(dst, "wb") as out:
        f.seek(offset + 5)
        try:
            while not d.eof and written <= cap and not _past(deadline):
                chunk = f.read(CHUNK)
                if not chunk:
                    break
                read += len(chunk)
                piece = d.decompress(chunk, max_length=cap + 1 - written)
                while True:
                    out.write(piece)
                    written += len(piece)
                    if not piece or d.eof or d.needs_input or written > cap:
                        break
                    piece = d.decompress(b"", max_length=cap + 1 - written)
        except (lzma.LZMAError, EOFError):
            pass
    if written == 0 or (written > cap and not partial):
        return None
    used = read - len(d.unused_data) if d.eof else read
    dec = Decoded(dst, written, 5 + used, d.eof, "end marker" if d.eof else None)
    dec.partial = written > cap
    return dec


def decode_deflate(src: Path, offset: int, dst: Path, cap: int, deadline: float) -> Decoded | None:
    d = zlib.decompressobj(-15)
    written = read = 0
    crc, adler = 0, 1
    with open(src, "rb") as f, open(dst, "wb") as out:
        f.seek(offset)
        try:
            while not d.eof:
                if _past(deadline):
                    return None
                chunk = f.read(CHUNK)
                if not chunk:
                    break
                read += len(chunk)
                data = chunk
                while data and not d.eof:
                    piece = d.decompress(data, 1 << 20)
                    data = d.unconsumed_tail
                    if piece:
                        out.write(piece)
                        written += len(piece)
                        crc = zlib.crc32(piece, crc)
                        adler = zlib.adler32(piece, adler)
                        if written > cap:
                            return None
        except zlib.error:
            return None
        if not d.eof or written < MIN_OUT:
            return None
        used = read - len(d.unused_data)
        tail = d.unused_data
        if len(tail) < 8:
            tail += f.read(8 - len(tail))
    trailer = None
    if len(tail) >= 4 and struct.unpack(">I", tail[:4])[0] == adler:
        trailer, used = "adler32", used + 4
    elif len(tail) >= 8 and struct.unpack("<II", tail[:8]) == (crc, written & 0xFFFFFFFF):
        trailer, used = "crc32+length", used + 8
    return Decoded(dst, written, used, True, trailer)


def tmpfile(workdir: Path) -> Path:
    import tempfile
    d = workdir / "tmp"
    try:
        fd, name = tempfile.mkstemp(dir=d, suffix=".stream")
    except FileNotFoundError:  # the directory is made once, not checked before every file
        d.mkdir(exist_ok=True)
        fd, name = tempfile.mkstemp(dir=d, suffix=".stream")
    os.close(fd)
    return Path(name)
