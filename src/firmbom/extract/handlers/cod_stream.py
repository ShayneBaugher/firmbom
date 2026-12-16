"""Shared helpers for the ``cod_*`` stream handlers: a reader over a generator of byte chunks, and a bounded feed
loop over a Python decompressor object. No handler of its own."""

from __future__ import annotations

import io
from typing import Any, BinaryIO, Iterator

HANDLERS: list = []

READ_STEP = 1 << 18
OUT_STEP = 1 << 20


class GenReader(io.RawIOBase):
    """A readable stream over a generator of byte chunks."""

    def __init__(self, gen: Iterator[bytes]):
        self.gen = gen
        self.buf = b""

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:  # type: ignore[override]
        while not self.buf:
            try:
                self.buf = next(self.gen)
            except StopIteration:
                return 0
        n = min(len(b), len(self.buf))
        b[:n] = self.buf[:n]
        self.buf = self.buf[n:]
        return n


class Feed:
    """Runs a Python decompressor (``lzma``/``bz2`` style: ``decompress(data, max_length)``, ``needs_input``, ``eof``,
    ``unused_data``) over a file, yielding output in pieces of at most OUT_STEP bytes until the stream's end.

    ``end`` is the file offset just after the stream once ``pieces()`` has finished; EOFError is raised when the file
    ends first."""

    def __init__(self, dec: Any, f: BinaryIO, pos: int, limit: int | None = None):
        self.dec = dec
        self.f = f
        self.pos = pos  # next file offset to read
        self.limit = limit  # file offset the data may not pass
        self.end = pos

    def _read(self) -> bytes:
        n = READ_STEP if self.limit is None else min(READ_STEP, self.limit - self.pos)
        if n <= 0:
            return b""
        self.f.seek(self.pos)
        data = self.f.read(n)
        self.pos += len(data)
        return data

    def pieces(self) -> Iterator[bytes]:
        dec = self.dec
        while not dec.eof:
            if dec.needs_input:
                data = self._read()
                if not data:
                    raise EOFError("compressed stream ends before its end marker")
                out = dec.decompress(data, OUT_STEP)
            else:
                out = dec.decompress(b"", OUT_STEP)
            if out:
                yield out
        self.end = self.pos - len(dec.unused_data)
