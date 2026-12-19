"""bsdiff patches (``BSDIFF40`` and Android's ``BSDF2``) applied to a source, as an Android update payload uses them.

Layout (``external/bsdiff`` of AOSP, ``patch_reader.cc``, https://android.googlesource.com/platform/external/bsdiff/;
Colin Percival's bsdiff 4.x for the algorithm)::

    0   8   magic: "BSDIFF40", or "BSDF2" + three bytes naming the compression of the control, diff and extra streams
            (1 = bzip2, 2 = Brotli)
    8   8   X, length of the compressed control stream
    16  8   Y, length of the compressed diff stream
    24  8   size of the new file
    32  X   control stream: triples (x, y, z): add x bytes of the old file to x bytes of the diff stream,
            copy y bytes of the extra stream, then move the old position by z
    32+X Y  diff stream
    ...     extra stream (to the end of the patch)

Integers are 8 bytes, little endian, sign and magnitude (the top bit of the last byte is the sign). Bytes of the diff that
fall before the start or after the end of the old file are copied as they are. ``ENDSLEY/BSDIFF43`` is not read.

The reader decodes the three streams as they are consumed (a patch cannot expand past its stated new size) and counts
control entries, so a hostile patch is bounded by time and by ``new size``.
"""

from __future__ import annotations

import bz2
from typing import Any, BinaryIO, Callable

try:
    import brotli  # optional: BSDF2 with Brotli streams
except ImportError:  # pragma: no cover - depends on the environment
    brotli = None

MAX_CONTROL_ENTRIES = 1 << 24
MAX_IDLE_ENTRIES = 1 << 16  # entries that copy nothing (x = y = 0): a real patch has a handful
CHUNK = 1 << 20
_M7 = int.from_bytes(b"\x7f" * CHUNK, "little")
_M8 = int.from_bytes(b"\x80" * CHUNK, "little")


class PatchError(ValueError):
    """The patch is not a readable bsdiff patch, or does not apply."""


def _offt(b: bytes) -> int:
    v = int.from_bytes(b[:7] + bytes([b[7] & 0x7F]), "little")
    return -v if b[7] & 0x80 else v


def add_bytes(old: bytes, diff: bytes) -> bytes:
    """Byte-wise ``(old + diff) mod 256`` of two equal-length strings (carry-free SWAR add on big integers)."""
    n = len(old)
    x, y = int.from_bytes(old, "little"), int.from_bytes(diff, "little")
    m7, m8 = _M7 & ((1 << (8 * n)) - 1), _M8 & ((1 << (8 * n)) - 1)
    s = ((x & m7) + (y & m7)) ^ ((x ^ y) & m8)
    return s.to_bytes(n, "little")


class _Stream:
    """One compressed stream of a patch, decoded on demand."""

    def __init__(self, kind: int, data: bytes):
        self.kind, self.data, self.pos = kind, data, 0
        self.buf = bytearray()
        if kind == 1:
            self.dec: Any = bz2.BZ2Decompressor()
        elif kind == 2:
            if brotli is None:
                raise PatchError("the patch uses Brotli and the brotli module is not installed")
            self.dec = brotli.Decompressor()
        else:
            raise PatchError(f"unsupported compression type {kind}")
        self.done = False

    def _next_input(self, accepts: bool) -> bytes | None:
        """The next piece of compressed input; ``b""`` while the decoder still holds buffered input; None at the end."""
        if not accepts:
            return b""
        if self.pos >= len(self.data):
            return None
        chunk = self.data[self.pos:self.pos + 65536]
        self.pos += len(chunk)
        return chunk

    def read(self, n: int) -> bytes:
        # The decoders are asked for what is needed and no more (``max_length`` / ``output_buffer_limit``): 64 KiB of
        # bzip2 or Brotli can expand to many gigabytes, and a stream may not be decoded ahead of its consumer.
        while len(self.buf) < n and not self.done:
            want = min(max(n - len(self.buf), 1), CHUNK)
            try:
                if self.kind == 1:
                    if self.dec.eof:
                        self.done = True
                        break
                    chunk = self._next_input(self.dec.needs_input)
                    if chunk is None:
                        self.done = True
                        break
                    self.buf += self.dec.decompress(chunk, max_length=want)
                elif hasattr(self.dec, "can_accept_more_data"):
                    chunk = self._next_input(self.dec.can_accept_more_data())
                    if chunk is None:
                        self.done = True
                        break
                    self.buf += self.dec.process(chunk, output_buffer_limit=want)
                else:  # an older brotli module: no output limit
                    chunk = self._next_input(True)
                    if chunk is None:
                        self.done = True
                        break
                    self.buf += self.dec.process(chunk)
            except (OSError, ValueError, EOFError, brotli.error if brotli else ValueError) as e:
                raise PatchError(f"a patch stream does not decode ({e})") from None
        if len(self.buf) < n:
            raise PatchError("a patch stream ends early")
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out


def _streams(patch: bytes) -> tuple[_Stream, _Stream, _Stream, int]:
    if len(patch) < 32:
        raise PatchError("too small to be a bsdiff patch")
    if patch[:8] == b"BSDIFF40":
        kinds = (1, 1, 1)
    elif patch[:5] == b"BSDF2":
        kinds = tuple(patch[5:8])
    else:
        raise PatchError("not a BSDIFF40 or BSDF2 patch")
    ctrl, diff, new = _offt(patch[8:16]), _offt(patch[16:24]), _offt(patch[24:32])
    if ctrl < 0 or diff < 0 or new < 0 or 32 + ctrl + diff > len(patch):
        raise PatchError("corrupt bsdiff header")
    a, b = 32 + ctrl, 32 + ctrl + diff
    return (_Stream(kinds[0], patch[32:a]), _Stream(kinds[1], patch[a:b]), _Stream(kinds[2], patch[b:]), new)


def new_size(patch: bytes) -> int:
    """The size of the file the patch produces, from its header (the patch is not otherwise checked)."""
    if len(patch) < 32 or not (patch[:8] == b"BSDIFF40" or patch[:5] == b"BSDF2"):
        raise PatchError("not a BSDIFF40 or BSDF2 patch")
    return _offt(patch[24:32])


def apply(old: BinaryIO, old_size: int, patch: bytes, write: Callable[[bytes], None],
          check: Callable[[], None] | None = None) -> int:
    """Apply ``patch`` to the first ``old_size`` bytes of ``old``; the new file goes to ``write`` in pieces.
    Returns the number of bytes written (the new size). Raises PatchError."""
    ctrl, diff, extra, size = _streams(patch)
    newpos = oldpos = entries = idle = 0
    while newpos < size:
        entries += 1
        if entries > MAX_CONTROL_ENTRIES:
            raise PatchError("too many control entries")
        if check is not None and entries % 4096 == 0:
            check()
        raw = ctrl.read(24)
        x, y, z = _offt(raw[:8]), _offt(raw[8:16]), _offt(raw[16:24])
        if x < 0 or y < 0 or newpos + x > size:
            raise PatchError("corrupt control entry")
        if x == 0 and y == 0:
            idle += 1
            if idle > MAX_IDLE_ENTRIES:
                raise PatchError("too many control entries that produce nothing")
        left, pos = x, oldpos
        while left:
            if check is not None:
                check()
            n = min(left, CHUNK)
            d = diff.read(n)
            lo, hi = max(pos, 0), min(pos + n, old_size)  # the part of this piece that overlaps the old file
            if hi <= lo:
                write(d)
            else:
                old.seek(lo)
                o = old.read(hi - lo)
                if len(o) != hi - lo:
                    raise PatchError("the source is shorter than its stated size")
                head, tail = lo - pos, pos + n - hi
                write(d[:head] + add_bytes(o, d[head:head + len(o)]) + d[n - tail:])
            pos += n
            left -= n
        newpos += x
        oldpos += x
        if newpos + y > size:
            raise PatchError("corrupt control entry")
        left = y
        while left:
            n = min(left, CHUNK)
            write(extra.read(n))
            left -= n
        newpos += y
        oldpos += z
    return newpos
