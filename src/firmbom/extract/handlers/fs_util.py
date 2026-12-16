"""Small helpers shared by the fs_* / disk_* handlers of the file-system lane (not a handler module: no HANDLERS).

Everything here is an independent implementation of a published algorithm: CRC-32C (Castagnoli, RFC 3720 appendix
B.4) and the zero-padded exact-length read used by every read-only file-system reader.
"""

from __future__ import annotations

from typing import Any, Iterator

from ..base import CHUNK, LimitExceeded
from .partitions import GenReader, budget

_POLY = 0x82F63B78
_TABLE: list[int] = []
for _i in range(256):
    _c = _i
    for _ in range(8):
        _c = (_c >> 1) ^ _POLY if _c & 1 else _c >> 1
    _TABLE.append(_c)


def crc32c(data: bytes, crc: int = 0) -> int:
    """Standard CRC-32C of ``data`` (initial value ``crc`` as the finished CRC of earlier data, 0 for none)."""
    c = crc ^ 0xFFFFFFFF
    tab = _TABLE
    for b in data:
        c = tab[(c ^ b) & 0xFF] ^ (c >> 8)
    return c ^ 0xFFFFFFFF


class Reader:
    """Bounds-checked random access to a file-system image that starts at ``base`` and ends at ``end``."""

    def __init__(self, f: Any, base: int, end: int, bad: type[Exception]):
        self.f, self.base = f, base
        self.limit = max(0, end - base)
        self.bad = bad

    def read(self, pos: int, n: int) -> bytes:
        if pos < 0 or n < 0 or pos + n > self.limit:
            raise self.bad(f"read of {n} bytes at {pos:#x} is outside the image")
        self.f.seek(self.base + pos)
        data = self.f.read(n)
        if len(data) != n:
            raise self.bad("short read")
        return data


def decode_name(b: bytes) -> str:
    return b.decode("utf-8", "surrogateescape")


def zeros(n: int) -> Iterator[bytes]:
    while n > 0:
        k = min(CHUNK, n)
        yield bytes(k)
        n -= k


def emit_raw(ctx, name: str, size: int, blocks: Iterator[bytes], meta: dict[str, Any]) -> None:
    """Add one raw disk or partition image of ``size`` bytes produced by a chunk generator (exactly ``size``
    bytes: the generator is cut or zero-padded). Over the output budget it raises LimitExceeded."""
    if size > budget(ctx):
        raise LimitExceeded(f"{name}: {size} bytes exceed the output budget")
    ctx.meta.update(meta)

    def fitted() -> Iterator[bytes]:
        left = size
        for c in blocks:
            if left <= 0:
                return
            c = c[:left]
            left -= len(c)
            yield c
        yield from zeros(left)

    ctx.add_file(name, GenReader(fitted()))