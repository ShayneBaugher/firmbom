"""Small helpers shared by the fs_* / disk_* handlers of the file-system lane (not a handler module: no HANDLERS).

Everything here is an independent implementation of a published algorithm: CRC-32C (Castagnoli, RFC 3720 appendix
B.4) and the zero-padded exact-length read used by every read-only file-system reader.
"""

from __future__ import annotations

from typing import Any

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
