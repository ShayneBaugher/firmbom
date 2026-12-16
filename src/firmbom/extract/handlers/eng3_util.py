"""Shared helpers of the ``eng3_*`` handlers (no handler of its own)."""

from __future__ import annotations

import zlib
from typing import BinaryIO

from ..base import CHUNK

HANDLERS: list = []

PROBE_CRC_BYTES = 1 << 20  # a probe checksums at most this much; extraction checks up to MAX_CRC_BYTES
MAX_CRC_BYTES = 64 << 20


def crc32_region(f: BinaryIO, offset: int, length: int) -> int:
    """zlib CRC-32 of ``length`` bytes at ``offset`` (fewer when the file ends first)."""
    f.seek(offset)
    c, left = 0, length
    while left > 0:
        piece = f.read(min(CHUNK, left))
        if not piece:
            break
        c = zlib.crc32(piece, c)
        left -= len(piece)
    return c


def crc_convention(f: BinaryIO, offset: int, length: int, want: int) -> str | None:
    """How a stored CRC-32 relates to the data: ``"plain"`` (zlib's value), ``"inverted"`` (OpenWrt's TRX and the
    Xiaomi HDR files store the complement), or None when it matches neither."""
    c = crc32_region(f, offset, length)
    if c == want:
        return "plain"
    if c ^ 0xFFFFFFFF == want:
        return "inverted"
    return None


def cstr(raw: bytes) -> str:
    """A NUL-padded text field, decoded as UTF-8 (a field that is not text raises ValueError)."""
    return raw.split(b"\x00", 1)[0].decode("utf-8")
