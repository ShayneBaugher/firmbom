"""Small helpers shared by the ``soc_*`` handlers (no handler here)."""

from __future__ import annotations

import re
import struct
from typing import BinaryIO

from ..base import read_at


def rc4(data: bytes, key: bytes) -> bytes:
    """RC4 of ``data`` (restarted: one call is one keystream)."""
    s = list(range(256))
    j = 0
    klen = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % klen]) & 255
        s[i], s[j] = s[j], s[i]
    out = bytearray(len(data))
    i = j = 0
    for n, b in enumerate(data):
        i = (i + 1) & 255
        si = s[i]
        j = (j + si) & 255
        sj = s[j]
        s[i], s[j] = sj, si
        out[n] = b ^ s[(si + sj) & 255]
    return bytes(out)


def rc4_blocks(data: bytes, key: bytes, block: int = 512) -> bytes:
    """RC4 restarted for every ``block`` bytes (how the Rockchip tools encode SPL data)."""
    return b"".join(rc4(data[i:i + block], key) for i in range(0, len(data), block))


_CRC_TABLES: dict[int, list[int]] = {}


def crc32_msb(data: bytes, poly: int = 0x04C10DB7, init: int = 0) -> int:
    """MSB-first CRC-32 without reflection or final xor (Rockchip's ``CRC_32``)."""
    table = _CRC_TABLES.get(poly)
    if table is None:
        table = []
        for i in range(256):
            c = i << 24
            for _ in range(8):
                c = ((c << 1) ^ poly) & 0xFFFFFFFF if c & 0x80000000 else (c << 1) & 0xFFFFFFFF
            table.append(c)
        _CRC_TABLES[poly] = table
    acc = init
    for b in data:
        acc = ((acc << 8) & 0xFFFFFFFF) ^ table[(acc >> 24) ^ b]
    return acc


_SAFE = re.compile(r"[^A-Za-z0-9._+-]+")


def safe_name(raw: str, fallback: str = "item", limit: int = 48) -> str:
    """A file-name stem from text that came out of an image."""
    s = _SAFE.sub("_", raw).strip("._")
    return s[:limit] or fallback


def u32(f: BinaryIO, off: int, fmt: str = "<I") -> int | None:
    b = read_at(f, off, struct.calcsize(fmt))
    return struct.unpack(fmt, b)[0] if len(b) == struct.calcsize(fmt) else None
