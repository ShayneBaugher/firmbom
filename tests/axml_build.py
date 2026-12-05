"""Builders for binary AndroidManifest.xml (AXML) chunks: string pools, start elements and whole documents."""

from __future__ import annotations

import struct


def _v8(n: int) -> bytes:
    return bytes([n]) if n < 0x80 else bytes([0x80 | (n >> 8), n & 0xFF])


def _v16(n: int) -> bytes:
    return struct.pack("<H", n) if n < 0x8000 else struct.pack("<HH", 0x8000 | (n >> 16), n & 0xFFFF)


def _pool(strings: list[str], utf8: bool, broken: bool = False) -> bytes:
    enc = [(_v8(len(x)) + _v8(len(x.encode())) + x.encode() + b"\0") if utf8 else
           (_v16(len(x)) + x.encode("utf-16-le") + b"\0\0") for x in strings]
    offsets, data = [], b""
    for e in enc:
        offsets.append(len(data))
        data += e
    if broken:
        offsets.append(0xFFFFFF)  # past the end of the document
    data += bytes(-len(data) % 4)
    start = 28 + 4 * len(offsets)
    return (struct.pack("<HHI", 0x0001, 28, start + len(data))
            + struct.pack("<IIIII", len(offsets), 0, 0x100 if utf8 else 0, start, 0)
            + b"".join(struct.pack("<I", o) for o in offsets) + data)


def _element(name: int, attrs: list[tuple[int, int, int, int]], a_start: int = 20) -> bytes:
    """A start element; attrs are (name index, raw string index, value type, value data)."""
    chunk = struct.pack("<II", 1, 0xFFFFFFFF) + struct.pack("<II", 0xFFFFFFFF, name)
    chunk += struct.pack("<HHHHHH", a_start, 20, len(attrs), 0, 0, 0)
    for nm, raw, vtype, vdata in attrs:
        chunk += struct.pack("<IIIHBBI", 0xFFFFFFFF, nm, raw, 8, 0, vtype, vdata)
    return struct.pack("<HHI", 0x0102, 16, 8 + len(chunk)) + chunk


def _doc(pool: bytes, *elements: bytes) -> bytes:
    body = pool + b"".join(elements)
    return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body
