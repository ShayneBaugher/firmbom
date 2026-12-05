"""Bounded protobuf wire-format reader: the fields of one message, as (number, wire type, value) tuples.

Varints come back as ints, length-delimited fields as bytes, fixed 32- and 64-bit fields as their raw bytes.
Groups (wire types 3 and 4) are refused: no message firmbom reads uses them. The reader never raises anything
but ValueError; every length is checked against the buffer and the number of fields is capped.
"""

from __future__ import annotations

MAX_FIELDS = 100_000
MAX_VARINT_BYTES = 10


def _varint(data: bytes, pos: int) -> tuple[int, int]:
    value = 0
    for i in range(MAX_VARINT_BYTES):
        if pos >= len(data):
            raise ValueError("protobuf varint runs past the message")
        b = data[pos]
        pos += 1
        value |= (b & 0x7F) << (7 * i)
        if not b & 0x80:
            return value, pos
    raise ValueError("protobuf varint too long")


def fields(data: bytes) -> list[tuple[int, int, int | bytes]]:
    out: list[tuple[int, int, int | bytes]] = []
    pos = 0
    while pos < len(data):
        if len(out) >= MAX_FIELDS:
            raise ValueError("protobuf message has too many fields")
        key, pos = _varint(data, pos)
        number, wire = key >> 3, key & 7
        if number == 0:
            raise ValueError("protobuf field number 0")
        if wire == 0:
            value, pos = _varint(data, pos)
            out.append((number, wire, value))
        elif wire == 2:
            size, pos = _varint(data, pos)
            if size > len(data) - pos:
                raise ValueError("protobuf field runs past the message")
            out.append((number, wire, data[pos:pos + size]))
            pos += size
        elif wire in (1, 5):
            size = 8 if wire == 1 else 4
            if size > len(data) - pos:
                raise ValueError("protobuf fixed field runs past the message")
            out.append((number, wire, data[pos:pos + size]))
            pos += size
        else:
            raise ValueError(f"unsupported protobuf wire type {wire}")
    return out


def text_fields(data: bytes, number: int) -> list[str]:
    """The length-delimited fields with this number, as UTF-8 text (bad bytes replaced), in order."""
    return [v.decode("utf-8", "replace") for n, w, v in fields(data) if n == number and w == 2 and isinstance(v, bytes)]


def message_fields(data: bytes, number: int) -> list[bytes]:
    """The length-delimited fields with this number, as nested messages, in order."""
    return [v for n, w, v in fields(data) if n == number and w == 2 and isinstance(v, bytes)]
