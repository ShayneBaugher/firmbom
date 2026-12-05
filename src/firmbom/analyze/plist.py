"""Bounded property-list reader for XML and binary (``bplist00``) documents.

Apple bundles (app and framework Info.plist) are either form. The reader never raises anything but
``ValueError`` for bad input; every size, count and depth is capped, and a binary document is walked
with an object budget, so a self-referencing or exponentially shared object graph cannot run away.
Dates come back as the float of their Apple-epoch value (seconds since 2001-01-01), data as bytes,
UIDs as ints.
"""

from __future__ import annotations

import base64
import datetime as _dt
import struct
import xml.etree.ElementTree as ET
from typing import Any

MAX_DOCUMENT = 4 << 20
MAX_OBJECTS = 100_000
MAX_DEPTH = 64
MAX_LENGTH = 4 << 20  # strings, data and container counts

_BIN_MAGIC = b"bplist00"


def parse_plist(data: bytes) -> Any:
    """The value of a property list; ValueError when the bytes are not one."""
    if len(data) > MAX_DOCUMENT:
        raise ValueError("property list too large")
    if data[:8] == _BIN_MAGIC:
        return _binary(data)
    body = data.lstrip(b"\xef\xbb\xbf \t\r\n")
    if not body.startswith(b"<"):
        raise ValueError("not a property list")
    return _xml(body)


# --- XML ---------------------------------------------------------------------------

def _xml(body: bytes) -> Any:
    # Entity declarations are how XML expansion attacks arrive. A plain DOCTYPE (Apple's usual
    # "-//Apple//DTD PLIST 1.0//EN" line) is fine; one with an internal subset is not.
    if b"<!ENTITY" in body:
        raise ValueError("property list declares entities")
    doctype = body.find(b"<!DOCTYPE")
    if doctype >= 0:
        end = body.find(b">", doctype)
        if end < 0 or b"[" in body[doctype:end]:
            raise ValueError("property list declares entities")
    try:
        root = ET.fromstring(body)
    except (ET.ParseError, LookupError, UnicodeError) as e:  # LookupError: a damaged encoding name in the declaration
        raise ValueError(f"bad XML: {e}") from None
    if root.tag == "plist":  # the usual wrapper: exactly one value inside
        if len(root) != 1:
            raise ValueError("plist element does not hold exactly one value")
        root = root[0]
    return _xml_value(root, 0)


def _xml_value(el: ET.Element, depth: int) -> Any:
    if depth > MAX_DEPTH:
        raise ValueError("property list nested too deeply")
    tag = el.tag
    text = el.text or ""
    if tag == "dict":
        out: dict[str, Any] = {}
        children = list(el)
        if len(children) % 2:
            raise ValueError("dict with an unpaired key")
        for k, v in zip(children[0::2], children[1::2]):
            if k.tag != "key":
                raise ValueError("dict key is not a key element")
            out[(k.text or "")] = _xml_value(v, depth + 1)
        return out
    if tag == "array":
        return [_xml_value(v, depth + 1) for v in el]
    if tag == "string":
        return text
    if tag == "integer":
        try:
            return int(text.strip(), 0)
        except ValueError:
            raise ValueError("bad integer") from None
    if tag == "real":
        try:
            return float(text.strip())
        except ValueError:
            raise ValueError("bad real") from None
    if tag == "true":
        return True
    if tag == "false":
        return False
    if tag == "data":
        try:
            return base64.b64decode("".join(text.split()), validate=True)
        except ValueError:
            raise ValueError("bad data") from None
    if tag == "date":
        try:
            when = _dt.datetime.strptime(text.strip(), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=_dt.timezone.utc)
        except ValueError:
            raise ValueError("bad date") from None
        return (when - _APPLE_EPOCH).total_seconds()
    raise ValueError(f"unknown property list element {tag!r}")


# --- binary ------------------------------------------------------------------------

def _binary(data: bytes) -> Any:
    if len(data) < 8 + 32:
        raise ValueError("binary property list truncated")
    trailer = data[-32:]
    offset_size, ref_size = trailer[6], trailer[7]
    num_objects, top, table_at = struct.unpack(">QQQ", trailer[8:32])
    if not (1 <= offset_size <= 8 and 1 <= ref_size <= 8):
        raise ValueError("bad binary property list sizes")
    if num_objects == 0 or num_objects > MAX_OBJECTS or top >= num_objects:
        raise ValueError("bad binary property list object count")
    end = len(data) - 32
    if table_at < 8 or table_at + num_objects * offset_size > end:
        raise ValueError("binary property list offset table out of range")
    offsets = []
    for i in range(num_objects):
        at = table_at + i * offset_size
        offsets.append(int.from_bytes(data[at:at + offset_size], "big"))
    if any(o < 8 or o >= table_at for o in offsets):
        raise ValueError("binary property list object offset out of range")
    walker = _Binary(data, offsets, ref_size, table_at)
    return walker.value(top, 0)


class _Binary:
    def __init__(self, data: bytes, offsets: list[int], ref_size: int, limit: int) -> None:
        self.data = data
        self.offsets = offsets
        self.ref_size = ref_size
        self.limit = limit  # object bytes end where the offset table starts
        self.visits = 0

    def _read(self, at: int, n: int) -> bytes:
        if at < 0 or at + n > self.limit:
            raise ValueError("binary property list read out of range")
        return self.data[at:at + n]

    def _length(self, at: int, low: int) -> tuple[int, int]:
        """(length, next offset): a low nibble of 15 means an int object follows with the length."""
        if low != 0x0F:
            return low, at + 1
        head = self._read(at + 1, 1)[0]
        if head >> 4 != 0x1 or (head & 0x0F) > 3:
            raise ValueError("bad binary property list length")
        size = 1 << (head & 0x0F)
        n = int.from_bytes(self._read(at + 2, size), "big")
        if n > MAX_LENGTH:
            raise ValueError("binary property list length too large")
        return n, at + 2 + size

    def _refs(self, at: int, count: int) -> list[int]:
        raw = self._read(at, count * self.ref_size)
        return [int.from_bytes(raw[i:i + self.ref_size], "big") for i in range(0, len(raw), self.ref_size)]

    def value(self, index: int, depth: int) -> Any:
        if depth > MAX_DEPTH:
            raise ValueError("property list nested too deeply")
        self.visits += 1
        if self.visits > MAX_OBJECTS:
            raise ValueError("binary property list has too many objects")
        if index >= len(self.offsets):
            raise ValueError("binary property list reference out of range")
        at = self.offsets[index]
        marker = self._read(at, 1)[0]
        kind, low = marker >> 4, marker & 0x0F
        if kind == 0x0:
            if low in (0x0, 0xF):
                return None
            if low in (0x8, 0x9):
                return low == 0x9
            raise ValueError("unknown binary property list singleton")
        if kind == 0x1:
            size = 1 << low if low <= 3 else 0
            if not size:
                raise ValueError("unsupported binary property list integer")
            raw = self._read(at + 1, size)
            return int.from_bytes(raw, "big", signed=size == 8)
        if kind == 0x2:
            if low == 2:
                return struct.unpack(">f", self._read(at + 1, 4))[0]
            if low == 3:
                return struct.unpack(">d", self._read(at + 1, 8))[0]
            raise ValueError("unsupported binary property list real")
        if kind == 0x3:
            if low != 3:
                raise ValueError("unsupported binary property list date")
            seconds = struct.unpack(">d", self._read(at + 1, 8))[0]
            return float(seconds)
        if kind == 0x4:
            n, body = self._length(at, low)
            return bytes(self._read(body, n))
        if kind == 0x5:
            n, body = self._length(at, low)
            return self._read(body, n).decode("ascii", "replace")
        if kind == 0x6:
            n, body = self._length(at, low)
            return self._read(body, 2 * n).decode("utf-16-be", "replace")
        if kind == 0x8:
            return int.from_bytes(self._read(at + 1, low + 1), "big")
        if kind == 0xA:
            n, body = self._length(at, low)
            return [self.value(i, depth + 1) for i in self._refs(body, n)]
        if kind == 0xD:
            n, body = self._length(at, low)
            refs = self._refs(body, 2 * n)
            keys, vals = refs[:n], refs[n:]
            out: dict[str, Any] = {}
            for k, v in zip(keys, vals):
                key = self.value(k, depth + 1)
                if isinstance(key, str):
                    out[key] = self.value(v, depth + 1)
            return out
        raise ValueError("unknown binary property list object")


_APPLE_EPOCH = _dt.datetime(2001, 1, 1, tzinfo=_dt.timezone.utc)
