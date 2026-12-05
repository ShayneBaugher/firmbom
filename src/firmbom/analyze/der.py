"""Bounded reader for Apple's DER entitlements (the code signature's DER entitlements slot).

Layout, as the apple-codesign crate encodes it (plist_der.rs): a wrapper tagged 0x70 holds an INTEGER 1 and
the dictionary tagged 0xB0; a dictionary's entries are SEQUENCEs (0x30) of a UTF8String key (0x0C) and a
value. Values: 0x0C text, 0x01 boolean (0x00 false, 0xFF true), 0x02 integer, 0x30 array, 0xB0 dictionary.
Real, data and date values are not part of this encoding and are refused.

Never raises anything but ValueError. Lengths are checked against the enclosing element; nesting depth and the
number of elements are capped.
"""

from __future__ import annotations

from typing import Any

MAX_DEPTH = 32
MAX_ELEMENTS = 20000
TAG_WRAPPER = 0x70
TAG_DICT = 0xB0
TAG_SEQUENCE = 0x30
TAG_UTF8 = 0x0C
TAG_BOOL = 0x01
TAG_INT = 0x02


class _Reader:
    def __init__(self) -> None:
        self.count = 0

    def element(self, data: bytes, pos: int, end: int) -> tuple[int, bytes, int]:
        """(tag, content, position after the element) of the element that starts at ``pos``."""
        self.count += 1
        if self.count > MAX_ELEMENTS:
            raise ValueError("DER entitlements have too many elements")
        if pos + 2 > end:
            raise ValueError("DER element truncated")
        tag = data[pos]
        if tag & 0x1F == 0x1F:
            raise ValueError("DER high tag numbers are not used")
        first = data[pos + 1]
        if first < 0x80:
            length, body = first, pos + 2
        else:
            n = first & 0x7F
            if n == 0 or n > 4 or pos + 2 + n > end:
                raise ValueError("DER length form not supported")
            length = int.from_bytes(data[pos + 2:pos + 2 + n], "big")
            body = pos + 2 + n
        if body + length > end:
            raise ValueError("DER element runs past its parent")
        return tag, data[body:body + length], body + length

    def children(self, content: bytes) -> list[tuple[int, bytes]]:
        out: list[tuple[int, bytes]] = []
        pos = 0
        while pos < len(content):
            tag, body, pos = self.element(content, pos, len(content))
            out.append((tag, body))
        return out

    def value(self, tag: int, content: bytes, depth: int) -> Any:
        if depth > MAX_DEPTH:
            raise ValueError("DER entitlements nested too deeply")
        if tag == TAG_UTF8:
            return content.decode("utf-8", "replace")
        if tag == TAG_BOOL:
            if content == b"\x00":
                return False
            if content == b"\xff":
                return True
            raise ValueError("DER boolean is neither 0x00 nor 0xFF")
        if tag == TAG_INT:
            if not 1 <= len(content) <= 8:
                raise ValueError("DER integer size not supported")
            return int.from_bytes(content, "big", signed=True)
        if tag == TAG_SEQUENCE:
            return [self.value(t, c, depth + 1) for t, c in self.children(content)]
        if tag == TAG_DICT:
            return self.dictionary(content, depth + 1)
        raise ValueError(f"DER tag 0x{tag:02x} is not an entitlements value")

    def dictionary(self, content: bytes, depth: int) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for tag, entry in self.children(content):
            if tag != TAG_SEQUENCE:
                raise ValueError("DER dictionary entry is not a SEQUENCE")
            parts = self.children(entry)
            if len(parts) != 2 or parts[0][0] != TAG_UTF8:
                raise ValueError("DER dictionary entry is not a key and a value")
            key = parts[0][1].decode("utf-8", "replace")
            out[key] = self.value(parts[1][0], parts[1][1], depth)
        return out


def parse_entitlements_der(data: bytes) -> dict[str, Any]:
    """The entitlements dictionary of a DER entitlements blob body (the bytes after its 8-byte header)."""
    reader = _Reader()
    tag, wrapped, end = reader.element(data, 0, len(data))
    if end != len(data) or tag != TAG_WRAPPER:
        raise ValueError("DER entitlements are not wrapped")
    dict_body = None
    for t, c in reader.children(wrapped):
        if t == TAG_INT:
            if c != b"\x01":
                raise ValueError("DER entitlements version is not 1")
        elif t == TAG_DICT and dict_body is None:
            dict_body = c
        else:
            raise ValueError("DER entitlements wrapper holds something other than the dictionary")
    if dict_body is None:
        raise ValueError("DER entitlements wrapper has no dictionary")
    return reader.dictionary(dict_body, 1)
