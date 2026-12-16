"""Describe an unknown vendor wrapper around a payload that a handler has validated.

Purely descriptive: nothing here changes what is extracted. When a validated format starts at offset ``k`` of a file,
the ``k`` bytes in front (and a short trailer after it) are a vendor header. This looks in them for the usual fields:

- a length: a 16/32-bit value equal to the payload length, the length with the header, or the payload's word count;
- the header's own size: a value equal to ``k`` (or to ``k`` plus the trailer);
- a checksum over the payload: CRC-32, Adler-32, CRC-16 (XMODEM, CCITT-FALSE), sums of bytes or words (also negated),
  stored at a 2-byte aligned offset in either byte order.

A 32-bit match (CRC-32, Adler-32, a 32-bit sum) is strong evidence and sets ``verified``; a 16-bit match is searched
only in the first bytes of the header and is recorded as ``weak``. The result goes to node meta as ``vendor_header``.
"""

from __future__ import annotations

import binascii
import re
import struct
import zlib
from typing import Any, BinaryIO

HEADER_MAX = 64 << 10
TRAILER_MAX = 4 << 10
SUM_MAX = 8 << 20  # byte and word sums over at most this much payload (a Python-speed loop)
WEAK_SCAN = 64  # 16-bit checks are matched in the first bytes of the header only
CHUNK = 1 << 20
_STRING = re.compile(rb"[ -~]{6,}")


def _checks(f: BinaryIO, start: int, length: int) -> list[tuple[str, int, int]]:
    """[(name, value, bits)] of the checksums of ``length`` bytes at ``start``."""
    crc = 0
    adler = 1
    xmodem = 0
    ccitt = 0xFFFF
    s = 0  # byte sum
    w = 0  # sum of 16-bit little-endian words
    plain = length <= SUM_MAX
    f.seek(start)
    left = length
    carry = b""
    while left > 0:
        chunk = f.read(min(CHUNK, left))
        if not chunk:
            return []
        left -= len(chunk)
        crc = zlib.crc32(chunk, crc)
        adler = zlib.adler32(chunk, adler)
        xmodem = binascii.crc_hqx(chunk, xmodem)
        ccitt = binascii.crc_hqx(chunk, ccitt)
        if plain:
            s += sum(chunk)
            buf = carry + chunk
            even = len(buf) & ~1
            carry = buf[even:]
            for i in range(0, even, 2):
                w += buf[i] | (buf[i + 1] << 8)
    out = [("crc32", crc, 32), ("adler32", adler, 32), ("crc16-xmodem", xmodem, 16), ("crc16-ccitt-false", ccitt, 16)]
    if plain:
        if carry:
            w += carry[0]
        out += [("sum32", s & 0xFFFFFFFF, 32), ("sum32-negated", -s & 0xFFFFFFFF, 32),
                ("sum16", s & 0xFFFF, 16), ("sum16-negated", -s & 0xFFFF, 16),
                ("word16-sum", w & 0xFFFF, 16), ("word16-sum-negated", -w & 0xFFFF, 16),
                ("word16-sum32", w & 0xFFFFFFFF, 32)]
    return out


def _fields(data: bytes, width: int, limit: int) -> dict[int, tuple[int, str]]:
    """{value: (offset, endian)} over the aligned ``width``-byte fields in the first ``limit`` bytes of ``data``
    (the lowest offset wins, little endian before big)."""
    out: dict[int, tuple[int, str]] = {}
    fmt = "H" if width == 2 else "I"
    for o in range(0, min(len(data), limit) - width + 1, width):
        out.setdefault(struct.unpack_from("<" + fmt, data, o)[0], (o, "little"))
        out.setdefault(struct.unpack_from(">" + fmt, data, o)[0], (o, "big"))
    return out


def describe(f: BinaryIO, size: int, start: int, length: int, fmt: str) -> dict[str, Any] | None:
    """The vendor header in front of the ``length`` payload bytes at ``start`` (and a short trailer after them).
    None when there is no header (``start`` is 0) or it is out of range."""
    if not 4 <= start <= HEADER_MAX or length <= 0 or start + length > size:
        return None
    f.seek(0)
    head = f.read(start)
    after = size - start - length
    f.seek(start + length)
    trailer = f.read(min(after, TRAILER_MAX)) if after > 0 else b""
    info: dict[str, Any] = {"header_size": start, "magic": head[:4].hex(), "payload_format": fmt, "payload_length": length}
    if after > 0:
        info["trailer_size"] = after
    strings = [m.group().decode() for m in _STRING.finditer(head)][:4]
    if strings:
        info["strings"] = strings
    # 32-bit fields of the header (and a short trailer); 16-bit fields of the first bytes of the header only. A
    # field is positioned by file offset: the trailer's fields lie after the payload.
    f4 = _fields(head, 4, HEADER_MAX)
    f2 = _fields(head, 2, WEAK_SCAN)
    for off_t, (o, e) in _fields(trailer, 4, TRAILER_MAX).items():
        f4.setdefault(off_t, (start + length + o, e))
    for width, table in ((4, f4), (2, f2)):
        if "header_size_field" not in info and start in table:
            o, e = table[start]
            info["header_size_field"] = {"offset": o, "width": width, "endian": e}
    targets = {"payload_length": length, "length_with_header": start + length, "file_length": size}
    if length % 4 == 0:
        targets["payload_words"] = length // 4
    for means, tv in targets.items():
        if tv in f4:
            o, e = f4[tv]
            info["length_field"] = {"offset": o, "width": 4, "endian": e, "means": means}
            break
    for name, value, bits in _checks(f, start, length):
        table = f4 if bits == 32 else f2
        if value in table and (bits == 32 or value > 0xFF):
            o, e = table[value]
            info["checksum"] = {"type": name, "offset": o, "width": bits // 8, "endian": e, "covers": "payload",
                                "strength": "strong" if bits == 32 else "weak"}
            break
    info["verified"] = info.get("checksum", {}).get("strength") == "strong"
    return info
