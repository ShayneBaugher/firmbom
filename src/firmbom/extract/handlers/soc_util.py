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


DIGEST_INFO = {  # DER prefix of the DigestInfo of PKCS#1 v1.5 signatures
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}


def rsa_pkcs1_verify(n: bytes, e: bytes, sig: bytes, digest: bytes, algo: str = "sha256") -> bool:
    """PKCS#1 v1.5 signature check (RSA public key ``n``, ``e`` as big-endian bytes) in pure Python."""
    prefix = DIGEST_INFO.get(algo)
    if prefix is None or not n or not e or len(sig) != len(n) or len(n) < 64:
        return False
    nn, ee, ss = int.from_bytes(n, "big"), int.from_bytes(e, "big"), int.from_bytes(sig, "big")
    if ss >= nn or nn.bit_length() > 16384:
        return False
    em = pow(ss, ee, nn).to_bytes(len(n), "big")
    tail = prefix + digest
    pad = len(n) - len(tail) - 3
    return pad >= 8 and em == b"\x00\x01" + b"\xff" * pad + b"\x00" + tail


def der_item(data: bytes, pos: int) -> tuple[int, int, int]:
    """(tag, content start, content end) of the DER item at ``pos``; ValueError when it does not fit."""
    if pos < 0 or pos + 2 > len(data):
        raise ValueError("short")
    tag, ln = data[pos], data[pos + 1]
    start = pos + 2
    if ln & 0x80:
        n = ln & 0x7F
        if not 1 <= n <= 4 or start + n > len(data):
            raise ValueError("length")
        ln = int.from_bytes(data[start:start + n], "big")
        start += n
    if start + ln > len(data):
        raise ValueError("overrun")
    return tag, start, start + ln


def der_children(data: bytes, start: int, end: int, limit: int = 64) -> list[tuple[int, int, int]]:
    """The DER items between ``start`` and ``end`` (at most ``limit``)."""
    out = []
    pos = start
    while pos < end and len(out) < limit:
        tag, s, e = der_item(data, pos)
        if e > end:
            raise ValueError("overrun")
        out.append((tag, s, e))
        pos = e
    return out


def der_oid(raw: bytes) -> str:
    """Dotted text of the content bytes of an OBJECT IDENTIFIER."""
    if not raw:
        return ""
    parts = [str(raw[0] // 40), str(raw[0] % 40)]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(str(val))
            val = 0
    return ".".join(parts)


_SAFE = re.compile(r"[^A-Za-z0-9._+-]+")


def safe_name(raw: str, fallback: str = "item", limit: int = 48) -> str:
    """A file-name stem from text that came out of an image."""
    s = _SAFE.sub("_", raw).strip("._")
    return s[:limit] or fallback


def u32(f: BinaryIO, off: int, fmt: str = "<I") -> int | None:
    b = read_at(f, off, struct.calcsize(fmt))
    return struct.unpack(fmt, b)[0] if len(b) == struct.calcsize(fmt) else None
