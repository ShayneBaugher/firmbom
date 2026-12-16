"""The structured, deterministic mutation schedule of ``bench.fuzzall``.

For one seed (bytes a handler accepts at offset 0) ``schedule(seed, rng)`` yields ``(label, data)`` pairs:

  trunc    truncation at structural boundaries: every power of two, every 512-byte multiple in the first 8 KiB, every
           offset in the first 64 bytes, and the end minus 1, 2, 4, 8, 16, 512 and half the length
  flip     every single bit of the first 96 bytes, then 192 seeded random bit positions in the rest
  field    "length-field extremes": at every offset of the first 160 bytes a 2-, 4- and 8-byte value from a table of
           boundary values (0, 1, 0x7F.., 0x80.., 0xFF.. in both byte orders)
  fill     a 0x00 and a 0xFF run over each aligned 16-byte block of the first 256 bytes, and over each half of the rest
  repeat   the seed twice, the seed's body repeated, the seed prefixed with its own first sectors
  nest     the seed embedded after its own header, and inside zero padding at several offsets (a handler that
           follows a nested copy sees a copy of itself)
  zero     the seed zero-extended (a stored length that points into nothing) and with trailing garbage

The schedule depends only on the seed bytes and the rng (seeded by the caller), so a campaign is reproducible.
Mutants are capped at MAX_INPUT bytes (the fuzzer's own cap)."""

from __future__ import annotations

import random
import struct
from typing import Iterator

MAX_INPUT = 2 << 20
U16 = (0, 1, 0x7FFF, 0x8000, 0xFFFF)
U32 = (0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0x10000, 0x01000000)
U64 = (0, 0x7FFFFFFFFFFFFFFF, 0x8000000000000000, 0xFFFFFFFFFFFFFFFF, 0x100000000, 0x0000000100000000 << 8)


def _cut_points(n: int) -> list[int]:
    pts = set(range(0, min(n, 64)))
    k = 1
    while k < n:
        pts.add(k)
        k <<= 1
    pts.update(range(512, min(n, 8192), 512))
    for d in (1, 2, 4, 8, 16, 512):
        pts.add(n - d)
    pts.add(n // 2)
    return sorted(p for p in pts if 0 <= p < n)


def schedule(seed: bytes, rng: random.Random) -> Iterator[tuple[str, bytes]]:
    seed = seed[:MAX_INPUT]
    n = len(seed)
    for p in _cut_points(n):
        yield f"trunc@{p}", seed[:p]
    for byte in range(min(n, 96)):
        for bit in range(8):
            b = bytearray(seed)
            b[byte] ^= 1 << bit
            yield f"flip@{byte}.{bit}", bytes(b)
    if n > 96:
        for _ in range(192):
            pos = rng.randrange(96, n)
            b = bytearray(seed)
            b[pos] ^= 1 << rng.randrange(8)
            yield f"flip@{pos}", bytes(b)
    for off in range(min(n, 160)):
        for fmt, vals in (("<H", U16), (">H", U16), ("<I", U32), (">I", U32), ("<Q", U64), (">Q", U64)):
            width = struct.calcsize(fmt)
            if off + width > n:
                continue
            for v in vals:
                b = bytearray(seed)
                b[off:off + width] = struct.pack(fmt, v)
                if bytes(b) != seed:
                    yield f"field{fmt}@{off}={v:#x}", bytes(b)
    for off in range(0, min(n, 256), 16):
        for fill in (0x00, 0xFF):
            b = bytearray(seed)
            b[off:off + 16] = bytes([fill]) * len(b[off:off + 16])
            yield f"fill{fill:02x}@{off}", bytes(b)
    if n > 256:
        half = n // 2
        for fill in (0x00, 0xFF):
            for lo, hi in ((256, half), (half, n)):
                b = bytearray(seed)
                b[lo:hi] = bytes([fill]) * (hi - lo)
                yield f"fill{fill:02x}@{lo}-{hi}", bytes(b)
    yield "repeat2", (seed * 2)[:MAX_INPUT]
    if n > 64:
        head, body = seed[:64], seed[64:]
        for k in (2, 3, 8):
            yield f"repeat-body{k}", (head + body * k)[:MAX_INPUT]
    for off in (16, 64, 512, 2048, 4096):
        yield f"prefix{off}", (bytes(off) + seed)[:MAX_INPUT]
        yield f"nest@{off}", (seed[:off] + seed)[:MAX_INPUT] if off < n else seed
    yield "zero-extend", (seed + bytes(MAX_INPUT // 4))[:MAX_INPUT]
    yield "garbage-tail", seed + bytes(rng.randrange(256) for _ in range(257))
