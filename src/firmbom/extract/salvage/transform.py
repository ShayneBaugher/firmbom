"""Byte-level transformations of a whole image: byte order, bit order, interleaved ROM halves, XOR keys.

Each transform is a pure function of bytes (plus the position, for a repeating key) so the same code decodes a
sample for the cheap test and the whole file for the real one. Nothing here decides whether a transform applies:
``steps`` does, by finding a format in the transformed bytes that a handler's probe validates.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Callable, Iterator

CHUNK = 4 << 20  # a multiple of every block size below
_REV = bytes(int(f"{i:08b}"[::-1], 2) for i in range(256))


def swap(data: bytes, width: int) -> bytes:
    """Reverse the bytes of every aligned ``width``-byte word (a trailing partial word is left as it is)."""
    n = len(data) - len(data) % width
    if n == 0:
        return data
    out = bytearray(data)
    for i in range(width):
        out[i:n:width] = data[width - 1 - i:n:width]
    return bytes(out)


def bitrev(data: bytes) -> bytes:
    """Reverse the bit order of every byte."""
    return data.translate(_REV)


def xor(data: bytes, key: bytes, pos: int = 0) -> bytes:
    """``data`` (which begins at stream offset ``pos``) XOR the repeating ``key`` aligned to offset 0."""
    if not data:
        return b""
    n = len(key)
    rot = key[pos % n:] + key[:pos % n]
    reps = (rot * (len(data) // n + 1))[:len(data)]
    return (int.from_bytes(data, "big") ^ int.from_bytes(reps, "big")).to_bytes(len(data), "big")


def interleave(a: bytes, b: bytes) -> bytes:
    """Byte i of ``a`` and of ``b`` as bytes 2i and 2i+1 (``a`` the even lane): two ROM chips of a 16-bit bus. An
    even lane one byte longer than the odd one (an image of odd length) ends the output."""
    n = min(len(a), len(b))
    out = bytearray(2 * n)
    out[0::2] = a[:n]
    out[1::2] = b[:n]
    return bytes(out) + (a[n:n + 1] if len(a) == n + 1 and len(b) == n else b"")


@dataclass(frozen=True)
class Transform:
    """A single-source transform: ``apply(chunk, pos)`` for chunks starting at multiples of ``block``."""

    kind: str
    params: dict
    apply: Callable[[bytes, int], bytes]

    def meta(self) -> dict:
        return {"kind": self.kind, **self.params}


def single_source() -> list[Transform]:
    """The transforms of one stream, cheapest first."""
    return [
        Transform("byteswap", {"width": 2}, lambda d, p: swap(d, 2)),
        Transform("byteswap", {"width": 4}, lambda d, p: swap(d, 4)),
        Transform("bitrev", {}, lambda d, p: bitrev(d)),
        Transform("bitrev+byteswap", {"width": 2}, lambda d, p: swap(bitrev(d), 2)),
    ]


def xor_transform(key: bytes) -> Transform:
    return Transform("xor", {"key": key.hex(), "key_length": len(key)}, lambda d, p: xor(d, key, p))


def stream(f: BinaryIO, size: int, t: Transform) -> Iterator[bytes]:
    """The whole file through ``t``, chunk by chunk."""
    f.seek(0)
    pos = 0
    while pos < size:
        chunk = f.read(min(CHUNK, size - pos))
        if not chunk:
            return
        yield t.apply(chunk, pos)
        pos += len(chunk)


def write(src: Path, dst: Path, t: Transform) -> int:
    n = 0
    with open(src, "rb") as f, open(dst, "wb") as out:
        for piece in stream(f, src.stat().st_size, t):
            out.write(piece)
            n += len(piece)
    return n


def write_interleaved(sources: list[tuple[Path, int, int]], dst: Path) -> int:
    """Interleave two byte ranges ``(path, offset, length)`` into ``dst``; the first is the even lane and may be one
    byte longer than the second."""
    (pa, oa, la), (pb, ob, lb) = sources
    n = 0
    with open(pa, "rb") as fa, open(pb, "rb") as fb, open(dst, "wb") as out:
        fa.seek(oa)
        fb.seek(ob)
        left = min(la, lb)
        while left > 0:
            k = min(CHUNK // 2, left)
            a, b = fa.read(k), fb.read(k)
            if len(a) != k or len(b) != k:
                break
            out.write(interleave(a, b))
            n += 2 * k
            left -= k
        if la == lb + 1:
            out.write(fa.read(1))
            n += 1
    return n


def interleaved_head(sources: list[tuple[Path, int, int]], n: int) -> bytes:
    """The first ``n`` bytes of the interleaved image."""
    (pa, oa, la), (pb, ob, lb) = sources
    k = min((n + 1) // 2, la, lb)
    with open(pa, "rb") as fa, open(pb, "rb") as fb:
        fa.seek(oa)
        fb.seek(ob)
        return interleave(fa.read(k), fb.read(k))[:n]
