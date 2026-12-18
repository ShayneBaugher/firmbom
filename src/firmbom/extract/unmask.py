"""Payloads that no magic at a known offset reveals: what the engine tries on a blob that carving cannot explain.

- ``script_payload_start``: a shell script with a binary payload appended (self-extracting installers, ASUSTOR's
  ``.img`` firmware: a ``#!/bin/sh`` header that ends in ``exit 0`` followed by a tar). The payload starts at the
  line that holds the first NUL byte.
- ``embedded_elves``: ELF programs stored inside a vendor wrapper (IKEA's signed "NGIS" update files), located by
  their header and measured by their section and program header tables.
- ``xor_keys``: a body obfuscated with a repeating XOR key (Ubiquiti's camera firmware). Runs of zero (or 0xFF)
  bytes in the plain data repeat the key itself, so the most frequent aligned block is the key candidate; the
  caller accepts a key only when the decoded bytes hold a format it can read.
"""

from __future__ import annotations

import io
import struct
from collections import Counter
from typing import BinaryIO

SCRIPT_HEAD_MAX = 1 << 20  # the script part of a script-with-payload file
PAYLOAD_MIN = 64 << 10

ELF_MIN = 16 << 10  # smaller ELFs inside a blob are more likely tables or stubs than programs worth a node
ELF_MACHINES_MAX = 0x1000


def script_payload_start(f: BinaryIO, size: int) -> int | None:
    """Offset of the binary payload appended to the script in ``f``, or None (no NUL byte in the first MiB, or a
    payload under 64 KiB)."""
    if size < PAYLOAD_MIN:
        return None
    f.seek(0)
    head = f.read(min(size, SCRIPT_HEAD_MAX))
    nul = head.find(b"\x00")
    if nul <= 0:
        return None
    start = head.rfind(b"\n", 0, nul) + 1
    if start <= 2 or size - start < PAYLOAD_MIN:
        return None
    return start


def _elf_extent(hdr: bytes, avail: int, min_len: int = ELF_MIN) -> int | None:
    """Length of the ELF whose header (first 64 bytes, then the program header table) is ``hdr``, or None."""
    if len(hdr) < 52 or hdr[:4] != b"\x7fELF" or hdr[4] not in (1, 2) or hdr[5] not in (1, 2) or hdr[6] != 1:
        return None
    e = "<" if hdr[5] == 1 else ">"
    if hdr[4] == 1:
        etype, mach, _v, _entry, phoff, shoff, _fl, ehsize, phentsize, phnum, shentsize, shnum, _shstr = \
            struct.unpack_from(e + "HHIIIIIHHHHHH", hdr, 16)
        if ehsize != 52 or (phnum and phentsize != 32) or (shnum and shentsize != 40):
            return None
    else:
        if len(hdr) < 64:
            return None
        etype, mach, _v, _entry, phoff, shoff, _fl, ehsize, phentsize, phnum, shentsize, shnum, _shstr = \
            struct.unpack_from(e + "HHIQQQIHHHHHH", hdr, 16)
        if ehsize != 64 or (phnum and phentsize != 56) or (shnum and shentsize != 64):
            return None
    if etype not in (2, 3) or not 0 < mach < ELF_MACHINES_MAX or not (phnum or shnum):
        return None
    end = ehsize
    if shnum:
        end = max(end, shoff + shnum * shentsize)
    if phnum:
        end = max(end, phoff + phnum * phentsize)
        table = hdr[phoff:phoff + phnum * phentsize] if phoff + phnum * phentsize <= len(hdr) else b""
        for i in range(phnum if table else 0):
            p = table[i * phentsize:(i + 1) * phentsize]
            if hdr[4] == 1:
                _t, off, _va, _pa, filesz = struct.unpack_from(e + "IIIII", p)
            else:
                _t, _fl2, off, _va, _pa, filesz = struct.unpack_from(e + "IIQQQQ", p)
            end = max(end, off + filesz)
    return end if min_len <= end <= avail else None


def embedded_elves(f: BinaryIO, size: int, scan_max: int, limit: int = 64,
                   min_len: int = ELF_MIN) -> list[tuple[int, int]]:
    """[(offset, length)] of the ELF programs inside the blob (not one at offset 0), non-overlapping."""
    out: list[tuple[int, int]] = []
    pos, window, cursor = 0, 16 << 20, 1
    scan = min(size, scan_max)
    while pos < scan and len(out) < limit:
        f.seek(pos)
        buf = f.read(min(window + 3, scan - pos + 3))
        i = buf.find(b"\x7fELF", max(0, cursor - pos))
        while i != -1 and i < window and len(out) < limit:
            at = pos + i
            if at >= cursor:
                f.seek(at)
                hdr = f.read(64)
                if len(hdr) >= 52:
                    e = "<" if hdr[5:6] == b"\x01" else ">"
                    phoff, phsz = ((struct.unpack_from(e + "I", hdr, 28)[0], 32 * 64) if hdr[4:5] == b"\x01" else
                                   (struct.unpack_from(e + "Q", hdr, 32)[0], 56 * 64))
                    if phoff < 1 << 20:
                        f.seek(at)
                        hdr = f.read(phoff + phsz)
                    n = _elf_extent(hdr, size - at, min_len)
                    if n:
                        out.append((at, n))
                        cursor = at + n
            i = buf.find(b"\x7fELF", i + 1)
        pos += window
    return out


XOR_SAMPLE = 8 << 20
XOR_PERIODS = (4, 8, 16, 32, 64)
XOR_MIN_REPEATS = 32
XOR_MIN_ENTROPY = 7.0  # bits per byte over the sample: an obfuscated firmware body is mostly compressed data


XOR_EXT_PERIODS = (1, 2, 4, 8, 16, 32, 64, 128, 256)
PAD_RUN = 4  # blocks in a row that mark padding
CRIB_MAX_PERIOD = 6


def xor_keys(sample: bytes, periods: tuple[int, ...] = XOR_PERIODS, min_entropy: float = XOR_MIN_ENTROPY,
             min_repeats: int = XOR_MIN_REPEATS, *, dedupe: bool = True) -> list[bytes]:
    """Key candidates (aligned to file offset 0) for a body XORed with a repeating key, most likely first: for each
    period, the most frequent aligned block that is not plain padding, and that block XOR 0xFF (for padding of
    0xFF bytes in the plain data). The defaults are the strict form the engine uses on a whole blob (a body that
    is mostly compressed data); the caller of the extended form (``xor_candidates``) validates every key."""
    from .entropy import byte_entropy

    out: list[bytes] = []
    if byte_entropy(sample) < min_entropy:
        return out  # plain data (code, tables): repeated blocks there are the data's own
    for n in periods:
        if n == 1:
            blocks = Counter({bytes([v]): c for v, c in Counter(sample).items()})
        else:
            blocks = Counter([sample[i:i + n] for i in range(0, len(sample) - n + 1, n)])
        if max(blocks.values(), default=0) < min_repeats:
            continue  # no block repeats often enough to be a key (the usual case in compressed data)
        for block, count in blocks.most_common(4):
            if count < min_repeats:
                break
            if len(set(block)) == 1 and block[0] in (0, 0xFF):
                continue  # plain zero or 0xFF padding: not obfuscated
            if dedupe and any(block == k[:n] * (n // len(k)) for k in out if n % len(k) == 0):
                continue  # a shorter key already found repeats into this block
            for k in (block, bytes(b ^ 0xFF for b in block)):
                if k not in out:
                    out.append(k)
            break
    return out


def xor_bytes(data: bytes, key: bytes, start: int) -> bytes:
    """``data`` (which begins at file offset ``start``) XOR the repeating ``key`` aligned to offset 0."""
    n = len(key)
    rot = key[start % n:] + key[:start % n]
    reps = rot * (len(data) // n + 1)
    return (int.from_bytes(data, "big") ^ int.from_bytes(reps[:len(data)], "big")).to_bytes(len(data), "big") \
        if data else b""


class XorReader(io.RawIOBase):
    """A readable stream of ``f`` XOR the repeating ``key`` (aligned to offset 0)."""

    def __init__(self, f: BinaryIO, key: bytes):
        self.f = f
        self.key = key
        self.pos = 0
        f.seek(0)

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:  # type: ignore[override]
        data = self.f.read(min(len(b), 1 << 20))
        if not data:
            return 0
        out = xor_bytes(data, self.key, self.pos)
        b[:len(out)] = out
        self.pos += len(out)
        return len(out)


def pad_keys(sample: bytes, periods: tuple[int, ...] = XOR_EXT_PERIODS) -> list[bytes]:
    """Keys for each period given away by padding: zero (or 0xFF) padding XORed with a repeating key is the key
    itself. A stretch where the sample equals itself shifted by the period (at least ``PAD_RUN`` blocks long) holds
    the key at its own alignment; the two longest stretches give at most two candidates, each also XOR 0xFF.
    Done with whole-buffer integer XOR and one regular-expression pass per period, so compressed data (no
    stretches) costs a few milliseconds."""
    import re

    out: list[bytes] = []
    for n in periods:
        if len(sample) < (PAD_RUN + 1) * n:
            continue
        shifted = (int.from_bytes(sample[:-n], "big") ^ int.from_bytes(sample[n:], "big")).to_bytes(len(sample) - n, "big")
        runs = sorted(((m.end() - m.start(), m.start()) for m in re.finditer(b"\0{%d,}" % ((PAD_RUN - 1) * n), shifted)),
                      reverse=True)
        blocks: list[bytes] = []
        for _ln, i in runs[:16]:
            s = i + (-i % n)  # the first block at the key's alignment (offset 0 mod n)
            block = sample[s:s + n]
            if len(block) == n and block not in blocks and not (len(set(block)) == 1 and block[0] in (0, 0xFF)):
                blocks.append(block)
            if len(blocks) == 2:
                break
        for block in blocks:
            for k in (block, bytes(b ^ 0xFF for b in block)):
                if k not in out:
                    out.append(k)
    return out


def xor_candidates(sample: bytes, cribs: list[bytes]) -> list[bytes]:
    """More keys than ``xor_keys``, for the salvage step that checks each one against a validated format.

    - a known-plaintext key: the file starts with one of ``cribs`` (the magics of formats that begin at offset 0)
      XORed with a key of up to ``CRIB_MAX_PERIOD`` bytes: the key is what the first bytes need, and the rest of the
      magic must agree with its repetition (so a magic two bytes longer than the key tests it);
    - a padding key (``pad_keys``): periods up to 256, no entropy floor (an image that is mostly zeros has a low one).
    """
    out: list[bytes] = []
    for p in range(1, CRIB_MAX_PERIOD + 1):
        for magic in cribs:
            if len(magic) < p + 2 or len(sample) < len(magic):
                continue
            if sample[p] ^ sample[0] ^ magic[0] != magic[p]:  # the first repetition check, before a key is built
                continue
            key = bytes(sample[j] ^ magic[j] for j in range(p))
            if any(key) and key not in out and all(sample[j] ^ key[j % p] == magic[j] for j in range(p, len(magic))):
                out.append(key)
    for key in pad_keys(sample):
        if key not in out:
            out.append(key)
    return out
