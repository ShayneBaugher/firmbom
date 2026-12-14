"""Inno Setup's x86 call-instruction filter ("CallInstructionOptimized" files).

Inno Setup rewrites the 32-bit operand of every x86 CALL (E8) and JMP (E9) in the executables it stores, from a
relative displacement to an absolute address, because that compresses better. Extraction has to undo it per file,
starting from the file's first byte:

* before 5.2.0 (data stamp version): every E8/E9 is followed by a 4-byte operand, which has ``index + 5`` (the
  address of the next instruction) subtracted, 32-bit, little-endian; the 4 bytes are not scanned again;
* from 5.2.0: operands are only touched when the top byte is 0x00 or 0xFF, only 24 bits are converted
  (``(index + 5) & 0xFFFFFF`` subtracted), instructions that would cross a 64 KiB block boundary of the file are left
  alone, and from 5.3.9 the top byte is also inverted when bit 23 of the restored displacement is set.
"""

from __future__ import annotations

import re

_E8E9 = re.compile(rb"[\xe8\xe9]")
BLOCK = 0x10000
CALL_OPTIMIZED_BIT = 1 << 4  # ``CallInstructionOptimized`` in the data entry's option flags (stamp versions 5.1.0+)


def decode_before_5200(data: bytes) -> bytes:
    buf = bytearray(data)
    n = len(buf)
    i = 0
    search = _E8E9.search
    while i < n:
        m = search(buf, i)
        if m is None:
            break
        i = m.start()
        addr = (-(i + 5)) & 0xFFFFFFFF
        k = 0
        while k < 4 and i + 1 + k < n:
            addr = (addr + buf[i + 1 + k]) & 0xFFFFFFFF
            buf[i + 1 + k] = addr & 0xFF
            addr >>= 8
            k += 1
        i += 1 + k
    return bytes(buf)


def decode_5200(data: bytes, flip_high_byte: bool) -> bytes:
    buf = bytearray(data)
    n = len(buf)
    i = 0
    search = _E8E9.search
    while i < n:
        m = search(buf, i)
        if m is None:
            break
        i = m.start()
        if BLOCK - (i % BLOCK) < 5:  # the instruction spans two blocks: left alone
            i += 1
            continue
        if i + 4 >= n:  # the operand is cut off by the end of the file
            break
        if buf[i + 4] in (0x00, 0xFF):
            addr = (i + 5) & 0xFFFFFF
            rel = (buf[i + 1] | (buf[i + 2] << 8) | (buf[i + 3] << 16)) - addr
            rel &= 0xFFFFFFFF
            buf[i + 1:i + 4] = (rel & 0xFFFFFF).to_bytes(3, "little")
            if flip_high_byte and rel & 0x800000:
                buf[i + 4] ^= 0xFF
        i += 5
    return bytes(buf)


def parse_version(text: str) -> tuple[int, int, int]:
    nums = [int(x) for x in re.findall(r"\d+", text)[:3]]
    return tuple(nums + [0] * (3 - len(nums)))  # type: ignore[return-value]


def decode_calls(data: bytes, version: tuple[int, int, int]) -> bytes:
    """Undo the filter for a file of an installer whose data stamp is ``version``."""
    if version < (5, 2, 0):
        return decode_before_5200(data)
    return decode_5200(data, version >= (5, 3, 9))
