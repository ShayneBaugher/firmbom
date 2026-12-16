"""Branch and byte-order filters the standard library's liblzma cannot run, written for the decoding direction.

* ARM64 (xz 5.4 ``--arm64``, 7-Zip 23 ARM64 filter): BL and ADRP instructions hold absolute targets in the packed data;
  decoding subtracts the instruction's own address again. Layout from the xz file-format specification
  (https://tukaani.org/xz/xz-file-format.txt, "Filter ID 0x0A") and checked against ``xz --arm64`` output.
* Swap2 / Swap4 (7-Zip): byte order reversal of every 2 or 4 bytes.

Each filter is an object with ``run(data, final)`` taking pieces in order and returning the converted bytes for as much of
the input as it can settle; the bytes it keeps back (an incomplete instruction) come out with the next piece or at
``final``. No handler of its own.
"""

from __future__ import annotations

import struct

HANDLERS: list = []


class Arm64:
    def __init__(self, start: int = 0):
        self.pos = start  # stream offset of the first byte not yet returned
        self.keep = b""

    def run(self, data: bytes, final: bool = False) -> bytes:
        buf = self.keep + data
        n = len(buf) & ~3
        words = list(struct.unpack_from(f"<{n // 4}I", buf, 0))
        base = self.pos
        for k, instr in enumerate(words):
            if instr >> 26 == 0x25:  # BL
                words[k] = 0x94000000 | ((instr - ((base + 4 * k) >> 2)) & 0x03FFFFFF)
            elif instr & 0x9F000000 == 0x90000000:  # ADRP
                src = ((instr >> 29) & 3) | ((instr >> 3) & 0x001FFFFC)
                if (src + 0x00020000) & 0x001C0000:
                    continue
                dest = (src - ((base + 4 * k) >> 12)) & 0xFFFFFFFF
                words[k] = ((instr & 0x9000001F) | ((dest & 3) << 29) | ((dest & 0x0003FFFC) << 3)
                            | ((0 - (dest & 0x00020000)) & 0x00E00000))
        out = struct.pack(f"<{n // 4}I", *words)
        self.pos += n
        self.keep = buf[n:]
        if final and self.keep:
            out += self.keep
            self.pos += len(self.keep)
            self.keep = b""
        return out


class Swap:
    def __init__(self, width: int):
        self.width = width
        self.keep = b""

    def run(self, data: bytes, final: bool = False) -> bytes:
        buf = self.keep + data
        n = len(buf) - len(buf) % self.width
        out = bytearray(buf[:n])
        for k in range(self.width):
            out[k:n:self.width] = buf[self.width - 1 - k:n:self.width]
        self.keep = buf[n:]
        if final:
            tail, self.keep = self.keep, b""
            return bytes(out) + tail
        return bytes(out)
