"""Branch and byte-order filters the standard library's liblzma cannot run, written for the decoding direction.

* ARM64 (xz 5.4 ``--arm64``, 7-Zip 23 ARM64 filter): BL and ADRP instructions hold absolute targets in the packed data;
  decoding subtracts the instruction's own address again. Layout from the xz file-format specification
  (https://tukaani.org/xz/xz-file-format.txt, "Filter ID 0x0A") and checked against ``xz --arm64`` output.
* RISC-V (xz 5.6 ``--riscv``, 7-Zip 24.07): JAL calls and AUIPC + second-instruction pairs hold absolute targets in the
  packed data. Layout from the design notes in xz's ``src/liblzma/simple/riscv.c`` (0BSD), checked against libarchive's
  riscv samples (the content libarchive's own filter produces).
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


class Riscv:
    """RISC-V decoding direction. Eight bytes of lookahead are needed (an AUIPC and its partner); the instructions of a
    piece that could still be completed by the next one are kept back, as the Arm64 filter does."""

    M = 0xFFFFFFFF

    def __init__(self, start: int = 0):
        self.pos = start
        self.keep = b""

    def run(self, data: bytes, final: bool = False) -> bytes:
        buf = bytearray(self.keep + data)
        n = len(buf)
        M = self.M
        i = 0
        while i <= n - 8:
            b0 = buf[i]
            if b0 == 0xEF:  # JAL
                b1 = buf[i + 1]
                if b1 & 0x0D:  # only rd = x1 or x5
                    i += 2
                    continue
                b2, b3 = buf[i + 2], buf[i + 3]
                addr = (((b1 & 0xF0) << 13) | (b2 << 9) | (b3 << 1)) - ((self.pos + i) & M)
                addr &= M
                buf[i + 1] = (b1 & 0x0F) | ((addr >> 8) & 0xF0)
                buf[i + 2] = (((addr >> 16) & 0x0F) | ((addr >> 7) & 0x10) | ((addr << 4) & 0xE0)) & 0xFF
                buf[i + 3] = ((addr >> 4) & 0x7F) | ((addr >> 13) & 0x80)
                i += 4
            elif b0 & 0x7F == 0x17:  # AUIPC
                inst = b0 | buf[i + 1] << 8 | buf[i + 2] << 16 | buf[i + 3] << 24
                if inst & 0xE80:  # rd is not x0 or x2: a pair the encoder left in the original order
                    inst2 = struct.unpack_from("<I", buf, i + 4)[0]
                    if (((inst << 8) ^ ((inst2 - 3) & M)) & 0xF8003) != 0:
                        i += 6
                        continue
                    addr = ((inst & 0xFFFFF000) + (inst2 >> 20)) & M
                    inst = (0x17 | (2 << 7) | (inst2 << 12)) & M
                    inst2 = addr
                else:  # rd is x0 or x2: the encoder's packed form of a pair
                    rs1 = inst >> 27
                    if ((((inst - 0x3117) & M) << 18) & M) >= (rs1 & 0x1D):
                        i += 4
                        continue
                    addr = (struct.unpack_from(">I", buf, i + 4)[0] - ((self.pos + i) & M)) & M
                    inst2 = ((inst >> 12) | (addr << 20)) & M
                    inst = (0x17 | (rs1 << 7) | ((addr + 0x800) & 0xFFFFF000)) & M
                struct.pack_into("<II", buf, i, inst, inst2)
                i += 8
            else:
                i += 2
        if final:
            self.pos += n
            self.keep = b""
            return bytes(buf)
        self.pos += i
        self.keep = bytes(buf[i:])
        return bytes(buf[:i])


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
