"""Microsoft ``COMPRESS.EXE`` / ``EXPAND.EXE`` SZDD streams (the ``.ex_``, ``.dl_`` files of DOS and Windows installers).

Written from the layout described in the libmspack documentation and the ``mscompress`` source
(https://www.cabextract.org.uk/libmspack/, https://github.com/stsp/mscompress, format notes by Matthew Hunter):
after the 14-byte header (``SZDD``, 88 F0 27 33, mode ``A``, the dropped last character of the file name, the 32-bit
little-endian original size) comes an LZSS stream. The window is 4096 bytes, pre-filled with spaces, and writing starts
at offset 4080. A control byte holds eight flags, least significant bit first: 1 is a literal byte, 0 a match of two bytes
``b0 b1`` meaning window position ``b0 | (b1 & 0xF0) << 4`` and length ``(b1 & 15) + 3``. Match positions are absolute
window positions, not distances.

The stream has no checksum and no end marker; the caller accepts the output when the stated size is reached and every input
byte is used.
"""

from __future__ import annotations

from . import CodecError, OutputLimit

WINDOW = 4096
START = WINDOW - 16


def decompress(data: bytes, out_size: int, max_out: int | None = None, progress=None) -> tuple[bytes, int]:
    """Decode until ``out_size`` bytes exist; returns (output, input bytes used)."""
    if max_out is not None and out_size > max_out:
        raise OutputLimit(f"output would pass {max_out} bytes")
    win = bytearray(b" " * WINDOW)
    wpos = START
    out = bytearray()
    i, n = 0, len(data)
    nxt = 1 << 16
    while len(out) < out_size:
        if progress is not None and len(out) >= nxt:
            progress()
            nxt = len(out) + (1 << 16)
        if i >= n:
            raise CodecError("SZDD stream cut short")
        ctrl = data[i]
        i += 1
        for bit in range(8):
            if len(out) >= out_size:
                break
            if ctrl >> bit & 1:
                if i >= n:
                    raise CodecError("SZDD stream cut short")
                b = data[i]
                i += 1
                out.append(b)
                win[wpos] = b
                wpos = (wpos + 1) & (WINDOW - 1)
                continue
            if i + 2 > n:
                raise CodecError("SZDD stream cut short")
            b0, b1 = data[i], data[i + 1]
            i += 2
            pos = b0 | (b1 & 0xF0) << 4
            length = (b1 & 15) + 3
            if pos + length <= WINDOW and wpos + length <= WINDOW and (pos + length <= wpos or wpos + length <= pos):
                chunk = win[pos:pos + length]  # disjoint ranges: one slice copy instead of a byte loop
                out += chunk
                win[wpos:wpos + length] = chunk
                wpos = (wpos + length) & (WINDOW - 1)
                length = 0
            for k in range(length):
                b = win[(pos + k) & (WINDOW - 1)]
                out.append(b)
                win[wpos] = b
                wpos = (wpos + 1) & (WINDOW - 1)
            if len(out) > out_size:
                raise CodecError("SZDD match runs past the stated size")
    return bytes(out), i
