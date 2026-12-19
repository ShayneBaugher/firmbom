"""Helpers for xz filter chains that list a filter liblzma lacks before others (round 15).

``xz --delta=dist=N --arm64 --lzma2`` writes the chain [Delta, ARM64, LZMA2]. Decoding runs it from the end: LZMA2, then ARM64,
then Delta. liblzma's raw decoder cannot be given the ARM64 filter, so ``cod_xz`` decodes the LZMA2 part (and the filters after
the own one) with liblzma and applies the filters listed *before* the own one itself, with this module.

Layout: the xz file format specification, section 5.3.1 (Delta: https://tukaani.org/xz/xz-file-format.txt): the property byte
holds distance - 1; each output byte is the input byte plus the output byte ``distance`` positions earlier, modulo 256.
No handler of its own.
"""

from __future__ import annotations

from itertools import accumulate

HANDLERS: list = []

DELTA_ID = 0x03


class DeltaDecoder:
    """Streaming Delta decoder (the decoding direction). Output is as long as the input."""

    def __init__(self, dist: int):
        if not 1 <= dist <= 256:
            raise ValueError("delta distance")
        self.dist = dist
        self.last = [0] * dist  # last output byte of each lane
        self.pos = 0

    def run(self, data: bytes, final: bool = False) -> bytes:
        d = self.dist
        n = len(data)
        if not n:
            return b""
        out = bytearray(n)
        o = self.pos % d
        for lane in range(d):
            start = (lane - o) % d
            seg = data[start::d]
            if not seg:
                continue
            acc = accumulate(seg, initial=self.last[lane])
            next(acc)
            res = bytes(a & 0xFF for a in acc)
            out[start::d] = res
            self.last[lane] = res[-1]
        self.pos += n
        return bytes(out)


def post_filter(fid: int, props: bytes) -> DeltaDecoder:
    """The decoder for a filter listed before the one liblzma lacks; only Delta is run here."""
    if fid != DELTA_ID or len(props) != 1:
        raise ValueError("filter before ARM64/RISC-V other than Delta")
    return DeltaDecoder(props[0] + 1)
