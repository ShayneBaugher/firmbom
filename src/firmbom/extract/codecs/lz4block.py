"""LZ4 block decoder (the block format of https://github.com/lz4/lz4/blob/dev/doc/lz4_Block_format.md).

firmbom's LZ4 *frame* reader is in ``handlers/compression.py``; this is the bare block format that bootloaders and
flash images use (coreboot's CBFS, for one, stores raw blocks or the legacy frame). Each sequence is a token (high
nibble literal length, low nibble match length - 4, 15 = extended by following bytes that add up until one is below
255), the literals, a 16-bit little-endian distance and the extended match length. The last sequence has literals only.
"""

from __future__ import annotations

from . import CodecError, OutputLimit, copy_match


def decompress(data: bytes, max_out: int, out_size: int | None = None) -> bytes:
    n = len(data)
    out = bytearray()
    ip = 0
    while ip < n:
        token = data[ip]
        ip += 1
        lit = token >> 4
        if lit == 15:
            while True:
                if ip >= n:
                    raise CodecError("lz4: truncated literal length")
                b = data[ip]
                ip += 1
                lit += b
                if b != 255:
                    break
        if ip + lit > n:
            raise CodecError("lz4: literals past the end of the block")
        if len(out) + lit > max_out:
            raise OutputLimit(f"output would pass {max_out} bytes")
        out += data[ip:ip + lit]
        ip += lit
        if ip >= n:
            break
        if ip + 2 > n:
            raise CodecError("lz4: truncated distance")
        dist = data[ip] | (data[ip + 1] << 8)
        ip += 2
        mlen = token & 15
        if mlen == 15:
            while True:
                if ip >= n:
                    raise CodecError("lz4: truncated match length")
                b = data[ip]
                ip += 1
                mlen += b
                if b != 255:
                    break
        copy_match(out, dist, mlen + 4, max_out)
    if out_size is not None and len(out) != out_size:
        raise CodecError("lz4: output differs from the stated size")
    return bytes(out)
