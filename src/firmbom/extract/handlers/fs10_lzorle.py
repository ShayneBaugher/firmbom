"""LZO1X with the Linux "RLE" extension (``lzo-rle``): a pure-Python decoder.

``lzo-rle`` is the LZO1X-1 stream the kernel writes for zram, zswap, f2fs compression (``compress_algorithm=lzo-rle``), btrfs and
pstore. It is ordinary LZO1X plus one token: a stream that starts with ``0x11, <version>`` (version 1) may contain an M4
instruction ``t = 0x18..0x1F`` whose two following bytes are ``0xFC..0xFF, 0xFF``; it means a run of zero bytes of length
``((t & 7) | (third byte << 3)) + 4`` (4 to 2051), then the usual 0-3 trailing literals. The stream format is described in the
kernel's ``Documentation/staging/lzo.rst`` and its decoder ``lib/lzo/lzo1x_decompress_safe.c`` (read to learn the instruction
set; this decoder is written from that description). Nothing here is a hook: ``fs10_lzorle.decompress`` is a library function
for readers whose codec table reports ``lzo-rle`` runs as unsupported (``f2fs.py``).

The instruction set (``t`` = first byte, ``state`` = literals still owed by the last match, 4 after a long literal run):

* ``t < 16``: with ``state == 0`` a literal run of ``t + 3`` bytes (``t == 0`` extends by 255 per zero byte + 15 + a byte);
  with ``state`` 1..3 a 2-byte match of distance ``1 + (t >> 2) + 4 * next``; with ``state == 4`` a 3-byte match of distance
  ``2049 + (t >> 2) + 4 * next``; the low two bits of ``t`` are the number of literals that follow;
* ``t >= 64``: M2 match of length ``(t >> 5) + 1`` at distance ``1 + ((t >> 2) & 7) + 8 * next``;
* ``32 <= t < 64``: M3 match of length ``(t & 31) + 2`` (0 extends), distance ``1 + (u16 >> 2)``;
* ``16 <= t < 32``: M4 match of length ``(t & 7) + 2`` (0 extends) at distance ``0x4000 + ((t & 8) << 11) + (u16 >> 2)``; a
  zero distance with ``t & 8 == 0`` and length 3 ends the stream; the RLE token above is carved out of this range.
"""

from __future__ import annotations


class LzoError(ValueError):
    pass


def decompress(data: bytes, max_out: int) -> bytes:
    """The whole LZO1X(-RLE) stream ``data`` (end marker required, input fully consumed) as at most ``max_out`` bytes."""
    n = len(data)
    if n < 3:
        raise LzoError("stream too short")
    out = bytearray()
    ip = 0
    version = 0
    if n >= 5 and data[0] == 17:
        version = data[1]
        ip = 2

    def need(k: int) -> None:
        if ip + k > n:
            raise LzoError("input overrun")

    def count_zeros() -> int:
        nonlocal ip
        start = ip
        while True:
            need(1)
            if data[ip]:
                break
            ip += 1
        return ip - start

    def literals(k: int) -> None:
        nonlocal ip
        need(k)
        if len(out) + k > max_out:
            raise LzoError("output overrun")
        out.extend(data[ip: ip + k])
        ip += k

    def copy(dist: int, length: int) -> None:
        if dist < 1 or dist > len(out):
            raise LzoError("look-behind overrun")
        if len(out) + length > max_out:
            raise LzoError("output overrun")
        src = len(out) - dist
        if dist >= length:
            out.extend(out[src: src + length])
        else:
            for i in range(length):
                out.append(out[src + i])

    state = 0
    need(1)
    first = data[ip]
    if first > 17:
        ip += 1
        t = first - 17
        literals(t)
        state = t if t < 4 else 4
    while True:
        need(1)
        t = data[ip]
        ip += 1
        if t < 16:
            if state == 0:
                if t == 0:
                    z = count_zeros()
                    need(1)
                    t += 255 * z + 15 + data[ip]
                    ip += 1
                literals(t + 3)
                state = 4
                continue
            need(1)
            nxt = t & 3
            if state != 4:
                dist = 1 + (t >> 2) + (data[ip] << 2)
                length = 2
            else:
                dist = 2049 + (t >> 2) + (data[ip] << 2)
                length = 3
            ip += 1
        elif t >= 64:
            need(1)
            nxt = t & 3
            dist = 1 + ((t >> 2) & 7) + (data[ip] << 3)
            ip += 1
            length = (t >> 5) + 1
        elif t >= 32:
            length = (t & 31) + 2
            if length == 2:
                z = count_zeros()
                need(1)
                length += 255 * z + 31 + data[ip]
                ip += 1
            need(2)
            v = data[ip] | data[ip + 1] << 8
            ip += 2
            dist = 1 + (v >> 2)
            nxt = v & 3
        else:
            need(2)
            v = data[ip] | data[ip + 1] << 8
            if (v & 0xFFFC) == 0xFFFC and (t & 0xF8) == 0x18 and version:
                need(3)
                run = ((t & 7) | data[ip + 2] << 3) + 4
                if len(out) + run > max_out:
                    raise LzoError("output overrun")
                out.extend(bytes(run))
                ip += 3
                nxt = v & 3
                length = 0
                dist = 0
            else:
                length = (t & 7) + 2
                if length == 2:
                    z = count_zeros()
                    need(1)
                    length += 255 * z + 7 + data[ip]
                    ip += 1
                    need(2)
                    v = data[ip] | data[ip + 1] << 8
                ip += 2
                nxt = v & 3
                dist = (t & 8) << 11 | (v >> 2)
                if dist == 0:
                    if length != 3:
                        raise LzoError("bad end marker")
                    if ip != n:
                        raise LzoError("input not consumed" if ip < n else "input overrun")
                    return bytes(out)
                dist += 0x4000
        if length:
            copy(dist, length)
        state = nxt
        if nxt:
            literals(nxt)
