"""LZJB decoder (Jeff Bonwick's LZJB, used by ZFS and by Solaris/illumos boot code and some embedded firmware;
reference: ``lzjb.c`` in OpenZFS, https://github.com/openzfs/zfs/blob/master/module/zfs/lzjb.c).

Groups of eight items led by a flag byte (least significant bit first). A clear flag is one literal byte; a set flag
is two bytes ``mmoooooo oooooooo``: match length ``mm + 3`` and a 10-bit distance. The stream carries no length:
ZFS passes the exact output size, so ``out_size`` (when known) ends the decode and may cut the last match; without it
the decode runs to the end of the input.
"""

from __future__ import annotations

from . import CodecError, OutputLimit, copy_match

MATCH_MIN = 3
OFFSET_MASK = (1 << 10) - 1


def decompress(data: bytes, max_out: int, out_size: int | None = None) -> bytes:
    if out_size is not None and out_size > max_out:
        raise OutputLimit(f"output of {out_size} bytes would pass {max_out}")
    limit = max_out if out_size is None else out_size
    n = len(data)
    out = bytearray()
    ip = 0
    flags = 0
    mask = 0x80
    while (len(out) < out_size) if out_size is not None else (ip < n):
        mask <<= 1
        if mask == 0x100:
            mask = 1
            if ip >= n:
                raise CodecError("lzjb: input ends inside a group")
            flags = data[ip]
            ip += 1
            if out_size is None and ip >= n:
                break
        if flags & mask:
            if ip + 2 > n:
                raise CodecError("lzjb: truncated match")
            length = (data[ip] >> 2) + MATCH_MIN
            dist = ((data[ip] << 8) | data[ip + 1]) & OFFSET_MASK
            ip += 2
            if dist == 0:
                raise CodecError("lzjb: zero match distance")
            if out_size is not None:
                length = min(length, out_size - len(out))
            copy_match(out, dist, length, limit)
        else:
            if ip >= n:
                raise CodecError("lzjb: input ends inside a group")
            if len(out) + 1 > limit:
                raise OutputLimit(f"output would pass {limit} bytes")
            out.append(data[ip])
            ip += 1
    return bytes(out)
