"""FastLZ block decoder, levels 1 and 2 (Ariya Hidayat's FastLZ, https://github.com/ariya/FastLZ).

The level is the top three bits of the first byte of a block (0 = level 1, 1 = level 2). Level 1: control byte
``ctrl``; below 32 a literal run of ``ctrl + 1`` bytes follows; otherwise ``ctrl >> 5`` is the match length - 2 (7 means
an extra length byte follows) and ``(ctrl & 31) << 8`` plus the next byte is the distance - 1; a match is at least 3 bytes.
Level 2 extends the length with a run of 255-valued bytes and, when the low distance byte is 255 and the high bits
are 31, adds a two-byte far distance (the offset is relative to 8191). A block has no header, size or checksum.
"""

from __future__ import annotations

from . import CodecError, OutputLimit, copy_match

MAX_L2_DISTANCE = 8191


def decompress(data: bytes, max_out: int, level: int | None = None) -> bytes:
    """Decode one block. ``level`` is taken from the first byte when not given."""
    n = len(data)
    if n < 2:
        raise CodecError("fastlz: block too short")
    lvl = (data[0] >> 5) + 1 if level is None else level
    if lvl not in (1, 2):
        raise CodecError(f"fastlz: unknown level {lvl}")
    out = bytearray()
    ip = 1
    ctrl = data[0] & 31
    while True:
        if ctrl >= 32:
            length = (ctrl >> 5) - 1
            ofs = (ctrl & 31) << 8
            if length == 6:
                if lvl == 1:
                    if ip > n - 2:
                        raise CodecError("fastlz: truncated length")
                    length += data[ip]
                    ip += 1
                else:
                    while True:
                        if ip > n - 2:
                            raise CodecError("fastlz: truncated length")
                        code = data[ip]
                        ip += 1
                        length += code
                        if code != 255:
                            break
            if ip >= n:
                raise CodecError("fastlz: truncated distance")
            code = data[ip]
            ip += 1
            dist = ofs + code + 1
            length += 3
            if lvl == 2 and code == 255 and ofs == (31 << 8):
                if ip + 2 > n:
                    raise CodecError("fastlz: truncated far distance")
                far = (data[ip] << 8) + data[ip + 1]
                ip += 2
                dist = far + MAX_L2_DISTANCE + 1
            copy_match(out, dist, length, max_out)
        else:
            run = ctrl + 1
            if len(out) + run > max_out:
                raise OutputLimit(f"output would pass {max_out} bytes")
            if ip + run > n:
                raise CodecError("fastlz: literal run past the end of the block")
            out += data[ip:ip + run]
            ip += run
        # level 1 stops when fewer than two bytes remain, level 2 when none do (the reference's two bounds)
        if (lvl == 1 and ip > n - 2) or (lvl == 2 and ip >= n):
            break
        ctrl = data[ip]
        ip += 1
    return bytes(out)
