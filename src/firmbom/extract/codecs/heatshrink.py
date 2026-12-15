"""heatshrink decoder (Scott Vokes' heatshrink, https://github.com/atomicobject/heatshrink).

The stream has no header, so the two build parameters are not stored: ``window_sz2`` (window of ``2**window_sz2`` bytes,
4 to 15) and ``lookahead_sz2`` (longest match ``2**lookahead_sz2``, 3 to ``window_sz2 - 1``). Bits are read most
significant first. A set tag bit is followed by a literal byte; a clear tag bit by ``window_sz2`` bits of distance - 1 and
``lookahead_sz2`` bits of length - 1. The reference decoder starts with a zeroed window, so a match may reach back
before the first byte and read zeros; ``strict`` rejects that (it is how a wrong parameter pair usually shows itself).
The reference ends when fewer bits remain than the next item needs (the encoder pads with zero bits).

Since the parameters are unknown to a reader of a raw stream, ``decompress_guess`` tries the common pairs and hands each
result to a caller-supplied check; it returns the first that the check accepts.
"""

from __future__ import annotations

from typing import Callable, Iterable

from . import CodecError, OutputLimit, copy_match

# (window_sz2, lookahead_sz2): the library default 8/4 first, then the pairs seen in firmware and tools
COMMON_PARAMS: tuple[tuple[int, int], ...] = ((8, 4), (10, 4), (11, 4), (12, 4), (8, 3), (9, 4), (10, 5), (11, 5),
                                              (12, 5), (13, 4), (14, 4), (15, 4), (7, 3), (7, 4), (6, 3), (6, 4),
                                              (9, 3), (9, 5), (10, 3), (11, 3), (12, 3), (13, 5), (14, 5), (15, 5),
                                              (8, 5), (8, 6), (5, 3), (4, 3))


def decompress(data: bytes, max_out: int, window_sz2: int = 8, lookahead_sz2: int = 4, strict: bool = False) -> bytes:
    if not 4 <= window_sz2 <= 15 or not 3 <= lookahead_sz2 < window_sz2:
        raise CodecError("heatshrink: parameters out of range")
    out = bytearray()
    total = len(data) * 8
    bit = 0
    wbits, lbits = window_sz2, lookahead_sz2

    def take(count: int) -> int:
        nonlocal bit
        v = 0
        end = bit + count
        for i in range(bit, end):
            v = (v << 1) | ((data[i >> 3] >> (7 - (i & 7))) & 1)
        bit = end
        return v

    while True:
        if total - bit < 1:
            break
        tag = take(1)
        if tag:
            if total - bit < 8:
                break
            if len(out) >= max_out:
                raise OutputLimit(f"output would pass {max_out} bytes")
            out.append(take(8))
            continue
        if total - bit < wbits + lbits:
            break
        dist = take(wbits) + 1
        length = take(lbits) + 1
        if dist > len(out):
            if strict:
                raise CodecError("heatshrink: match reaches before the start of the data")
            if len(out) + length > max_out:
                raise OutputLimit(f"output would pass {max_out} bytes")
            for _ in range(length):  # the reference's window starts as zeros
                src = len(out) - dist
                out.append(out[src] if src >= 0 else 0)
        else:
            copy_match(out, dist, length, max_out)
    return bytes(out)


def decompress_guess(data: bytes, max_out: int, accept: Callable[[bytes], bool],
                     params: Iterable[tuple[int, int]] = COMMON_PARAMS) -> tuple[bytes, tuple[int, int]]:
    """The first ``(output, (window_sz2, lookahead_sz2))`` for which ``accept(output)`` is true. Raises CodecError when none."""
    for w, la in params:
        try:
            out = decompress(data, max_out, w, la, strict=True)
        except CodecError:
            continue
        if out and accept(out):
            return out, (w, la)
    raise CodecError("heatshrink: no common parameter pair gives output the caller accepts")
