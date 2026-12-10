"""Byte entropy of a region, for describing data no format recognises.

A region is described by the Shannon entropy (bits per byte, 0 to 8) of each fixed-size window, and the
summary is the lowest and the mean window value. A region whose every window is near 8 bits per byte has no
byte-level structure a compressor or a cipher would leave out; this module reports that as a measurement. It
does not say which of compressed and encrypted the data is, and the scan does not claim either.

Reads are bounded: at most ``limit`` bytes of the region are examined, sampled from its start.
"""

from __future__ import annotations

import collections
import math
from typing import BinaryIO

WINDOW = 64 << 10
LIMIT = 16 << 20


def byte_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = collections.Counter(data)  # counted at C speed; the result is the same as a per-byte loop
    n = len(data)
    return max(0.0, -sum(c / n * math.log2(c / n) for c in counts.values()))  # 0.0, not -0.0, for one repeated value


def window_summary(f: BinaryIO, offset: int, length: int, *, window: int = WINDOW, limit: int = LIMIT) -> dict:
    """``{"windows", "min", "mean", "max"}`` of the window entropies of ``length`` bytes at ``offset`` (examined up to
    ``limit`` bytes). ``windows`` is 0 for an empty region."""
    span = min(length, limit)
    vals: list[float] = []
    pos = 0
    while pos < span:
        f.seek(offset + pos)
        chunk = f.read(min(window, span - pos))
        if not chunk:
            break
        vals.append(byte_entropy(chunk))
        pos += len(chunk)
    if not vals:
        return {"windows": 0, "min": 0.0, "mean": 0.0, "max": 0.0}
    return {"windows": len(vals), "min": round(min(vals), 3), "mean": round(sum(vals) / len(vals), 3),
            "max": round(max(vals), 3)}
