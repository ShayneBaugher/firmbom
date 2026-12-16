"""Formats with no magic (``zero_probe`` handlers: the v7 tar), behind an unknown header.

The engine identifies such a format at offset 0 by letting its probe check a checksum. Behind a vendor header it never gets
the chance: carving needs a magic. This step offers the probe the offsets a header could end on inside a region nothing
explained: every 16 bytes up to 4 KiB, every 512 bytes up to 64 KiB (a tar header block starts on a block boundary of the
file it was written to). Only the handler's own validation accepts a start (a tar header: checksum, printable name,
octal fields).

Bounds: 1024 probes per call, 16 regions. A cap that is hit is recorded.
"""

from __future__ import annotations

from typing import Any

from ..base import LimitExceeded, Match
from . import startonly

BLOCK = 512
STARTS = tuple(sorted(set(range(16, 4097, 16)) | set(range(512, (64 << 10) + 1, 512))))
MAX_PROBES = 1024


def find(engine: Any, path: Any, size: int, matches: list[Match], start: int = 0) -> list[Match]:
    hs = [h for h in engine._handlers if getattr(h, "zero_probe", False)]
    if not hs:
        return []
    found: list[Match] = []
    probes = 0
    max_probes = MAX_PROBES * len(hs)  # the cap bounds the offsets tried, whatever number of handlers share them
    regions = startonly.regions_of(matches, size, start)
    with open(path, "rb") as f:
        for lo, hi in regions[:startonly.MAX_REGIONS]:
            valid: list[Match] = []
            for s in ((0,) if lo > 0 else ()) + STARTS:
                off = lo + s
                if off + BLOCK > hi:
                    break
                for h in sorted(hs, key=lambda h: -h.priority):
                    if probes >= max_probes:
                        engine.tree.stats.limits_hit.append(f"{path.name}: magicless-format search capped ({probes} probes)")
                        found.extend(startonly._select(valid, hi))
                        return found
                    probes += 1
                    try:
                        m = engine._probe(h, f, off, hi)
                    except LimitExceeded:
                        found.extend(startonly._select(valid, hi))
                        return found
                    if m is not None and m.offset == off:
                        m.info["salvage"] = {"method": "zero_probe", "region_offset": lo, "header_bytes": s}
                        valid.append(m)
                        break
                if valid:
                    break  # the first start that validates: the region is one archive
            found.extend(startonly._select(valid, hi))
    return found
