"""Start-only formats behind an unknown header.

Some handlers are ``carvable = False``: their magic is too short, or their structure too weak, to be searched for in
unknown bytes (a 1-byte Intel HEX colon, an MBR's 0x55AA, a UDF anchor). Found only at offset 0 of a file, so an
unknown vendor header in front hides them. This step looks for their magics in the first part of a region that nothing
explained, at the offsets a header could end on, and accepts a hit only when the handler's own probe validates it.

Bounds: the window of header sizes (64 KiB), a candidate rule per magic length (short magics only at the common header
sizes, longer ones at multiples of 4), a probe cap per call, and a regions cap. A cap that is hit is recorded.
"""

from __future__ import annotations

from typing import Any

from ..base import LimitExceeded, Match
from ..registry import by_name

HEADER_WINDOW = 64 << 10  # a header up to this size may precede the format
SHORT_MAGIC = 4  # magics shorter than this are tried only where a header could end (COMMON_STARTS)
COMMON_STARTS = tuple(sorted({0} | {k << e for k in (1, 3) for e in range(4, 16)}))  # 0, 16, 32, 48, 64, 96, 128 ...
LONG_ALIGN = 4
MAX_HITS_PER_MAGIC = 2000
MAX_PROBES = 2048  # probes spent by one call (one file's regions)
MAX_REGIONS = 16
MIN_REGION = 512
BUF_CAP = 1 << 20


def index(engine: Any) -> list[tuple[bytes, int, Any]]:
    """The magics of the handlers that carving does not search for (cached on the engine)."""
    idx = getattr(engine, "_salvage_idx", None)
    if idx is None:
        idx = [(m, o, h) for (m, o, h) in engine._magic_index if not h.carvable]
        engine._salvage_idx = idx
    return idx


def candidates(buf: bytes, idx: list[tuple[bytes, int, Any]], allow_zero: bool) -> dict[int, list[Any]]:
    """{start offset within buf: handlers whose magic is there}, starts at most HEADER_WINDOW in."""
    cands: dict[int, list[Any]] = {}
    for magic, moff, h in idx:
        n = len(magic)
        if n < SHORT_MAGIC and len(set(magic)) == 1:
            continue  # a run of one byte value (00 00, FF FF) is padding, not a signature
        if n < SHORT_MAGIC:
            for s in COMMON_STARTS:
                if (s == 0 and not allow_zero) or s > HEADER_WINDOW:
                    continue
                if buf[s + moff:s + moff + n] == magic:
                    cands.setdefault(s, []).append(h)
            continue
        hits = 0
        i = buf.find(magic, moff)
        while i != -1 and hits < MAX_HITS_PER_MAGIC:
            s = i - moff
            if s > HEADER_WINDOW:
                break
            if s % LONG_ALIGN == 0 and (s > 0 or allow_zero) and h not in cands.get(s, ()):
                cands.setdefault(s, []).append(h)
            hits += 1
            i = buf.find(magic, i + 1)
    return cands


def regions_of(matches: list[Match], size: int, start: int) -> list[tuple[int, int]]:
    """The byte ranges from ``start`` that no match covers (unknown length: up to the next match)."""
    out: list[tuple[int, int]] = []
    cur = start
    ordered = sorted(matches, key=lambda m: m.offset)
    for i, m in enumerate(ordered):
        end = m.offset + m.length if m.length is not None else (ordered[i + 1].offset if i + 1 < len(ordered) else size)
        if m.offset > cur:
            out.append((cur, m.offset))
        cur = max(cur, min(end, size))
    if cur < size:
        out.append((cur, size))
    return [(lo, hi) for lo, hi in out if hi - lo >= MIN_REGION]


def find(engine: Any, path: Any, size: int, matches: list[Match], start: int = 0) -> list[Match]:
    """Validated start-only matches in the unexplained regions of the file (not overlapping ``matches``)."""
    idx = index(engine)
    if not idx:
        return []
    regions = regions_of(matches, size, start)
    found: list[Match] = []
    probes = 0
    maxmoff = min(BUF_CAP, max((o + len(m) for m, o, _ in idx), default=0))
    capped = len(regions) > MAX_REGIONS
    with open(path, "rb") as f:
        for lo, hi in regions[:MAX_REGIONS]:
            f.seek(lo)
            buf = f.read(min(hi - lo, HEADER_WINDOW + maxmoff))
            cands = candidates(buf, idx, allow_zero=lo > 0)
            valid: list[Match] = []
            try:
                for s in sorted(cands):
                    for h in sorted(cands[s], key=lambda h: -h.priority):
                        if probes >= MAX_PROBES:
                            capped = True
                            break
                        probes += 1
                        m = engine._probe(h, f, lo + s, hi)
                        if m is not None and m.offset == lo + s:
                            m.info["salvage"] = {"method": "start_only", "region_offset": lo, "header_bytes": s}
                            valid.append(m)
                            break
            except LimitExceeded as e:
                engine.tree.stats.limits_hit.append(f"{path.name}: start-only salvage stopped: {e}")
                found.extend(_select(valid, hi))
                return found
            found.extend(_select(valid, hi))
    if capped:
        engine.tree.stats.limits_hit.append(
            f"{path.name}: start-only salvage capped ({probes} probes, {len(regions)} regions)")
    return found


def _select(valid: list[Match], hi: int) -> list[Match]:
    """The validated matches of one region that do not overlap: the handler with the higher priority first (a UDF
    reader over its "unread" twin, which also accepts the volume from a wrong start), then the earlier start. A match
    of unknown length runs to the end of the region."""
    out: list[Match] = []
    for m in sorted(valid, key=lambda m: (-by_name(m.handler).priority, m.offset)):
        end = m.offset + m.length if m.length is not None else hi
        if all(end <= o.offset or o.offset + (o.length if o.length is not None else hi - o.offset) <= m.offset
               for o in out):
            out.append(m)
    return sorted(out, key=lambda m: m.offset)


def merge(chosen: list[Match], extra: list[Match], size: int) -> list[Match]:
    """``chosen`` and ``extra`` in offset order, first start wins on overlap; unknown lengths run to the next start."""
    out: list[Match] = []
    cursor = 0
    for m in sorted([*chosen, *extra], key=lambda m: m.offset):
        if m.offset < cursor:
            continue
        out.append(m)
        cursor = m.offset + (m.length if m.length is not None else 1)
    for i, m in enumerate(out):
        if m.length is None:
            m.info["region_end"] = out[i + 1].offset if i + 1 < len(out) else size
    return out
