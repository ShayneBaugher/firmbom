"""Runs of one repeated byte in a carve window: the magic search does not need to look inside them."""

from __future__ import annotations

RUN_BLOCK = 4096  # the carve scan skips blocks of one repeated byte that sit inside a longer run (zero-filled free space)
RUN_MARGIN = 64  # bytes kept on each side of a skipped run (longer than any carvable magic, whose offset is 0..32)


def scan_spans(buf: bytes, uniform_magic: bool = False) -> list[tuple[int, int]]:
    """The byte ranges of ``buf`` a magic search has to look at. A block of 4 KiB made of one repeated byte whose
    neighbours are made of the same byte cannot hold a magic (a magic is never one repeated byte), nor can the bytes of
    a magic that begins in it and ends in the next block lie wholly inside the run: so those blocks are left out, and
    ``RUN_MARGIN`` bytes are kept at each end of a run. Every span the search sees is searched exactly as before; a
    buffer with no long run is one span. ``find(magic, lo, hi)`` finds the same hits as ``find(magic)`` would in them."""
    n = len(buf)
    if uniform_magic or n < 3 * RUN_BLOCK:
        return [(0, n)]
    nb = (n + RUN_BLOCK - 1) // RUN_BLOCK
    val: list[int] = []
    for k in range(nb):
        blk = buf[k * RUN_BLOCK:(k + 1) * RUN_BLOCK]
        val.append(blk[0] if len(blk) == RUN_BLOCK and blk.count(blk[:1]) == RUN_BLOCK else -1)
    skip = [val[k] >= 0 and (k == 0 or val[k - 1] == val[k]) and (k == nb - 1 or val[k + 1] == val[k])
            for k in range(nb)]
    if not any(skip):
        return [(0, n)]
    spans: list[tuple[int, int]] = []
    k = 0
    while k < nb:
        if skip[k]:
            k += 1
            continue
        j = k
        while j < nb and not skip[j]:
            j += 1
        lo = max(0, k * RUN_BLOCK - RUN_MARGIN) if k else 0
        hi = min(n, j * RUN_BLOCK + RUN_MARGIN) if j < nb else n
        if spans and lo <= spans[-1][1]:
            spans[-1] = (spans[-1][0], max(hi, spans[-1][1]))
        else:
            spans.append((lo, hi))
        k = j
    return spans
