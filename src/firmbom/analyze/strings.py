"""ASCII and UTF-16LE string extraction over a file region. Pure Python, chunked, never raises.

Region = [offset, offset + length) clamped to the file. ASCII strings are runs of printable
bytes (0x20-0x7e and tab); UTF-16LE strings are runs of printable ASCII code points encoded as
``c 00`` pairs. Runs are found with compiled regexes over 8 MB chunks. A run that crosses a
chunk boundary is carried into the next chunk, so it is reported once and complete (up to the
per-string cap). Each string is capped at 1024 characters; the total is capped at 2,000,000.
"""

from __future__ import annotations

import os
import re

CHUNK = 8 << 20
MAX_CHARS = 1024
MAX_STRINGS = 2_000_000
MAX_CARRY = 1 << 16  # bytes of an unfinished run carried across chunks before splitting it

_ASCII_OK = frozenset(list(range(0x20, 0x7F)) + [0x09])
_WIDE_OK = _ASCII_OK | {0x00}


def extract_strings(path, offset: int = 0, length: int | None = None, min_len: int = 4) -> list[tuple[int, str]]:
    """(file_offset, text) for ASCII and UTF-16LE strings in the region, sorted by offset."""
    try:
        size = os.path.getsize(path)
    except OSError:
        return []
    start = max(0, int(offset or 0))
    end = size if length is None else min(size, start + max(0, int(length)))
    if start >= end:
        return []
    min_len = max(1, int(min_len or 1))
    ascii_pat = re.compile(rb"[\x20-\x7e\t]{%d,}" % min_len)
    wide_pat = re.compile(rb"(?:[\x20-\x7e\t]\x00){%d,}" % min_len)

    results: list[tuple[int, str]] = []
    with open(path, "rb") as f:
        for pat, wide in ((ascii_pat, False), (wide_pat, True)):
            budget = MAX_STRINGS - len(results)
            if budget <= 0:
                break
            results.extend(_scan(f, start, end, pat, wide, budget))
    results.sort(key=lambda t: t[0])
    return results[:MAX_STRINGS]


def _scan(f, start: int, end: int, pat: re.Pattern, wide: bool, budget: int) -> list[tuple[int, str]]:
    allowed = _WIDE_OK if wide else _ASCII_OK
    cap_bytes = MAX_CHARS * 2 if wide else MAX_CHARS
    out: list[tuple[int, str]] = []
    carry = b""
    data_off = start  # absolute file offset of data[0]
    pos = start
    while True:
        chunk = b""
        if pos < end:
            f.seek(pos)
            chunk = f.read(min(CHUNK, end - pos))
            pos += len(chunk)
        last = pos >= end or not chunk
        data = carry + chunk
        if not data:
            break

        keep = len(data)
        if not last:
            # Do not emit anything that may continue into the next chunk: back up over the
            # trailing run of allowed bytes (its start is a safe cut point).
            limit = max(0, len(data) - MAX_CARRY)
            k = len(data)
            while k > limit and data[k - 1] in allowed:
                k -= 1
            if k == limit and limit > 0 and data[k - 1] in allowed:
                k = len(data)  # run longer than MAX_CARRY: split it instead of carrying forever
            keep = k

        for m in pat.finditer(data):
            s = m.start()
            if s >= keep or len(out) >= budget:
                break
            raw = data[s:m.end()][:cap_bytes]
            if wide:
                raw = raw[: len(raw) // 2 * 2]
                text = raw.decode("utf-16-le", "replace")
            else:
                text = raw.decode("latin-1")
            out.append((data_off + s, text))

        if last or len(out) >= budget:
            break
        carry = data[keep:]
        data_off += keep
    return out
