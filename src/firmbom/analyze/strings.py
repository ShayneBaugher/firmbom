"""ASCII and UTF-16LE string extraction over a file region. Pure Python, chunked, never raises.

Region = [offset, offset + length) clamped to the file. ASCII strings are runs of printable
bytes (0x20-0x7e and tab); UTF-16LE strings are runs of printable ASCII code points encoded as
``c 00`` pairs. Runs are found with compiled regexes over 8 MB chunks. A run that crosses a
chunk boundary is carried into the next chunk, so it is reported once and complete. A run longer
than 1024 characters is reported as overlapping 1024-character pieces; the total is capped at
2,000,000.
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
    ascii_pat, wide_pat = _patterns(min_len)

    results: list[tuple[int, str]] = []
    with open(path, "rb") as f:
        for pat, wide in ((ascii_pat, False), (wide_pat, True)):
            budget = MAX_STRINGS - len(results)
            if budget <= 0:
                break
            results.extend(_scan(f, start, end, pat, wide, budget))
    results.sort(key=lambda t: t[0])
    return results[:MAX_STRINGS]


def _patterns(min_len: int) -> tuple[re.Pattern, re.Pattern]:
    """The run patterns. ``X{n,}`` and ``(?:X){n,}`` are written as n copies of X followed by ``X*`` (the same
    language and the same greedy leftmost spans; the engine runs the plain sequence about three times faster than
    the counted repeat of a two-byte group, which is most of the cost of a scan of an executable)."""
    if min_len > 16:
        return (re.compile(rb"[\x20-\x7e\t]{%d,}" % min_len), re.compile(rb"(?:[\x20-\x7e\t]\x00){%d,}" % min_len))
    one, two = rb"[\x20-\x7e\t]", rb"[\x20-\x7e\t]\x00"
    return (re.compile(one * min_len + one + b"*"), re.compile(two * min_len + b"(?:" + two + b")*"))


def _decode_ascii(raw: bytes) -> str:
    return raw.decode("latin-1")


def _decode_wide(raw: bytes) -> str:
    return raw[: len(raw) // 2 * 2].decode("utf-16-le", "replace")


def _pieces(s: int, e: int, cap: int, wide: bool) -> list[int]:
    """Start offsets of the pieces a run is reported as: the run itself when it fits the cap; otherwise
    cap-long pieces overlapping by a quarter (so text crossing a cut is whole in one of them), the last one
    ending where the run ends. Go keeps its string constants as one run of megabytes; every piece of it is
    scanned, and none is shorter than the cap (a short tail would read as a string of its own)."""
    if e - s <= cap:
        return [s]
    step = cap - cap // 4
    if wide:
        step -= step % 2
    starts = list(range(s, e - cap, step))
    last = e - cap
    if wide:
        last -= (last - s) % 2
    starts.append(last)
    return starts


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

        decode = _decode_wide if wide else _decode_ascii
        for m in pat.finditer(data):
            s, e = m.span()
            if s >= keep or len(out) >= budget:
                break
            if e - s <= cap_bytes:  # (the common case: the run is the string; no pieces to cut)
                out.append((data_off + s, decode(m.group())))
                continue
            for ps in _pieces(s, e, cap_bytes, wide):
                raw = data[ps:min(ps + cap_bytes, e)]
                if wide:
                    raw = raw[: len(raw) // 2 * 2]
                    text = raw.decode("utf-16-le", "replace")
                else:
                    text = raw.decode("latin-1")
                out.append((data_off + ps, text))
                if len(out) >= budget:
                    break

        if last or len(out) >= budget:
            break
        carry = data[keep:]
        data_off += keep
    return out
