"""Archives found from their end record, behind a header of any length.

A ZIP states where its central directory lies relative to the start of the archive, so the end-of-central-directory record
(and, for zip64, the locator and the zip64 record in front of it) gives the start of the archive: the position of the
directory minus its stated offset. Carving by the local-header magic cannot do this: a vendor header of a thousand bytes in
front of the archive leaves one match per member (``PK 03 04``), none of which has the central directory it needs, so the
archive is read as loose fragments or cut short (a zip64 archive, whose 32-bit offsets are 0xFFFFFFFF, never matched at all).

The record is read from the end of the blob. A start is accepted only when everything agrees:

- the end record, with its comment, ends the file (or only padding follows);
- zip64: the locator's offset of the zip64 record and the directory's size and offset in it give the same start;
- the central directory parses entry by entry to exactly its stated size, every entry has a plausible name length, and
  the first entries' local file headers (``PK 03 04``) are where the directory says, counted from that start.

The result is a match of the ``zip`` handler with a known length that replaces the matches carving found inside it.
Bounds: the last 128 KiB of the blob are searched, at most 4096 directory entries are checked, one archive per blob.
"""

from __future__ import annotations

import struct
from typing import Any

from ..base import Match, read_at
from ..registry import by_name

TAIL = 128 << 10
MAX_CHECK = 4096
MAX_CD = 64 << 20
MAX_RECORDS = 64
EOCD, LOC64, REC64, CDH, LFH = b"PK\x05\x06", b"PK\x06\x07", b"PK\x06\x06", b"PK\x01\x02", b"PK\x03\x04"


def _cd_ok(f, cd_pos: int, cd_size: int, start: int, entries: int | None) -> bool:
    """The central directory at ``cd_pos`` parses to exactly ``cd_size`` bytes and points at local headers behind ``start``."""
    if cd_size > MAX_CD or cd_pos < start:
        return False
    cd = read_at(f, cd_pos, cd_size)
    if len(cd) != cd_size:
        return False
    pos, n, checked = 0, 0, 0
    while pos + 46 <= len(cd):
        if cd[pos:pos + 4] != CDH:
            break
        nlen, xlen, clen = struct.unpack_from("<HHH", cd, pos + 28)
        lho = struct.unpack_from("<I", cd, pos + 42)[0]
        if nlen == 0 or pos + 46 + nlen + xlen + clen > len(cd):
            return False
        if lho != 0xFFFFFFFF and checked < 16 and read_at(f, start + lho, 4) != LFH:
            return False
        checked += lho != 0xFFFFFFFF
        pos += 46 + nlen + xlen + clen
        n += 1
        if n > MAX_CHECK and entries is None:
            break
    if entries is not None and n != entries and entries != 0xFFFF:
        return False
    return pos == len(cd) and n > 0


def find(engine: Any, path: Any, size: int, matches: list[Match], start: int = 0) -> list[Match]:
    """The ZIP whose end record is at the end of the blob, when its start lies behind offset 0 and carving did not
    already find exactly that archive."""
    if start != 0 or size < 64:
        return []
    with open(path, "rb") as f:
        base = max(0, size - TAIL)
        tail = read_at(f, base, size - base)
        i, got = len(tail), None
        for _ in range(MAX_RECORDS):  # earlier signatures are tried when a later one names nothing consistent
            i = tail.rfind(EOCD, 0, i)
            if i < 0:
                return []
            if i + 22 <= len(tail):
                got = _from_eocd(f, tail, base, i, size)
                if got is not None:
                    break
        if got is None:
            return []
        zstart, end, entries = got
        if zstart <= 0:
            return []  # at offset 0 the ordinary path reads it
        if any(m.handler == "zip" and m.offset == zstart and m.length == end - zstart for m in matches):
            return []
        m = by_name("zip").match(zstart, end - zstart, entries=entries)
        m.info["salvage"] = {"method": "end_record", "header_bytes": zstart}
        return [m]


def _from_eocd(f, tail: bytes, base: int, i: int, size: int):
    """(archive start, end of the end record, entries) when the record at tail[i:] names a consistent archive."""
    disk, cd_disk, n_disk, n_total, cd_size, cd_off, clen = struct.unpack_from("<HHHHIIH", tail, i + 4)
    at = base + i
    end = at + 22 + clen
    if end > size or disk or cd_disk or any(b not in (0, 255) for b in tail[end - base:]):
        return None
    zip64 = cd_off == 0xFFFFFFFF or cd_size == 0xFFFFFFFF or n_total == 0xFFFF
    if not zip64:
        cd_pos = at - cd_size
        zstart = cd_pos - cd_off
        if zstart < 0 or not _cd_ok(f, cd_pos, cd_size, zstart, n_total):
            return None
        return zstart, end, n_total
    loc = at - 20
    if loc < 0 or read_at(f, loc, 4) != LOC64:
        return None
    rec_off = struct.unpack_from("<Q", read_at(f, loc, 20), 8)[0]
    rec = loc - 56  # the zip64 record when it carries no extensible data (the usual case)
    r = read_at(f, rec, 56) if rec >= 0 else b""
    if len(r) < 56 or r[:4] != REC64:
        return None
    n64, cd_size, cd_off = struct.unpack_from("<QQQ", r, 32)
    if cd_size > MAX_CD or cd_size > rec or cd_off > rec:
        return None
    cd_pos = rec - cd_size
    zstart = cd_pos - cd_off
    if zstart < 0 or rec - rec_off != zstart or not _cd_ok(f, cd_pos, cd_size, zstart, n64):
        return None  # the locator and the directory must name the same start
    return zstart, end, n64
