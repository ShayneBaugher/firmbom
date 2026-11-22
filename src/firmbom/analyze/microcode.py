"""Intel CPU microcode update headers (Intel SDM vol. 3, "Microcode Update Facilities").

Header (48 bytes, little endian): header version 1, update revision, date (BCD 0xMMDDYYYY), processor
signature (CPUID), checksum, loader revision 1, processor flags, data size, total size (0 means 2048),
reserved. An update is accepted only when the dwords of the whole update sum to zero, so stray matches
in other data are rejected.
"""

from __future__ import annotations

import re
import struct

HEADER = 48
MAX_UPDATE = 1 << 20
_CANDIDATE = re.compile(rb"\x01\x00\x00\x00[\s\S]{16}\x01\x00\x00\x00", re.S)


def _bcd_date(v: int) -> str | None:
    month, day, year = (v >> 24) & 0xFF, (v >> 16) & 0xFF, v & 0xFFFF
    try:
        m, d, y = int(f"{month:x}"), int(f"{day:x}"), int(f"{year:x}")
    except ValueError:
        return None
    if not (1 <= m <= 12 and 1 <= d <= 31 and 1990 <= y <= 2099):
        return None
    return f"{y:04d}-{m:02d}-{d:02d}"


def parse_update(buf: bytes, off: int) -> dict | None:
    if off + HEADER > len(buf):
        return None
    hv, rev, date, sig, _ck, lv, pf, data_size, total = struct.unpack_from("<9I", buf, off)
    if hv != 1 or lv != 1:
        return None
    day = _bcd_date(date)
    if day is None or sig == 0 or (sig >> 28):
        return None
    if data_size == 0 and total == 0:
        data_size, total = 2000, 2048
    if total < HEADER + data_size or total > MAX_UPDATE or total % 4 or data_size % 4 or off + total > len(buf):
        return None
    if sum(struct.unpack_from(f"<{total // 4}I", buf, off)) & 0xFFFFFFFF:
        return None
    return {"offset": off, "cpuid": sig, "revision": rev, "date": day, "platform_flags": pf, "size": total}


def find_updates(buf: bytes, limit: int = 512) -> list[dict]:
    """Checksum-valid Intel microcode updates in a buffer (16-byte aligned, as loaders require)."""
    out: list[dict] = []
    pos = 0
    while len(out) < limit:
        m = _CANDIDATE.search(buf, pos)
        if not m:
            break
        off = m.start()
        u = parse_update(buf, off) if off % 16 == 0 else None
        if u:
            out.append(u)
            pos = off + u["size"]
        else:
            pos = off + 1
    return out
