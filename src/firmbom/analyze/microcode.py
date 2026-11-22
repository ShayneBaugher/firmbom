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


AMD_MAGIC = 0x00414D44  # "DMA\0"


def _amd_date(v: int) -> str | None:
    """AMD patch data_code: BCD, either 0xYYYYMMDD or 0xMMDDYYYY."""
    h = f"{v:08x}"
    for y, m, d in ((h[:4], h[4:6], h[6:]), (h[4:], h[:2], h[2:4])):
        if (y + m + d).isdigit() and 1995 <= int(y) <= 2099 and 1 <= int(m) <= 12 and 1 <= int(d) <= 31:
            return f"{y}-{m}-{d}"
    return None


def parse_amd_container(buf: bytes, limit: int = 512) -> list[dict]:
    """Patches of a Linux AMD microcode container (amd-ucode/microcode_amd*.bin): magic, equivalence
    table (installed CPUID -> equivalence id), then type-1 patch sections. Containers may be concatenated."""
    out: list[dict] = []
    off = 0
    while off + 12 <= len(buf) and len(out) < limit:
        magic, typ, size = struct.unpack_from("<3I", buf, off)
        if magic != AMD_MAGIC or typ != 0 or size % 16 or off + 12 + size > len(buf):
            break
        equiv: dict[int, int] = {}
        for e in range(off + 12, off + 12 + size, 16):
            cpu, _mask, _cmp, eq, _r = struct.unpack_from("<3I2H", buf, e)
            if cpu:
                equiv.setdefault(eq, cpu)
        off += 12 + size
        while off + 8 <= len(buf) and len(out) < limit:
            typ, size = struct.unpack_from("<2I", buf, off)
            if typ != 1:
                break
            if size < 64 or off + 8 + size > len(buf):
                return out
            p = off + 8
            data_code, patch_id = struct.unpack_from("<2I", buf, p)
            rev_id = struct.unpack_from("<H", buf, p + 24)[0]
            out.append({"offset": p, "cpuid": equiv.get(rev_id), "equiv_id": rev_id, "revision": patch_id,
                        "date": _amd_date(data_code), "size": size})
            off = p + size
    return out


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
