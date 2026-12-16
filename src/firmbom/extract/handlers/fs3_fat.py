"""FAT12/16/32 damage handling used by ``fs_b.Fat``.

* Backup boot sector (FAT32 only). A FAT32 volume keeps a copy of its boot sector at the sector named by the BPB field
  at offset 50 (6 by default). When sector 0 does not validate (zeroed or damaged fields, signature kept or lost) but
  that copy does, the volume is read with the copy's geometry and a warning says so. Layout: Microsoft "FAT: General
  Overview of On-Disk Format" (the FAT32 BPB, BPB_BkBootSec).
* Second FAT copy. Volumes keep ``BPB_NumFATs`` copies of the allocation table. The first copy is used unless it fails
  a sanity check (entry 0 must carry the media byte in its low byte, entry 1 must look like an end-of-chain mark, the
  first cluster entries must not be wild); then the first later copy that passes is used instead, with a warning.

Not covered: volumes older than DOS 4 whose boot sector has no ``FAT`` file system string (no magic to find them by),
and a FAT whose every copy is damaged (the first copy is used and a warning is raised; chains stop at the first
out-of-range value, as before).
"""

from __future__ import annotations

import struct
from typing import Any, BinaryIO, Callable


def _entry(fat: bytes, kind: str, n: int) -> int | None:
    if kind == "FAT12":
        off = n + (n >> 1)
        if off + 2 > len(fat):
            return None
        v = fat[off] | (fat[off + 1] << 8)
        return (v >> 4) if n & 1 else (v & 0xFFF)
    if kind == "FAT16":
        return struct.unpack_from("<H", fat, 2 * n)[0] if 2 * n + 2 <= len(fat) else None
    return struct.unpack_from("<I", fat, 4 * n)[0] & 0x0FFFFFFF if 4 * n + 4 <= len(fat) else None


def fat_looks_sane(fat: bytes, kind: str, media: int, clusters: int) -> bool:
    e0, e1 = _entry(fat, kind, 0), _entry(fat, kind, 1)
    if e0 is None or e1 is None or e0 & 0xFF != media:
        return False
    eoc = {"FAT12": 0xFF8, "FAT16": 0xFFF8, "FAT32": 0x0FFFFFF8}[kind]
    if e1 < eoc - 8 and e1 != 0:  # entry 1 is an end-of-chain or clean-shutdown mark
        return False
    limit = clusters + 2
    bad = {"FAT12": 0xFF7, "FAT16": 0xFFF7, "FAT32": 0x0FFFFFF7}[kind]
    for n in range(2, min(limit, 66)):
        v = _entry(fat, kind, n)
        if v is None:
            break
        if v >= 2 and v < eoc and v != bad and v >= limit:
            return False
    return True


def pick_fat(f: BinaryIO, base: int, end: int, bpb: dict[str, Any], media: int) -> tuple[bytes, str | None]:
    """The allocation table to use and, when it is not the first copy or none passes, a warning text."""
    size = min(bpb["fat_size"] * bpb["bps"], 64 << 20)
    first: bytes | None = None
    for i in range(bpb["nfats"]):
        off = base + (bpb["reserved"] + i * bpb["fat_size"]) * bpb["bps"]
        f.seek(off)
        data = f.read(max(0, min(size, end - off)))
        if first is None:
            first = data
        if fat_looks_sane(data, bpb["kind"], media, bpb["clusters"]):
            if i == 0:
                return data, None
            return data, f"fat: allocation table copy 1 is damaged; copy {i + 1} is used"
    return first or b"", "fat: no allocation table copy passes its sanity check; the first copy is used as it is"


def boot_bpb(f: BinaryIO, base: int, parse: Callable[[bytes], dict[str, Any] | None]) -> tuple[dict | None, str | None]:
    """The BPB of the volume at ``base``: sector 0, or for FAT32 the backup boot sector. (bpb, warning)."""
    f.seek(base)
    sec0 = f.read(512)
    bpb = parse(sec0)
    if bpb is not None:
        return bpb, None
    if len(sec0) < 512 or sec0[82:87] != b"FAT32":
        return None, None
    # sector 0 names FAT32, but its fields do not validate: try the copy named by its own field, then sector 6
    for sector in dict.fromkeys([struct.unpack_from("<H", sec0, 50)[0], 6]):
        if not 1 <= sector <= 64:
            continue
        f.seek(base + sector * 512)
        bpb = parse(f.read(512))
        if bpb is not None and bpb["kind"] == "FAT32":
            return bpb, f"fat: boot sector damaged; the backup boot sector at sector {sector} is used"
    return None, None
