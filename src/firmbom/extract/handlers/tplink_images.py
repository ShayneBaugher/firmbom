"""TP-Link safeloader firmware (the unencrypted layout used by Archer, CPE, RE and Deco models).

The image carries a text partition table, one line per partition, at file offset 0x1014 (the header of the first
partition, at base 0x1000, holds it):

    fwup-ptn <name> base 0x<offset> size 0x<length>\\t\\r\\n

Each partition has a 0x1014-byte header at its ``base`` and ``size`` bytes of data at ``base + 0x1014``. This was
derived from the public images, not taken from a published specification: on C6 v2, C7 v5, C90 v6, A7 v5, RE580D v1,
CPE510 v3 and Deco M4 v4 the file-system partition's squashfs (its bytes_used is size - 1) starts at base + 0x1014,
the os-image partition holds a uImage or ELF, and the table itself sits in the header of the partition at base 0x1000.
Each partition is emitted as ``<name>.bin`` (data truncated to the image end); ``file-system`` and ``os-image`` are
then identified by the filesystem and kernel handlers. Images whose table is not at 0x1014 (the record-style
``fw-type:Cloud`` images) are not matched here.
"""

from __future__ import annotations

import re

from ..base import Handler, NotThisFormat, read_at

TABLE_OFF = 0x1014
PART_SHIFT = 0x1014  # partition data starts this many bytes past the base the table gives
TABLE_MAGIC = b"fwup-ptn "
TABLE_SPAN = 0x1000  # the text table fits well inside this
MAX_PARTS = 32
REQUIRED = {"file-system", "os-image"}
ENTRY = re.compile(rb"fwup-ptn ([A-Za-z0-9_.-]{1,32}) base 0x([0-9a-fA-F]{1,8}) size 0x([0-9a-fA-F]{1,8})")


def _entries(blob: bytes) -> list[tuple[str, int, int]]:
    out: list[tuple[str, int, int]] = []
    for m in ENTRY.finditer(blob):
        if len(out) >= MAX_PARTS:
            break
        out.append((m.group(1).decode("ascii"), int(m.group(2), 16), int(m.group(3), 16)))
    return out


class SafeLoader(Handler):
    name = "tplink-safeloader"
    magics = [(TABLE_OFF, TABLE_MAGIC)]
    is_filesystem = False
    priority = 60

    def probe(self, f, offset, size):
        avail = size - offset
        if avail <= TABLE_OFF:
            return None
        blob = read_at(f, offset + TABLE_OFF, TABLE_SPAN)
        ents = _entries(blob)
        names = {n for n, _b, _s in ents}
        if not REQUIRED <= names:
            return None
        end = 0
        for _n, base, sz in ents:
            start = base + PART_SHIFT
            if sz == 0 or start >= avail:
                continue
            end = max(end, min(start + sz, avail))
        if end <= 0:
            return None
        return self.match(offset, end, partitions=len(ents))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            blob = read_at(f, offset + TABLE_OFF, TABLE_SPAN)
            ents = _entries(blob)
            if not REQUIRED <= {n for n, _b, _s in ents}:
                raise NotThisFormat("no safeloader partition table")
            avail = (length if length is not None else (1 << 62))
            seen: set[str] = set()
            meta = {}
            for name, base, sz in ents:
                if name in seen:
                    continue
                seen.add(name)
                start = base + PART_SHIFT
                if sz == 0 or start >= avail:
                    continue
                stop = min(start + sz, avail)
                if stop < start + sz:
                    ctx.warn(f"tp-link partition {name} runs past the image end; truncated")
                meta[name] = {"base": base, "size": sz}
                f.seek(offset + start)
                ctx.add_file(f"{name}.bin", f, length=stop - start, meta={"partition": name})
            if meta:
                ctx.meta.update({"safeloader_partitions": meta})


HANDLERS = [SafeLoader]
