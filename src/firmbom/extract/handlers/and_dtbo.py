"""Android device tree table images: ``dtbo.img`` (device tree overlays) and ``dtb.img`` (device trees).

A "DT table" is a big-endian header (magic 0xd7b7ab1e), a table of entries and the flattened device trees they point
to. Each device tree is emitted as ``dtbo_NN.dtb``; the entry's id, revision, flags/custom words and the tree's
``model`` and ``compatible`` strings are recorded.

Layout: AOSP ``system/libufdt/utils/src/mkdtboimg.py`` and ``dt_table.h`` documentation
(https://source.android.com/docs/core/architecture/dto/partitions), versions 0 and 1. Checked against the images
of real LineageOS releases and against ``mkdtboimg.py dump``.
"""

from __future__ import annotations

import struct
from typing import Any

from ..base import Handler, NotThisFormat, read_at
from .boot import parse_fdt
from .partitions import copy_region

DT_MAGIC = 0xD7B7AB1E
HEADER = 32
MAX_ENTRIES = 4096
MAX_FDT = 16 << 20


def _header(raw: bytes) -> dict[str, int] | None:
    if len(raw) < HEADER or struct.unpack_from(">I", raw, 0)[0] != DT_MAGIC:
        return None
    total, hsize, esize, count, eoff, page, version = struct.unpack_from(">7I", raw, 4)
    if version not in (0, 1) or hsize < HEADER or hsize > 4096 or esize < 20 or esize > 256:
        return None
    if not 1 <= count <= MAX_ENTRIES or eoff < hsize or eoff + count * esize > total or total < HEADER:
        return None
    if page and (page & (page - 1) or page > 1 << 20):
        return None
    return {"total": total, "header_size": hsize, "entry_size": esize, "count": count, "entries_offset": eoff,
            "page_size": page, "version": version}


def _fdt_strings(blob: bytes) -> dict[str, str]:
    try:
        root = parse_fdt(blob)
    except NotThisFormat:
        return {}
    out = {}
    for key in ("model", "compatible"):
        v = root.props.get(key)
        if v:
            out[key] = " ".join(s for s in v.decode("utf-8", "replace").split("\x00") if s)
    return out


class DtTable(Handler):
    name = "dt-table"
    fmt = "dt-table"
    magics = [(0, struct.pack(">I", DT_MAGIC))]
    priority = 60

    def probe(self, f, offset, size):
        h = _header(read_at(f, offset, HEADER))
        if h is None or offset + h["total"] > size:
            return None
        first = read_at(f, offset + h["entries_offset"], 8)
        if len(first) < 8:
            return None
        dt_size, dt_off = struct.unpack(">II", first)
        if dt_size == 0 or dt_off + dt_size > h["total"] or read_at(f, offset + dt_off, 4) != b"\xd0\x0d\xfe\xed":
            return None
        return self.match(offset, h["total"], entries=h["count"])

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            h = _header(read_at(f, offset, HEADER))
            if h is None:
                raise NotThisFormat("bad DT table header")
            end = offset + h["total"]
            tbl = read_at(f, offset + h["entries_offset"], h["count"] * h["entry_size"])
            entries: list[dict[str, Any]] = []
            for i in range(h["count"]):
                ctx.check()
                e = tbl[i * h["entry_size"]:(i + 1) * h["entry_size"]]
                if len(e) < h["entry_size"]:
                    ctx.warn("DT table entries are cut short")
                    break
                dt_size, dt_off, dt_id, rev = struct.unpack_from(">4I", e, 0)
                words = struct.unpack_from(f">{(len(e) - 16) // 4}I", e, 16)
                info: dict[str, Any] = {"index": i, "id": f"{dt_id:#x}", "rev": f"{rev:#x}", "size": dt_size}
                info["flags" if h["version"] else "custom"] = [f"{w:#x}" for w in words[:4]]
                if dt_size == 0 or dt_off < h["entries_offset"] or dt_off + dt_size > h["total"]:
                    ctx.warn(f"DT table entry {i} lies outside the table")
                    entries.append(info)
                    continue
                if dt_size <= MAX_FDT:
                    info.update(_fdt_strings(read_at(f, offset + dt_off, dt_size)))
                copy_region(ctx, f, offset + dt_off, dt_size, f"dtbo_{i:02d}.dtb", end,
                            meta={"dt_id": info["id"], "dt_rev": info["rev"]})
                entries.append(info)
            ctx.meta["dt_table"] = {"version": h["version"], "page_size": h["page_size"], "entries": entries}
            ctx.consumed = h["total"]


HANDLERS = [DtTable]
