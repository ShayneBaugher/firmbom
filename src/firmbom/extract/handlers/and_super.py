"""Android dynamic partitions: the "logical partition" (LP) metadata of a ``super`` image, every metadata slot.

A full super image is 4096 reserved bytes, the geometry (and its backup copy, 4096 bytes each), ``slots`` metadata
copies of ``metadata_max_size`` bytes each and their backups, then the partition data the extents point at. The
metadata names the partitions (with attributes), the groups (with maximum sizes), the block devices and, per
partition, a list of extents (linear ranges of the block device, or zero fill). A metadata-only file
(``super_empty.img``, as written by ``lpmake --metadata-only``) holds just the geometry at offset 0 and one metadata
copy at offset 4096.

What this reads beyond the single-slot reader it supersedes:
  * every slot's metadata. A/B devices keep the partition set of each slot (``system_a`` in slot 0, ``system_b`` in
    slot 1, with different extents after an update): extents that differ from slot 0 are emitted as
    ``<name>.slot<N>.img``; identical ones are not repeated,
  * metadata-only images are named and listed (the partitions, groups and block devices the device will get), no
    data is invented,
  * partition attributes (read-only, slot-suffixed, updated, disabled), the header flags (virtual A/B, overlays),
    the group of each partition by name, and a damaged primary copy falls back to the backup copy.

Layout: AOSP ``system/core/fs_mgr/liblp/include/liblp/metadata_format.h`` (https://android.googlesource.com/platform/
system/core/), metadata versions 10.0 to 10.2. Checked against the ``super_empty.img`` files of real LineageOS
releases (written by ``lpmake``): the bytes of those files are reproduced exactly from their parsed contents.
"""

from __future__ import annotations

import hashlib
import struct
from typing import Any, BinaryIO, Iterator

from ..base import CHUNK, Handler, NotThisFormat, read_at
from .partitions import GenReader, budget, file_end, region_pieces, safe_name

GEOMETRY_MAGIC = 0x616C4467
HEADER_MAGIC = 0x414C5030
RESERVED = 4096
GEOMETRY_SIZE = 4096
SECTOR = 512
ATTRS = ((1, "readonly"), (2, "slot_suffixed"), (4, "updated"), (8, "disabled"))
HEADER_FLAGS = ((1, "virtual_ab_device"), (2, "overlays_active"))
MAX_PARTITIONS = 4096
MAX_EXTENTS = 1 << 20


def _name(b: bytes) -> str:
    return b.split(b"\x00", 1)[0].decode("utf-8", "replace")


def geometry_at(f: BinaryIO, at: int) -> dict[str, int] | None:
    raw = read_at(f, at, 52)
    if len(raw) < 52 or struct.unpack_from("<I", raw, 0)[0] != GEOMETRY_MAGIC:
        return None
    gsize = struct.unpack_from("<I", raw, 4)[0]
    if not 52 <= gsize <= GEOMETRY_SIZE:
        return None
    full = read_at(f, at, gsize)
    if len(full) < gsize or hashlib.sha256(full[:8] + b"\x00" * 32 + full[40:gsize]).digest() != full[8:40]:
        return None
    mmax, nslots, lbs = struct.unpack_from("<III", full, 40)
    if not 128 <= mmax <= (1 << 24) or mmax % SECTOR or not 1 <= nslots <= 8 or lbs == 0 or lbs % SECTOR:
        return None
    return {"metadata_max_size": mmax, "slots": nslots, "logical_block_size": lbs}


def _table(tables: bytes, desc: tuple[int, int, int], struct_size: int, cap: int) -> list[bytes]:
    off, n, esz = desc
    if n > cap or (n and esz < struct_size) or off + n * esz > len(tables):
        raise NotThisFormat("LP table descriptor out of range")
    return [tables[off + i * esz: off + i * esz + struct_size] for i in range(n)]


def metadata_at(f: BinaryIO, base: int, max_size: int) -> dict[str, Any] | None:
    """One metadata copy at ``base``, or None when it fails its magic, size or either checksum."""
    hdr = read_at(f, base, 128)
    if len(hdr) < 128 or struct.unpack_from("<I", hdr, 0)[0] != HEADER_MAGIC:
        return None
    major, minor, hsize = struct.unpack_from("<HHI", hdr, 4)
    if major != 10 or minor > 2 or not 128 <= hsize <= max_size:
        return None
    full = read_at(f, base, hsize)
    if len(full) < hsize or hashlib.sha256(full[:12] + b"\x00" * 32 + full[44:]).digest() != full[12:44]:
        return None
    tsize = struct.unpack_from("<I", full, 44)[0]
    if hsize + tsize > max_size:
        return None
    tables = read_at(f, base + hsize, tsize)
    if len(tables) < tsize or hashlib.sha256(tables).digest() != full[48:80]:
        return None
    flags = struct.unpack_from("<I", full, 128)[0] if hsize >= 132 else 0
    try:
        descs = [struct.unpack_from("<III", full, o) for o in (80, 92, 104, 116)]
        parts = [struct.unpack("<36sIIII", e) for e in _table(tables, descs[0], 52, MAX_PARTITIONS)]
        extents = [struct.unpack("<QIQI", e) for e in _table(tables, descs[1], 24, MAX_EXTENTS)]
        groups = [struct.unpack("<36sIQ", e) for e in _table(tables, descs[2], 48, MAX_PARTITIONS)]
        devices = [struct.unpack("<QIIQ36sI", e) for e in _table(tables, descs[3], 64, 256)]
    except (NotThisFormat, struct.error):
        return None
    group_names = [_name(g[0]) for g in groups]
    return {
        "version": f"{major}.{minor}", "flags": [n for bit, n in HEADER_FLAGS if flags & bit],
        "partitions": [{"name": _name(n), "attributes": a, "first": fe, "num": ne,
                        "group": group_names[g] if g < len(group_names) else f"#{g}"} for n, a, fe, ne, g in parts],
        "extents": extents,
        "groups": [{"name": _name(n), "flags": fl, "max_size": mx} for n, fl, mx in groups],
        "devices": [{"name": _name(n), "first_sector": fs, "size": sz, "alignment": al,
                     "alignment_offset": ao, "flags": fl} for fs, al, ao, sz, n, fl in devices],
    }


def read_super(f: BinaryIO, offset: int) -> dict[str, Any] | None:
    """Geometry plus every readable metadata slot of the image at ``offset``; None when it is not one."""
    meta_only = False
    geo = geometry_at(f, offset + RESERVED) or geometry_at(f, offset + RESERVED + GEOMETRY_SIZE)
    if geo is None:
        geo = geometry_at(f, offset)
        meta_only = geo is not None
        if geo is None:
            return None
    mmax, nslots = geo["metadata_max_size"], geo["slots"]
    first = offset + RESERVED if meta_only else offset + RESERVED + 2 * GEOMETRY_SIZE
    slots: list[dict[str, Any] | None] = []
    for i in range(1 if meta_only else nslots):
        md = None
        for copy, base in (("primary", first + i * mmax), ("backup", first + (nslots + i) * mmax)):
            if meta_only and copy == "backup":
                break
            md = metadata_at(f, base, mmax)
            if md is not None:
                md["copy"] = copy
                break
        slots.append(md)
    if not any(slots):
        return None
    return {"geometry": geo, "slots": slots, "metadata_only": meta_only}


def _attrs(v: int) -> list[str]:
    return [n for bit, n in ATTRS if v & bit]


def _segments(md: dict[str, Any], p: dict[str, Any]) -> tuple[list[tuple[str, int, int]], str | None]:
    """The (kind, start, bytes) pieces of a partition, or the reason it cannot be read from this image."""
    segs: list[tuple[str, int, int]] = []
    if p["first"] + p["num"] > len(md["extents"]):
        return segs, "it references missing extents"
    for ns, ttype, tdata, tsrc in md["extents"][p["first"]:p["first"] + p["num"]]:
        n = ns * SECTOR
        if ttype == 1:
            segs.append(("zero", 0, n))
        elif ttype == 0 and tsrc == 0:
            segs.append(("data", tdata * SECTOR, n))
        elif ttype == 0:
            devs = md["devices"]
            dev = devs[tsrc]["name"] if tsrc < len(devs) and devs[tsrc]["name"] else f"#{tsrc}"
            return segs, f"is on block device {dev!r} (retrofit), not in this super"
        else:
            return segs, f"uses an unsupported extent type {ttype}"
    return segs, None


def _pieces(f: BinaryIO, base: int, segs: list[tuple[str, int, int]]) -> Iterator[bytes]:
    for kind, start, n in segs:
        if kind == "zero":
            left = n
            while left > 0:
                k = min(CHUNK, left)
                yield bytes(k)
                left -= k
        else:
            yield from region_pieces(f, base + start, n)


class AndroidSuper(Handler):
    name = "android-lp"
    fmt = "android-super"
    magics = [(RESERVED, struct.pack("<I", GEOMETRY_MAGIC)), (0, struct.pack("<I", GEOMETRY_MAGIC))]
    carvable = False
    priority = 70  # above the older android-super reader, which this one supersedes

    def probe(self, f, offset, size):
        sup = read_super(f, offset)
        return None if sup is None else self.match(offset, None, metadata_only=sup["metadata_only"])

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = file_end(f, offset, length)
            sup = read_super(f, offset)
            if sup is None:
                raise NotThisFormat("no valid LP geometry and metadata")
            geo = sup["geometry"]
            slots = sup["slots"]
            info: dict[str, Any] = {"version": next(s["version"] for s in slots if s), **geo,
                                    "metadata_only": sup["metadata_only"], "slots_valid": [bool(s) for s in slots]}
            md0 = next(s for s in slots if s)
            info["flags"] = md0["flags"]
            info["groups"] = md0["groups"]
            info["block_devices"] = md0["devices"]
            listed: list[dict[str, Any]] = []
            done: list[dict[str, Any]] = []
            seen: dict[str, tuple] = {}
            emitted: set[str] = set()
            closed: list[dict[str, Any]] = []
            for si, md in enumerate(slots):
                if md is None:
                    ctx.warn(f"LP metadata slot {si} is damaged in both copies" if si else
                             "LP primary metadata is damaged in both copies")
                    continue
                if md["copy"] != "primary":
                    info.setdefault("backup_slots", []).append(si)
                    ctx.meta["metadata_copy"] = "backup"
                    ctx.warn(f"LP slot {si}: primary metadata is damaged; read from the backup copy")
                for idx, p in enumerate(md["partitions"], 1):
                    ctx.check()
                    key = tuple(md["extents"][p["first"]:p["first"] + p["num"]]) if p["first"] + p["num"] <= len(
                        md["extents"]) else ("bad", p["first"], p["num"])
                    if p["name"] in seen and seen[p["name"]] == key:
                        continue  # the same extents in another slot: the same partition image
                    size = sum(e[0] for e in key if len(e) == 4) * SECTOR if key and key[0] != "bad" else 0
                    row = {"name": p["name"], "slot": si, "group": p["group"], "attributes": _attrs(p["attributes"]),
                           "bytes": size}
                    listed.append(row)
                    if not p["name"] or p["num"] == 0:
                        seen.setdefault(p["name"], key)
                        continue
                    seen[p["name"]] = key
                    segs, why = _segments(md, p)
                    total = sum(n for _k, _s, n in segs)
                    if why is None and sup["metadata_only"]:
                        why = "the image holds metadata only"
                    if why is None:
                        for kind, start, n in segs:
                            if kind == "data" and offset + start + n > end:
                                why = "its data lies past the end of this image (truncated)"
                                break
                    if why is not None:
                        closed.append({"name": p["name"], "slot": si, "reason": why})
                        if not sup["metadata_only"]:
                            ctx.warn(f"LP partition {p['name']!r} {why}")
                        continue
                    if total > budget(ctx):
                        ctx.warn(f"LP partition {p['name']!r}: {total} bytes exceed the output budget")
                        continue
                    label = safe_name(p["name"], f"partition{idx}")
                    fname = f"{label}.slot{si}.img" if p["name"] in emitted else f"{label}.img"
                    emitted.add(p["name"])
                    ctx.add_file(fname, GenReader(_pieces(f, offset, segs)), meta={"lp_partition": p["name"], "slot": si})
                    done.append({"name": p["name"], "slot": si, "bytes": total, "group": p["group"]})
            if sup["metadata_only"]:
                ctx.add_other("lp-metadata", "android-lp-metadata-only")
            info["listed"] = listed
            if closed:
                info["closed"] = closed
            ctx.meta["lp"] = info
            ctx.meta["partitions"] = done
            ctx.meta["groups"] = md0["groups"]
            ctx.meta["block_devices"] = md0["devices"]


HANDLERS = [AndroidSuper]
