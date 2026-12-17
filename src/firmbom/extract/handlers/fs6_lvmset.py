"""LVM2 volume groups spread over several physical-volume files.

``fs5_lvm`` opens the logical volumes that lie wholly on one physical volume. A logical volume that continues on another
physical volume (a linear volume that outgrew the first disk, a striped volume) needs the files together. The members of
a container have no device names, so this module has the engine's member hook (``Engine._sibling_entries``, see
``eng5_rarset`` for the model) find them: ``join_entries`` looks at the members of one directory, reads each one's LVM2
label and metadata area (``fs3_volumes.Lvm2``: label CRC, metadata CRCs), groups the physical volumes by volume group
(name and ``id``) and writes every group with two or more files present as one member ``<vg>.lvmset``: a small
envelope (``FBLVMSET``, version, count, the length of each file) followed by the files byte for byte. The handler below
reads that member.

The metadata is the newest checksum-verified text of any file in the set. Each physical volume is matched to its place
in the group by the ``id`` written in its label. A logical volume is opened as ``<vg>/<lv>.img`` when every segment is
``striped`` (linear is one stripe; several stripes are interleaved in chunks of ``stripe_size`` sectors, stripe ``i % n``
holding chunk ``i``, the device-mapper ``striped`` layout), the segments tile the volume without a gap and every stripe
lies inside a file of the set. A volume with a segment on a physical volume whose file is absent is named with that
reason; so are thin, snapshot, mirror, RAID, cache and VDO volumes (as in ``fs5_lvm``). The logical volumes that lie
wholly on one file stay visible in that file's own listing too.

The envelope is firmbom's own: lengths must add up to the file size exactly and every part must carry a valid label.
"""

from __future__ import annotations

import os
import struct
import tempfile
from pathlib import Path
from typing import Callable, Iterator

from ..base import Entry, ExtractContext, Handler, Match, NotThisFormat, read_at
from .fs3_volumes import LVM_LABEL, Lvm2
from .fs5_lvm import _CLOSED_TYPES, SECTOR, Bad, Lv, SegmentReader, _int, _safe, parse_text, volume_group

MAGIC = b"FBLVMSET"
HEAD = 16  # magic, u32 version, u32 count
MAX_PARTS = 64
MIN_PV_BYTES = 64 << 10
MAX_CANDIDATES = 4096


def _scan(f, base: int, length: int):
    """(info, metadata texts, bytes available) of the physical volume in ``f[base:base+length]``, or None."""
    return Lvm2()._scan(f, base, base + length)


def _group_of(found) -> tuple[str, str] | None:
    """(volume group name, group id) when the newest metadata is checksum-verified and parses."""
    _info, texts, _avail = found
    if not texts or not texts[0]["verified"]:
        return None
    try:
        name, vg = volume_group(parse_text(texts[0]["text"]))
    except Bad:
        return None
    return name, str(vg.get("id", ""))


def join_entries(entries: list[Entry], blob_path: Callable[[str], Path], store, max_bytes: int | None = None,
                 ) -> tuple[list[Entry], list[str]]:
    """Device sets of one directory: LVM2 volume groups, then (``fs7_zfsset``, the engine has no hook of its own for
    it) ZFS pools that need several files."""
    from . import fs7_zfsset
    new, warns = _join_lvm(entries, blob_path, store, max_bytes)
    znew, zwarns = fs7_zfsset.join_entries(entries + new, blob_path, store, max_bytes)
    return new + znew, warns + zwarns


def _join_lvm(entries: list[Entry], blob_path: Callable[[str], Path], store, max_bytes: int | None = None,
              ) -> tuple[list[Entry], list[str]]:
    """One ``<vg>.lvmset`` member for every volume group of which a directory holds two or more physical-volume files."""
    by_dir: dict[str, list[Entry]] = {}
    for e in entries:
        if e.kind == "file" and e.sha256 and (e.size or 0) >= MIN_PV_BYTES:
            by_dir.setdefault(e.rel.rpartition("/")[0], []).append(e)
    new: list[Entry] = []
    warns: list[str] = []
    taken = {e.rel for e in entries}
    scanned = 0
    for d in sorted(by_dir):
        groups: dict[tuple[str, str], dict[str, Entry]] = {}
        for e in sorted(by_dir[d], key=lambda x: x.rel):
            if scanned >= MAX_CANDIDATES:
                break
            try:
                with open(blob_path(e.sha256), "rb") as f:
                    head = read_at(f, 0, 2048)
                    if not any(head[512 * k:512 * k + 8] == LVM_LABEL for k in range(4)):
                        continue
                    scanned += 1
                    found = _scan(f, 0, os.fstat(f.fileno()).st_size)
            except (OSError, NotThisFormat, ValueError, struct.error):
                continue
            key = _group_of(found) if found else None
            if key is None:
                continue
            uuid = str(found[0].get("pv_uuid", ""))
            members = groups.setdefault(key, {})
            if uuid in members:
                warns.append(f"{e.rel}: same physical volume id as {members[uuid].rel}; not used")
                continue
            members[uuid] = e
        pre = f"{d}/" if d else ""
        for (vg, _gid), members in sorted(groups.items()):
            if len(members) < 2:
                continue
            parts = sorted(members.values(), key=lambda x: x.rel)[:MAX_PARTS]
            rel = f"{pre}{_safe(vg)}.lvmset"
            if rel in taken:
                continue
            total = sum(p.size or 0 for p in parts)
            if max_bytes is not None and total > max_bytes:
                warns.append(f"{rel}: volume group not joined: {total} bytes exceed the budget {max_bytes}")
                continue
            sha, size = _write(parts, blob_path, store)
            for p in parts:
                p.meta["set_member_of"] = rel
            new.append(Entry(rel, "file", sha256=sha, size=size,
                             meta={"joined_from": [p.rel for p in parts], "split_kind": "lvm2"}))
            taken.add(rel)
    return new, warns


def _write(parts: list[Entry], blob_path, store) -> tuple[str, int]:
    paths = [blob_path(p.sha256) for p in parts]
    sizes = [p.stat().st_size for p in paths]
    fd, tmp = tempfile.mkstemp(dir=store.tmp)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(MAGIC + struct.pack("<II", 1, len(paths)) + b"".join(struct.pack("<Q", s) for s in sizes))
            for p in paths:
                with open(p, "rb") as f:
                    while True:
                        chunk = f.read(1 << 20)
                        if not chunk:
                            break
                        out.write(chunk)
        with open(tmp, "rb") as f:
            return store.put_stream(f)
    finally:
        Path(tmp).unlink(missing_ok=True)


def _layout(f, size: int) -> list[tuple[int, int]]:
    """(offset, length) of each file in an envelope; ``NotThisFormat`` unless the lengths add up to the file."""
    head = read_at(f, 0, HEAD)
    if len(head) < HEAD or head[:8] != MAGIC:
        raise NotThisFormat("not an LVM2 volume group set")
    version, count = struct.unpack_from("<II", head, 8)
    if version != 1 or not 1 <= count <= MAX_PARTS:
        raise NotThisFormat("unknown envelope version or file count")
    table = read_at(f, HEAD, 8 * count)
    if len(table) != 8 * count:
        raise NotThisFormat("file table cut")
    lens = struct.unpack(f"<{count}Q", table)
    pos = HEAD + 8 * count
    if pos + sum(lens) != size:
        raise NotThisFormat("file lengths do not add up to the envelope")
    out = []
    for ln in lens:
        out.append((pos, ln))
        pos += ln
    return out


# --------------------------------------------------------------------------- logical volumes over several files

class _Seg:
    """One metadata segment: ``length`` bytes read from ``stripes`` (absolute offsets in the envelope), interleaved in
    chunks of ``chunk`` bytes when there is more than one."""

    def __init__(self, length: int, stripes: list[int], chunk: int):
        self.length, self.stripes, self.chunk = length, stripes, chunk

    def runs(self) -> Iterator[tuple[int, int]]:
        if len(self.stripes) == 1:
            yield self.stripes[0], self.length
            return
        n, left, i = len(self.stripes), self.length, 0
        while left > 0:
            take = min(self.chunk, left)
            yield self.stripes[i % n] + (i // n) * self.chunk, take
            left -= take
            i += 1


def _runs(segs: list[_Seg]) -> Iterator[tuple[int, int]]:
    for s in segs:
        yield from s.runs()


def _plan(vg: dict, pvs: dict[str, tuple[int, int]]) -> list[tuple[Lv, list[_Seg]]]:
    """Logical volumes of ``vg``; ``pvs`` maps a physical volume's id (no dashes) to (envelope offset of its file, length)."""
    extent = _int(vg.get("extent_size"), "extent_size") * SECTOR
    if extent == 0:
        raise Bad("extent size is zero")
    where: dict[str, tuple[int, int, int, int] | None] = {}
    for name, pv in (vg.get("physical_volumes") or {}).items():
        if not isinstance(pv, dict):
            continue
        place = pvs.get(str(pv.get("id", "")).replace("-", ""))
        where[str(name)] = None if place is None else (place[0], place[1], _int(pv.get("pe_start"), "pe_start") * SECTOR,
                                                       _int(pv.get("pe_count"), "pe_count"))
    out = []
    for name, lvd in (vg.get("logical_volumes") or {}).items():
        if len(out) >= 256 or not isinstance(lvd, dict):
            continue
        lv = Lv(str(name), visible="VISIBLE" in (lvd.get("status") or []))
        segs: list[_Seg] = []
        try:
            lv.size = _plan_lv(lvd, extent, where, segs)
        except Bad as ex:
            lv.closed = str(ex)
        out.append((lv, segs))
    return out


def _plan_lv(d: dict, extent: int, where: dict, segs: list[_Seg]) -> int:
    count = _int(d.get("segment_count"), "segment_count")
    if not 1 <= count <= 4096:
        raise Bad("segment count out of range")
    raw = []
    for i in range(1, count + 1):
        s = d.get(f"segment{i}")
        if not isinstance(s, dict):
            raise Bad(f"segment{i} is missing")
        raw.append(s)
    raw.sort(key=lambda s: _int(s.get("start_extent"), "start_extent"))
    expect = 0
    for s in raw:
        kind = str(s.get("type", ""))
        if kind != "striped":
            raise Bad(_CLOSED_TYPES.get(kind) or f"segment type {kind!r} (not read)")
        n = _int(s.get("stripe_count"), "stripe_count")
        stripes = s.get("stripes")
        if not 1 <= n <= 64 or not isinstance(stripes, list) or len(stripes) != 2 * n:
            raise Bad("malformed stripe list")
        start, total = _int(s.get("start_extent"), "start_extent"), _int(s.get("extent_count"), "extent_count")
        if start != expect or total == 0 or total % n:
            raise Bad("segments do not tile the volume")
        chunk = _int(s.get("stripe_size", 0), "stripe_size") * SECTOR if n > 1 else 0
        if n > 1 and (chunk == 0 or extent % chunk):
            raise Bad("stripe size does not divide the extent size")
        per = total // n
        offs = []
        for k in range(n):
            pv, first = stripes[2 * k], _int(stripes[2 * k + 1], "stripe start")
            if pv not in where:
                raise Bad(f"a segment lies on physical volume {pv!r}, which is not in the group's metadata")
            place = where[pv]
            if place is None:
                raise Bad(f"a segment lies on physical volume {pv!r}, which is not among the files of this set")
            base, avail, pe_start, pe_count = place
            if first + per > pe_count:
                raise Bad("segment lies beyond the physical volume's extents")
            if pe_start + (first + per) * extent > avail:
                raise Bad("extents lie beyond the end of the image (truncated)")
            offs.append(base + pe_start + first * extent)
        segs.append(_Seg(total * extent, offs, chunk))
        expect = start + total
    return expect * extent


def _attach_thin(vg: dict, plan: list[tuple[Lv, list[_Seg]]]) -> None:
    """Thin volumes and snapshots whose pool lies across the files of the set: the readable volumes get their runs
    (offsets in the envelope, adjacent ones merged) and ``fs7_lvmthin`` opens what depends on them."""
    from . import fs7_lvmthin
    for lv, segs in plan:
        if lv.closed:
            continue
        runs: list[tuple[int, int]] = []
        for pos, ln in _runs(segs):
            if runs and runs[-1][0] + runs[-1][1] == pos:
                runs[-1] = (runs[-1][0], runs[-1][1] + ln)
            else:
                runs.append((pos, ln))
        lv.segments = runs
    try:
        extent = _int(vg.get("extent_size"), "extent_size") * SECTOR
    except Bad:
        return
    fs7_lvmthin.attach(vg, [lv for lv, _s in plan], extent)


class LvmSet(Handler):
    """The logical volumes of a volume group held in several physical-volume files (see the module notes)."""

    name = "lvm2-vg-set"
    fmt = "lvm2-vg-set"
    magics = [(0, MAGIC)]
    carvable = False
    priority = 70
    is_filesystem = True

    def probe(self, f, offset, size):
        if offset != 0:
            return None
        try:
            parts = _layout(f, size)
        except NotThisFormat:
            return None
        if any(_scan(f, b, ln) is None for b, ln in parts):
            return None
        return self.match(0, size, files=len(parts))

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        src = Path(src)
        with open(src, "rb") as f:
            lay = _layout(f, os.fstat(f.fileno()).st_size)
            found = [(_scan(f, b, ln), b, ln) for b, ln in lay]
            best = None
            for fnd, _b, _ln in found:
                if fnd is None or not fnd[1] or not fnd[1][0]["verified"]:
                    continue
                if best is None or fnd[1][0]["seqno"] > best["seqno"]:
                    best = fnd[1][0]
            if best is None:
                raise NotThisFormat("no verified LVM2 metadata in the set")
            try:
                vg_name, vg = volume_group(parse_text(best["text"]))
                pvs = {str(fnd[0].get("pv_uuid", "")): (b, ln) for fnd, b, ln in found if fnd}
                plan = _plan(vg, pvs)
            except Bad as ex:
                raise NotThisFormat(f"lvm2 set: metadata not usable ({ex})") from ex
            ctx.meta["lvm2_set"] = {"vg": vg_name, "files": len(lay), "seqno": best["seqno"]}
            vdir = _safe(vg_name)
            added = hidden = 0
            _attach_thin(vg, plan)
            for lv, segs in plan:
                if not lv.visible:
                    hidden += 1
                    continue
                if added == 0:
                    ctx.add_dir(vdir)
                if lv.closed:
                    ctx.add_other(f"{vdir}/{_safe(lv.name)}", "lvm2-logical-volume")
                    ctx.warn(f"lvm2: logical volume {lv.name!r} of group {vg_name!r} not read: {lv.closed}")
                elif lv.opener is not None:
                    try:
                        stream = lv.opener(f, 0, ctx.check)
                    except OSError as ex:  # damaged pool metadata or snapshot store: this volume only is lost
                        ctx.add_other(f"{vdir}/{_safe(lv.name)}", "lvm2-logical-volume")
                        ctx.warn(f"lvm2: logical volume {lv.name!r} of group {vg_name!r} not read: {ex}")
                    else:
                        ctx.add_file(f"{vdir}/{_safe(lv.display or lv.name)}.img", stream, length=lv.size,
                                     meta={"logical_volume": lv.display or lv.name, "volume_group": vg_name,
                                           "files": len(lay)})
                else:
                    ctx.add_file(f"{vdir}/{_safe(lv.name)}.img", SegmentReader(f, 0, _runs(segs), ctx.check),
                                 length=lv.size, meta={"logical_volume": lv.name, "volume_group": vg_name,
                                                       "files": len(lay)})
                added += 1
            if hidden:
                ctx.meta["lvm2_set"]["hidden_volumes"] = hidden
        ctx.consumed = None


HANDLERS = [LvmSet]
