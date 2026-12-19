"""ASAM MDF 4 measurement files: how the data are stored, how many records each channel group holds, who wrote the file.

Used by the ``mdf4`` handler (``auto2_calib``) after its attachments and channel list. Nothing here replays the
measurement; the node gets ``structure.txt`` (one row per channel group) and facts in the format info.

Layout: ASAM MDF 4.1/4.2 block definitions as implemented by the open-source ``asammdf`` (``v4_blocks.py``,
``v4_constants.py``, ``mdf_v4.py`` ``_sort``/``_finalize``; read for the layout only, written again here):

* ``##HD`` (start time, links to the file history ``##FH``, comment ``##MD``, events ``##EV``), ``##FH`` (time, tool id,
  vendor and version from its XML comment);
* ``##DG`` (record id size: 0 = **sorted**, one group; 1/2/4/8 = **unsorted**, groups interleaved, each record led by its
  record id), ``##CG`` (record id, cycle count, flags: VLSD 0x1, bus event 0x2, plain bus event 0x4, remote master 0x8,
  event signal 0x10; data and invalidation bytes), ``##CN`` (channel type: 2 master, 3 virtual master, 1 VLSD, ...);
* data: ``##DT`` / ``##DV`` / ``##DI`` / ``##SD`` / ``##RD`` stored, ``##DZ`` (deflate, or transposed deflate with the record
  size as parameter, declared original and zipped length), ``##DL`` (list, links to the next list and to the blocks),
  ``##HL`` (header of lists);
* unfinalized files (``id_unfin_flags``): bit 0x1 channel group counts stale (counted again from the data), bit 0x4 the last
  ``##DT`` of the file has only its header as length (its data run to the end of the file). Other bits (0x2 sample
  reduction counts, 0x8 last RD, 0x10 last DL, 0x20/0x40 VLSD sizes) are reported but not repaired.

A record count counts only when it follows from the data: sorted groups divide the data length by the record size and
agree with the declared count or replace a stale one; unsorted groups are walked record by record. Compressed blocks are
inflated (up to ``MAX_INFLATE`` bytes in all) and their declared original length must agree. The independent reader is
``asammdf`` (fixtures/auto13/mdf: README).
"""

from __future__ import annotations

import re
import struct
import zlib
from datetime import datetime, timedelta, timezone

MAX_BLOCKS = 200_000
MAX_GROUPS = 20_000
MAX_INFLATE = 64 << 20
_UNFIN = {0x1: "cg_counts", 0x2: "sr_counts", 0x4: "last_dt_length", 0x8: "last_rd_length", 0x10: "last_dl", 0x20: "vlsd_bytes",
          0x40: "vlsd_offsets"}
_CG_FLAGS = {0x1: "vlsd", 0x2: "bus_event", 0x4: "plain_bus_event", 0x8: "remote_master", 0x10: "event_signal"}
_DATA = {b"##DT", b"##DV", b"##DI", b"##SD", b"##RD", b"##DZ"}


def _read(f, pos: int, n: int) -> bytes:
    f.seek(pos)
    return f.read(n)


def _head(f, pos: int, size: int):
    """(ident, length, links) of the block at ``pos``, or None."""
    if not pos or pos % 8 or pos + 24 > size:
        return None
    h = _read(f, pos, 24)
    if len(h) < 24 or h[:2] != b"##":
        return None
    length, nl = struct.unpack_from("<QQ", h, 8)
    if nl > 4096 or length < 24 + 8 * nl:
        return None
    raw = _read(f, pos + 24, 8 * nl)
    if len(raw) < 8 * nl:
        return None
    return h[:4], length, struct.unpack(f"<{nl}Q", raw)


def _text(f, pos: int, size: int) -> str:
    b = _head(f, pos, size)
    if b is None or b[0] not in (b"##TX", b"##MD"):
        return ""
    txt = _read(f, pos + 24 + 8 * len(b[2]), min(max(b[1] - 24 - 8 * len(b[2]), 0), 8192)).split(b"\0")[0].decode("utf-8", "replace")
    return txt


def _plain(xml: str) -> str:
    return " ".join(re.sub(r"<[^>]*>", " ", xml).split())


def _time(ns: int, tz_min: int, flags: int) -> str | None:
    try:
        t = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=ns // 1000)
    except OverflowError:
        return None
    if not 1980 <= t.year <= 2200:
        return None
    s = t.strftime("%Y-%m-%dT%H:%M:%S") + f".{(ns % 10**9) // 10**6:03d}Z"
    return s + (f" (local offset {tz_min:+d} min)" if flags & 2 and tz_min else "")


class _Seg:
    __slots__ = ("kind", "pos", "stored", "data", "zip", "param", "cut")

    def __init__(self, kind, pos, stored, data, zip_=-1, param=0, cut=False):
        self.kind, self.pos, self.stored, self.data, self.zip, self.param, self.cut = kind, pos, stored, data, zip_, param, cut


def _segments(f, pos: int, size: int, ctx) -> list[_Seg]:
    """The data blocks reached from a data group's data link (a block, a ##DL chain or a ##HL header)."""
    out: list[_Seg] = []
    seen: set[int] = set()
    todo = [pos]
    while todo and len(seen) < MAX_BLOCKS:
        ctx.check()
        p = todo.pop(0)
        if not p or p in seen:
            continue
        seen.add(p)
        h = _head(f, p, size)
        if h is None:
            ctx.warn(f"mdf4: data block at {p} is not a block; skipped")
            continue
        ident, length, links = h
        if ident == b"##HL":
            todo = list(links[:1]) + todo
        elif ident == b"##DL" and links:
            todo = [x for x in links[1:] if x] + ([links[0]] if links[0] else []) + todo
        elif ident == b"##DZ":
            d = _read(f, p + 24 + 8 * len(links), 24)
            if len(d) < 24:
                continue
            btype, ztype, _r, param, orig, zlen = struct.unpack("<2sBBIQQ", d)
            out.append(_Seg("DZ", p, zlen, orig, ztype, param, cut=p + 48 + zlen > size))
        elif ident in _DATA:
            n = length - 24 - 8 * len(links)
            out.append(_Seg(ident[2:].decode(), p, n, n, cut=p + length > size))
        else:
            ctx.warn(f"mdf4: data link at {p} reaches a {ident.decode('latin-1')} block; skipped")
    return out


def _inflate(f, s: _Seg, size: int, ctx) -> bytes | None:
    """The block's data (stored, or inflated and un-transposed), None when it does not agree with its declared length."""
    if s.kind != "DZ":
        return _read(f, s.pos + 24, s.data)
    start = s.pos + 24 + 24  # DZ has no links: header, then block type, zip type, parameter, original and zipped length
    try:
        d = zlib.decompressobj().decompress(_read(f, start, s.stored), s.data + 1)
    except zlib.error:
        return None
    if len(d) != s.data:
        return None
    if s.zip == 1 and s.param > MAX_INFLATE >> 6:  # a record of 1 MiB or more: not a measurement record
        return None
    if s.zip == 1 and s.param > 0 and len(d) >= s.param:
        cols, rows = s.param, len(d) // s.param
        mat = bytearray(len(d))
        for c in range(cols):
            mat[c:rows * cols:cols] = d[c * rows:(c + 1) * rows]
        mat[rows * cols:] = d[rows * cols:]
        return bytes(mat)
    return bytes(d)


class _Group:
    __slots__ = ("dg", "idx", "name", "flags", "rid", "size", "declared", "derived", "master", "vlsd", "channels", "svl")

    def __init__(self, **kw):
        for k in self.__slots__:
            setattr(self, k, kw.get(k))


def describe(f, size: int, ctx, unfin: int) -> None:
    """Add ``structure.txt`` and the MDF facts to the node being extracted (``f`` is a seekable window of the file)."""
    hd = _head(f, 64, size)
    if hd is None or hd[0] != b"##HD" or len(hd[2]) < 6:
        return
    hd_links = hd[2]
    _header_facts(f, size, ctx, hd_links)
    groups: list[_Group] = []
    dg_info: list[tuple[int, int, list[_Seg], list[_Group]]] = []
    seen: set[int] = set()
    dg = hd_links[0]
    while dg and dg not in seen and len(seen) < MAX_GROUPS:
        ctx.check()
        seen.add(dg)
        h = _head(f, dg, size)
        if h is None or h[0] != b"##DG" or len(h[2]) < 4:
            ctx.warn(f"mdf4: data group at {dg} is damaged; the structure list stops")
            break
        rid_size = _read(f, dg + 24 + 8 * len(h[2]), 1)[:1] or b"\0"
        gl = _groups(f, h[2][1], size, ctx, len(dg_info), rid_size[0])
        segs = _segments(f, h[2][2], size, ctx) if h[2][2] else []
        dg_info.append((dg, rid_size[0], segs, gl))
        groups += gl
        dg = h[2][0]
    if unfin & 0x4:  # the last DT block of the file: its data run to the end of the file
        dts = [s for _d, _r, segs, _g in dg_info for s in segs if s.kind == "DT"]
        if dts:
            last = max(dts, key=lambda s: s.pos)
            real = size - (last.pos + 24)
            if real > last.data:
                last.data = last.stored = real
    budget = MAX_INFLATE
    rows = ["data_group\tgroup\tname\tflags\trecord_id_size\trecord_bytes\tdeclared_records\tdata_records\tstatus\tdata_blocks\t"
            "stored_bytes\tdata_bytes"]
    total_data = total_records = compressed = unsorted = 0
    for n, (dg, rid_size, segs, gl) in enumerate(dg_info):
        data = sum(s.data for s in segs)
        stored = sum(s.stored for s in segs)
        total_data += data
        compressed += sum(1 for s in segs if s.kind == "DZ")
        unsorted += rid_size > 0
        kinds: dict[str, int] = {}
        for s in segs:
            kinds[s.kind + ("t" if s.kind == "DZ" and s.zip == 1 else "")] = kinds.get(s.kind + ("t" if s.kind == "DZ" and s.zip == 1 else ""), 0) + 1
        for s in segs:
            if s.cut:
                ctx.warn(f"mdf4: a {s.kind} block at {s.pos} runs past the end of the file")
        notes: dict[int, str] = {}
        if segs and data <= budget:
            budget -= data
            blob = _walk_data(f, segs, size, ctx)
            if blob is None:
                ctx.warn(f"mdf4: data group {n}: a compressed block does not agree with its declared length; records not counted")
            elif rid_size == 0:
                if len(gl) == 1 and gl[0].size:
                    gl[0].derived = len(blob) // gl[0].size
                    if len(blob) % gl[0].size:
                        notes[0] = "partial record at the end"
            else:
                _count_unsorted(blob, rid_size, gl, ctx)
        elif segs:
            ctx.warn(f"mdf4: data group {n} holds {data} bytes; records are not counted (inflate limit)")
        for k, g in enumerate(gl):
            status = _status(g, unfin, notes.get(k))
            total_records += g.derived if g.derived is not None else (g.declared or 0)
            fl = ",".join(v for b, v in _CG_FLAGS.items() if g.flags & b) or "-"
            rows.append(f"{n}\t{k}\t{(g.name or '').replace(chr(9), ' ')}\t{fl}\t{rid_size}\t{g.size}\t{g.declared}\t"
                        f"{'' if g.derived is None else g.derived}\t{status}\t"
                        f"{','.join(f'{k2}x{v}' for k2, v in sorted(kinds.items())) or '-'}\t{stored}\t{data}")
    if len(rows) > 1:
        ctx.add_file("structure.txt", ("\n".join(rows) + "\n").encode("utf-8", "replace"))
    _vlsd_table(f, size, ctx, dg_info, budget)
    ctx.meta.update(mdf_data_groups=len(dg_info), mdf_unsorted_data_groups=unsorted, mdf_compressed_blocks=compressed,
                    mdf_data_bytes=total_data, mdf_records=total_records,
                    mdf_master_channels=sum(g.master for g in groups), mdf_vlsd_channels=sum(g.vlsd for g in groups),
                    mdf_remote_master_groups=sum(1 for g in groups if g.flags & 0x8),
                    mdf_bus_event_groups=sum(1 for g in groups if g.flags & 0x2))
    if unfin:
        ctx.meta["mdf_unfinalized_updates"] = [v for b, v in _UNFIN.items() if unfin & b]
        left = [v for b, v in _UNFIN.items() if unfin & b and b not in (0x1, 0x4)]
        if left:
            ctx.warn("mdf4: unfinalized updates not repaired here: " + ", ".join(left))


def _sd_entries(blob: bytes, ctx) -> tuple[int, int, int, bool]:
    """(entries, shortest, longest, intact) of a signal-data stream: each entry is a 4-byte length then that many bytes."""
    pos, n, count, lo, hi = 0, len(blob), 0, 1 << 32, 0
    while pos + 4 <= n:
        if count % 4096 == 4095:
            ctx.check()
        ln = struct.unpack_from("<I", blob, pos)[0]
        if pos + 4 + ln > n:
            return count, lo if count else 0, hi, False
        pos += 4 + ln
        count, lo, hi = count + 1, min(lo, ln), max(hi, ln)
    return count, lo if count else 0, hi, pos == n


def _vlsd_table(f, size: int, ctx, dg_info, budget: int) -> None:
    """``vlsd.txt``: one row per variable-length channel whose values sit in ##SD blocks (MDF 4.0 style, ``cn_data``)."""
    rows = ["data_group\tgroup\tchannel\tdata_blocks\tstored_bytes\tentries\tshortest\tlongest\tdeclared_records\tstatus"]
    for n, (_dg, _rid, _segs, gl) in enumerate(dg_info):
        for g in gl:
            for name, link in g.svl:
                ctx.check()
                h = _head(f, link, size)
                if h is None or h[0] == b"##CG":
                    continue  # another channel group carries the values (counted in structure.txt)
                segs = _segments(f, link, size, ctx)
                stored = sum(s.stored for s in segs)
                data = sum(s.data for s in segs)
                if not segs or any(s.cut or s.kind not in ("SD", "DZ") for s in segs):
                    status, ent = "not counted (blocks missing or cut)", None
                elif data > budget:
                    status, ent = "not counted (inflate limit)", None
                else:
                    budget -= data
                    parts = [_inflate(f, s, size, ctx) for s in segs]
                    if any(p is None for p in parts):
                        status, ent = "not counted (a block disagrees with its declared length)", None
                    else:
                        ent = _sd_entries(b"".join(parts), ctx)
                        status = ("verified" if ent[3] and ent[0] == g.declared else
                                  "entries differ from the record count" if ent[3] else "damaged entry stream")
                rows.append(f"{n}\t{g.idx}\t{name.replace(chr(9), ' ')}\t{len(segs)}\t{stored}\t"
                            f"{'' if ent is None else ent[0]}\t{'' if ent is None else ent[1]}\t{'' if ent is None else ent[2]}\t"
                            f"{g.declared}\t{status}")
                if len(rows) > MAX_BLOCKS:
                    break
    if len(rows) > 1:
        ctx.add_file("vlsd.txt", ("\n".join(rows) + "\n").encode("utf-8", "replace"))


def _status(g: _Group, unfin: int, note: str | None) -> str:
    if g.derived is None:
        return "not counted"
    if note:
        return note
    if g.derived == g.declared:
        return "verified"
    if unfin & 0x1:
        return "declared count stale (flag 0x1); counted from the data"
    return "mismatch"


def _groups(f, cg: int, size: int, ctx, dg_idx: int, rid_size: int) -> list[_Group]:
    out: list[_Group] = []
    seen: set[int] = set()
    while cg and cg not in seen and len(seen) < MAX_GROUPS:
        ctx.check()
        seen.add(cg)
        h = _head(f, cg, size)
        if h is None or h[0] != b"##CG" or len(h[2]) < 6:
            ctx.warn(f"mdf4: channel group at {cg} is damaged; the structure list stops")
            break
        d = _read(f, cg + 24 + 8 * len(h[2]), 32)
        if len(d) < 32:
            break
        rid, cycles, flags, _sep, _r, dbytes, ibytes = struct.unpack("<QQHHIII", d)
        g = _Group(dg=dg_idx, idx=len(out), name=_plain(_text(f, h[2][2], size)), flags=flags, rid=rid,
                   size=dbytes + ibytes, declared=cycles, derived=None, master=0, vlsd=0, svl=[])
        cn, cnseen = h[2][1], set()
        while cn and cn not in cnseen and len(cnseen) < MAX_BLOCKS:
            ctx.check()
            cnseen.add(cn)
            c = _head(f, cn, size)
            if c is None or c[0] != b"##CN" or len(c[2]) < 6:
                break
            ctype = _read(f, cn + 24 + 8 * len(c[2]), 1)[:1] or b"\xff"
            g.master += ctype[0] in (2, 3)
            g.vlsd += ctype[0] in (1, 7)
            if ctype[0] == 1 and len(c[2]) > 5 and c[2][5]:  # signal data (##SD, ##DZ, ##DL) or a VLSD channel group
                g.svl.append((_plain(_text(f, c[2][2], size)), c[2][5]))
            cn = c[2][0]
        out.append(g)
        cg = h[2][0]
    return out


def _walk_data(f, segs: list[_Seg], size: int, ctx) -> bytes | None:
    parts = []
    for s in segs:
        ctx.check()
        if s.cut or s.kind in ("SD", "RD", "DI"):
            if s.kind == "DT" or s.kind == "DZ" or s.kind == "DV":
                return None
            continue
        b = _inflate(f, s, size, ctx)
        if b is None:
            return None
        parts.append(b)
    return b"".join(parts)


def _count_unsorted(blob: bytes, rid_size: int, gl: list[_Group], ctx) -> None:
    if rid_size not in (1, 2, 4, 8):
        ctx.warn(f"mdf4: record id size {rid_size} is not 1, 2, 4 or 8; records not counted")
        return
    by_id = {g.rid: g for g in gl}
    for g in gl:
        g.derived = 0
    pos, n, ticks = 0, len(blob), 0
    while pos + rid_size <= n:
        ticks += 1
        if ticks % 4096 == 0:
            ctx.check()
        rid = int.from_bytes(blob[pos:pos + rid_size], "little")
        g = by_id.get(rid)
        if g is None:
            ctx.warn(f"mdf4: record id {rid} at data offset {pos} belongs to no channel group; the count stops")
            return
        if g.flags & 1:  # variable length: a four-byte length, then that many bytes
            if pos + rid_size + 4 > n:
                return
            pos += rid_size + 4 + struct.unpack_from("<I", blob, pos + rid_size)[0]
        else:
            pos += rid_size + g.size
        if pos > n:
            return
        g.derived += 1


def _header_facts(f, size: int, ctx, hd_links: tuple[int, ...]) -> None:
    d = _read(f, 64 + 24 + 8 * len(hd_links), 16)
    if len(d) == 16:
        ns, tz, _dst, tflags = struct.unpack("<QhhB", d[:13])
        t = _time(ns, tz, tflags)
        if t:
            ctx.meta["mdf_start"] = t
    txt = _plain(_text(f, hd_links[5], size)) if len(hd_links) > 5 else ""
    if txt:
        ctx.meta["mdf_comment"] = txt[:500]
    hist: list[str] = []
    fh, seen = hd_links[1], set()
    while fh and fh not in seen and len(seen) < 64:
        seen.add(fh)
        h = _head(f, fh, size)
        if h is None or h[0] != b"##FH" or len(h[2]) < 2:
            break
        xml = _text(f, h[2][1], size)
        tool = []
        for tag in ("tool_id", "tool_vendor", "tool_version"):
            m = re.search(rf"<{tag}>([^<]*)</{tag}>", xml)
            if m and m.group(1).strip():
                tool.append(m.group(1).strip())
        raw = _read(f, fh + 24 + 8 * len(h[2]), 13)
        when = _time(*(struct.unpack("<QhxxB", raw[:13]))) if len(raw) == 13 else None
        hist.append(" ".join(tool) + (f" @ {when}" if when else ""))
        fh = h[2][0]
    if hist:
        ctx.meta["mdf_history"] = hist
    ev, seen_ev = hd_links[4] if len(hd_links) > 4 else 0, set()
    while ev and ev not in seen_ev and len(seen_ev) < MAX_BLOCKS:
        seen_ev.add(ev)
        h = _head(f, ev, size)
        if h is None or h[0] != b"##EV":
            break
        ev = h[2][0]
    if seen_ev:
        ctx.meta["mdf_events"] = len(seen_ev)
