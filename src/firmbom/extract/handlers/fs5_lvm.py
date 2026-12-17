"""LVM2: the volume group's text metadata, and the logical volumes of a physical volume that can be read from it.

Sources: LVM2 ``lib/format_text`` (``text_format.c`` / ``import-export`` for the metadata grammar, ``layout.h`` for the
on-disk ``mda_header`` and ``raw_locn``) and ``man lvmmetad`` / ``lvm2-activation`` notes on the linear mapping. The
text metadata is a public, documented format: sections ``name { ... }``, assignments ``key = value`` where a value is an
integer, a quoted string or a ``[ ... ]`` list, and ``#`` comments. The physical volume holds it in a circular buffer in
its metadata area, described by ``raw_locn`` (offset, size, CRC); the buffer wraps back to byte 512 of the area.

A logical volume is *opened* when every segment is ``striped`` with one stripe (what lvcreate calls linear) on this
physical volume and the segments tile the volume without a gap; the volume is then the concatenation of the segments'
extents, read straight from the image. Anything else is *named but closed* with its reason: other segment types
(thin pools, snapshots, mirrors, RAID, cache, striping over several volumes), a segment on a physical volume that is
not this file, or extents beyond the end of the image.
"""

from __future__ import annotations

import io
import re
import struct
import zlib
from dataclasses import dataclass, field
from typing import Iterator

LVM_MDA_MAGIC = b" LVM2 x[5A%r0N*>"
LVM_INITIAL_CRC = 0xF597A6CF
MDA_HEADER = 512
SECTOR = 512
MAX_TEXT = 4 << 20
MAX_TOKENS = 400_000
MAX_DEPTH = 12
MAX_LVS = 256
MAX_SEGMENTS = 4096
CHUNK = 1 << 20


class Bad(Exception):
    """The metadata cannot be used."""


def lvm_crc(data: bytes) -> int:
    return zlib.crc32(data, LVM_INITIAL_CRC ^ 0xFFFFFFFF) ^ 0xFFFFFFFF


# --------------------------------------------------------------------------- metadata area

def read_metadata(f, base: int, size: int, areas: list[tuple[int, int]]) -> list[dict]:
    """Candidate metadata texts of the physical volume at ``base`` (``size`` = bytes available from the start of the
    file). One dict per metadata area that holds text: ``text``, ``seqno`` and ``verified`` (area header and text
    CRC both match). Newest (highest seqno, verified first) first."""
    out: list[dict] = []
    for mo, ms in areas[:4]:
        if mo >= size - base:
            continue
        f.seek(base + mo)
        hdr = f.read(MDA_HEADER)
        if len(hdr) < 72 or hdr[4:20] != LVM_MDA_MAGIC:
            continue
        area_size = struct.unpack_from("<Q", hdr, 32)[0] or ms
        lo, ls, crc, flags = struct.unpack_from("<QQII", hdr, 40)
        if not 0 < ls <= MAX_TEXT or lo < MDA_HEADER or lo >= max(area_size, 1) or flags & 1:
            continue
        f.seek(base + mo + lo)
        text = f.read(min(ls, max(0, area_size - lo)))
        if lo + ls > area_size and len(text) == area_size - lo:  # the circular buffer wrapped
            f.seek(base + mo + MDA_HEADER)
            text += f.read(ls - len(text))
        if len(text) != ls:
            continue
        verified = lvm_crc(hdr[4:MDA_HEADER]) == struct.unpack_from("<I", hdr, 0)[0] and lvm_crc(text) == crc
        text = text.split(b"\0", 1)[0].decode("utf-8", "replace")
        m = re.search(r"^\s*seqno\s*=\s*(\d+)", text, re.M)
        out.append({"text": text, "seqno": int(m.group(1)) if m else 0, "verified": verified})
    out.sort(key=lambda d: (not d["verified"], -d["seqno"]))
    return out


# --------------------------------------------------------------------------- text grammar

_TOKEN = re.compile(r'\s+|#[^\n]*|(?P<str>"(?:[^"\\]|\\.)*")|(?P<int>-?\d+(?![\w.+\-]))|(?P<id>[A-Za-z0-9_.+\-]+)|'
                    r'(?P<sym>[{}\[\]=,])')


def _tokens(text: str) -> list[tuple[str, object]]:
    out: list[tuple[str, object]] = []
    pos = 0
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if m is None:
            raise Bad(f"unexpected character at {pos}")
        pos = m.end()
        if m.lastgroup is None:
            continue
        v = m.group(m.lastgroup)
        if m.lastgroup == "str":
            v = re.sub(r"\\(.)", r"\1", v[1:-1])
        elif m.lastgroup == "int":
            v = int(v)
        out.append((m.lastgroup, v))
        if len(out) > MAX_TOKENS:
            raise Bad("metadata has too many tokens")
    return out


class _Parser:
    def __init__(self, toks: list[tuple[str, object]]):
        self.t = toks
        self.i = 0

    def _peek(self) -> tuple[str, object] | None:
        return self.t[self.i] if self.i < len(self.t) else None

    def body(self, depth: int, closing: bool) -> dict:
        if depth > MAX_DEPTH:
            raise Bad("metadata nests too deeply")
        out: dict = {}
        while True:
            tok = self._peek()
            if tok is None:
                if closing:
                    raise Bad("metadata ends inside a section")
                return out
            if tok == ("sym", "}"):
                if not closing:
                    raise Bad("unbalanced }")
                self.i += 1
                return out
            if tok[0] not in ("id", "str"):
                raise Bad(f"unexpected token {tok[1]!r}")
            name = str(tok[1])
            self.i += 1
            nxt = self._peek()
            if nxt == ("sym", "{"):
                self.i += 1
                out[name] = self.body(depth + 1, True)
            elif nxt == ("sym", "="):
                self.i += 1
                out[name] = self.value(depth + 1)
            else:
                raise Bad(f"{name!r} is followed by neither = nor {{")

    def value(self, depth: int) -> object:
        if depth > MAX_DEPTH:
            raise Bad("metadata nests too deeply")
        tok = self._peek()
        if tok is None:
            raise Bad("value missing")
        self.i += 1
        if tok[0] in ("str", "int", "id"):
            return tok[1]
        if tok != ("sym", "["):
            raise Bad(f"unexpected token {tok[1]!r}")
        items: list = []
        while True:
            nxt = self._peek()
            if nxt is None:
                raise Bad("list is not closed")
            if nxt == ("sym", "]"):
                self.i += 1
                return items
            if nxt == ("sym", ","):
                self.i += 1
                continue
            items.append(self.value(depth + 1))


def parse_text(text: str) -> dict:
    """The metadata as nested dicts (sections), lists, strings and integers."""
    return _Parser(_tokens(text)).body(0, False)


def volume_group(parsed: dict) -> tuple[str, dict]:
    for k, v in parsed.items():
        if isinstance(v, dict) and isinstance(v.get("logical_volumes", {}), dict) and "physical_volumes" in v:
            return k, v
    raise Bad("no volume group in the metadata")


# --------------------------------------------------------------------------- logical volumes

@dataclass
class Lv:
    name: str
    size: int = 0                                   # bytes
    segments: list[tuple[int, int]] = field(default_factory=list)  # (byte offset in the PV file, length)
    closed: str = ""                                # why it cannot be read ("" = readable)
    visible: bool = True
    opener: object = None                           # thin volume / snapshot: callable(f, base, check) -> stream
    display: str = ""                               # member name when it is not the volume's metadata name


def _int(v: object, what: str) -> int:
    if not isinstance(v, int) or isinstance(v, bool) or v < 0:
        raise Bad(f"{what} is not a number")
    return v


def plan_volumes(vg: dict, pv_uuid: str, avail: int) -> list[Lv]:
    """The logical volumes of group ``vg`` with the segments that lie on the physical volume ``pv_uuid`` (32 characters,
    no dashes), ``avail`` bytes long from the start of the volume. Order: the metadata's."""
    extent = _int(vg.get("extent_size"), "extent_size") * SECTOR
    if extent == 0:
        raise Bad("extent size is zero")
    here = None
    for name, pv in (vg.get("physical_volumes") or {}).items():
        if isinstance(pv, dict) and str(pv.get("id", "")).replace("-", "") == pv_uuid:
            here = (name, _int(pv.get("pe_start"), "pe_start") * SECTOR, _int(pv.get("pe_count"), "pe_count"))
    if here is None:
        raise Bad("this physical volume is not listed in the group's metadata")
    pv_name, pe_start, pe_count = here
    out: list[Lv] = []
    for name, lvd in (vg.get("logical_volumes") or {}).items():
        if len(out) >= MAX_LVS:
            break
        if not isinstance(lvd, dict):
            continue
        lv = Lv(str(name), visible="VISIBLE" in (lvd.get("status") or []))
        try:
            _plan_lv(lv, lvd, extent, pv_name, pe_start, pe_count, avail)
        except Bad as ex:
            lv.closed = str(ex)
        out.append(lv)
    from . import fs7_lvmthin  # thin volumes and snapshots, when the volumes they need lie on this physical volume
    fs7_lvmthin.attach(vg, out, extent)
    return out


_CLOSED_TYPES = {
    "thin-pool": "thin pool: the blocks of its thin volumes are mapped through a metadata volume (not read)",
    "thin": "thin volume: its blocks are mapped through the pool's metadata (not read)",
    "snapshot": "copy-on-write snapshot: needs the exception store and its origin (not read)",
    "mirror": "mirrored volume (not read)",
    "cache": "cached volume (not read)", "cache-pool": "cache pool (not read)", "writecache": "writecache volume (not read)",
    "zero": "zero-filled segment", "error": "error segment", "vdo": "VDO volume (not read)", "vdo-pool": "VDO pool (not read)",
}


def _plan_lv(lv: Lv, d: dict, extent: int, pv_name: str, pe_start: int, pe_count: int, avail: int) -> None:
    count = _int(d.get("segment_count"), "segment_count")
    if not 1 <= count <= MAX_SEGMENTS:
        raise Bad("segment count out of range")
    segs = []
    for i in range(1, count + 1):
        s = d.get(f"segment{i}")
        if not isinstance(s, dict):
            raise Bad(f"segment{i} is missing")
        segs.append(s)
    segs.sort(key=lambda s: _int(s.get("start_extent"), "start_extent"))
    expect = 0
    mapped: list[tuple[int, int]] = []
    for s in segs:
        kind = str(s.get("type", ""))
        if kind != "striped":
            raise Bad(_CLOSED_TYPES.get(kind) or f"segment type {kind!r} (not read)")
        stripes = s.get("stripes")
        if _int(s.get("stripe_count"), "stripe_count") != 1:
            raise Bad(f"striped over {s.get('stripe_count')} volumes (not read)")
        if not isinstance(stripes, list) or len(stripes) != 2 or not isinstance(stripes[0], str):
            raise Bad("malformed stripe list")
        if stripes[0] != pv_name:
            raise Bad(f"a segment lies on physical volume {stripes[0]!r}, which is not in this file")
        start, n, first = (_int(s.get("start_extent"), "start_extent"), _int(s.get("extent_count"), "extent_count"),
                           _int(stripes[1], "stripe start"))
        if start != expect or n == 0:
            raise Bad("segments do not tile the volume")
        if first + n > pe_count:
            raise Bad("segment lies beyond the physical volume's extents")
        expect = start + n
        pos = pe_start + first * extent
        if pos + n * extent > avail:
            raise Bad("extents lie beyond the end of the image (truncated)")
        if mapped and mapped[-1][0] + mapped[-1][1] == pos:  # adjacent: one run
            mapped[-1] = (mapped[-1][0], mapped[-1][1] + n * extent)
        else:
            mapped.append((pos, n * extent))
    lv.segments = mapped
    lv.size = expect * extent


def _safe(name: str) -> str:
    s = re.sub(r"[^A-Za-z0-9+_.\-]", "_", name).lstrip(".")
    return s or "_"


def open_logical_volumes(f, base: int, avail: int, info: dict, texts: list[dict], ctx) -> bool:
    """Add the group's logical volumes to ``ctx``: readable ones as members ``<vg>/<lv>.img``, the others as ``other``
    entries with a warning that gives the reason. False (nothing added) when the metadata cannot be used, so the
    caller names the physical volume as before."""
    if not texts:
        return False
    if not texts[0]["verified"]:
        ctx.warn("lvm2: the metadata area's checksums do not match, logical volumes not read")
        return False
    try:
        vg_name, vg = volume_group(parse_text(texts[0]["text"]))
        lvs = plan_volumes(vg, str(info.get("pv_uuid", "")), avail)
    except Bad as ex:
        ctx.warn(f"lvm2: the metadata is not usable ({ex}), logical volumes not read")
        return False
    added = hidden = 0
    vdir = _safe(vg_name)
    for lv in lvs:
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
                stream = lv.opener(f, base, ctx.check)
            except OSError as ex:  # the pool's or the store's metadata is damaged: this volume only is lost
                ctx.add_other(f"{vdir}/{_safe(lv.name)}", "lvm2-logical-volume")
                ctx.warn(f"lvm2: logical volume {lv.name!r} of group {vg_name!r} not read: {ex}")
            else:
                ctx.add_file(f"{vdir}/{_safe(lv.display or lv.name)}.img", stream, length=lv.size,
                             meta={"logical_volume": lv.display or lv.name, "volume_group": vg_name})
        else:
            ctx.add_file(f"{vdir}/{_safe(lv.name)}.img", SegmentReader(f, base, lv.segments, ctx.check), length=lv.size,
                         meta={"logical_volume": lv.name, "volume_group": vg_name, "runs": len(lv.segments)})
        added += 1
    if hidden:
        ctx.meta.setdefault("lvm2", {})["hidden_volumes"] = hidden
    return added > 0


class SegmentReader(io.RawIOBase):
    """Readable stream over the runs of a logical volume (``ctx.add_file`` reads it once, front to back)."""

    def __init__(self, f, base: int, runs: list[tuple[int, int]], check):
        self._it = self._gen(f, base, runs, check)
        self._buf = b""

    @staticmethod
    def _gen(f, base: int, runs, check) -> Iterator[bytes]:
        for pos, n in runs:
            left = n
            f.seek(base + pos)
            while left > 0:
                check()
                chunk = f.read(min(CHUNK, left))
                if not chunk:
                    raise OSError("image ended inside a logical volume")
                left -= len(chunk)
                yield chunk

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:  # type: ignore[override]
        while not self._buf:
            try:
                self._buf = next(self._it)
            except StopIteration:
                return 0
        n = min(len(b), len(self._buf))
        b[:n] = self._buf[:n]
        self._buf = self._buf[n:]
        return n
