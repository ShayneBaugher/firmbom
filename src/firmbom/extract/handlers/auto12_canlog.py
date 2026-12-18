"""CAN bus logs: Vector BLF (binary), Vector ASC (text), PEAK TRC (text) and SocketCAN ``candump`` logs. Summarised, not
replayed: the log's own text or frames stay in the source file; the node carries which CAN ids were seen on which channel,
how often, and the time span. The id table is how a trace is tied to a CAN database (``dbc``) and to the ECUs of a firmware.

* **BLF** (Vector Binary Logging Format). No vendor specification is public. The layout is the one documented by
  the open C++ library ``vector_blf`` (T. Lorenz) and the Python ``can/io/blf.py`` of python-can (read for the layout
  only; written again here): a 144-byte file header (``LOGG``, header size, application and log versions, file size,
  uncompressed size, object count, start and stop SYSTEMTIME), then objects ``LOBJ`` (header size, header version, object
  size, type) padded to 4 bytes. Type 10 is a log container (compression 0 stored, 2 zlib; declared inflated size); the
  CAN objects (1, 86 message, 73 error frame, 100 and 101 CAN FD) sit inside the inflated stream and may span container
  borders. The header's file size and every container's declared inflated size are checked against what is read.
* **ASC** (Vector text trace): ``date ...`` / ``base hex|dec  timestamps absolute|relative`` header, then
  ``<time> <channel> <id>[x] Rx|Tx d <dlc> <bytes>`` lines, ``CANFD`` lines, ``ErrorFrame`` lines.
* **TRC** (PEAK trace, file versions 1.0 to 2.1): ``;$FILEVERSION=`` header (1.0/1.1 have none: recognised by their row
  layout) and one message per row.
* **candump** (can-utils ``-L`` / ``-l`` log): ``(<seconds>) <interface> <id>#<data>``, ``##`` for CAN FD, ``#R`` remote.

Closed: BLF objects that are not CAN (LIN, Ethernet, FlexRay, MOST, text, markers) are counted by type number, not decoded;
no automotive signal decoding happens here (that needs the DBC).
"""

from __future__ import annotations

import os
import re
import struct
import zlib

from ..base import Handler, NotThisFormat, read_at
from .auto13_blfbus import BusAcc

MAX_KEYS = 100_000  # distinct (channel, id) pairs listed
MAX_LINE = 4096
MAX_TEXT_BYTES = 8 << 30
MAX_CONTAINER = 64 << 20  # one log container's inflated size (the writers use 128 KiB)
MAX_INFLATED = 16 << 30
MAX_OBJECT = 16 << 20  # one object inside a container (the largest real ones, Ethernet and MOST packets, are 64 KiB)
BLF_HEADER = struct.Struct("<4sLBBBBBBBBQQLL8H8H")
OBJ_BASE = struct.Struct("<4sHHLL")
_CAN_TYPES = {1: "can", 86: "can", 73: "can_error", 100: "can_fd", 101: "can_fd", 10: "container"}
_ERRFRAME = "error-frame"


class _Acc:
    """Per-(channel, id, id-format) counters plus the log's totals."""

    def __init__(self) -> None:
        self.ids: dict[tuple[str, int, str], list[int]] = {}  # key -> [count, min dlc, max dlc, tx, fd]
        self.frames = 0
        self.errors = 0
        self.fd = 0
        self.remote = 0
        self.other = 0
        self.first: float | None = None
        self.last: float | None = None
        self.channels: set[str] = set()
        self.overflow = False

    def frame(self, ts: float | None, chan: str, can_id: int, ext: bool, dlc: int, tx: bool, fd: bool = False,
              remote: bool = False) -> None:
        self.frames += 1
        self.fd += fd
        self.remote += remote
        self.channels.add(chan)
        self._time(ts)
        key = (chan, can_id, "ext" if ext else "std")
        row = self.ids.get(key)
        if row is None:
            if len(self.ids) >= MAX_KEYS:
                self.overflow = True
                return
            row = self.ids[key] = [0, dlc, dlc, 0, 0]
        row[0] += 1
        row[1] = min(row[1], dlc)
        row[2] = max(row[2], dlc)
        row[3] += tx
        row[4] += fd

    def error(self, ts: float | None, chan: str | None = None) -> None:
        self.errors += 1
        if chan is not None:
            self.channels.add(chan)
        self._time(ts)

    def _time(self, ts: float | None) -> None:
        if ts is None:
            return
        self.first = ts if self.first is None else min(self.first, ts)
        self.last = ts if self.last is None else max(self.last, ts)

    def table(self) -> bytes:
        lines = ["channel\tid\tformat\tcount\tdlc\ttx\tfd"]
        for (chan, cid, kind), (n, lo, hi, tx, fd) in sorted(self.ids.items(), key=lambda kv: (kv[0][0], kv[0][2], kv[0][1])):
            lines.append(f"{chan}\t{cid:#x}\t{kind}\t{n}\t{lo}" + (f"-{hi}" if hi != lo else "") + f"\t{tx}\t{fd}")
        return ("\n".join(lines) + "\n").encode()

    def publish(self, ctx, prefix: str) -> None:
        ctx.meta.update({f"{prefix}_frames": self.frames, f"{prefix}_error_frames": self.errors,
                         f"{prefix}_fd_frames": self.fd, f"{prefix}_remote_frames": self.remote,
                         f"{prefix}_channels": sorted(self.channels, key=lambda c: (len(c), c))[:64],
                         f"{prefix}_ids": len(self.ids)})
        if self.first is not None:
            ctx.meta[f"{prefix}_first_time"] = round(self.first, 6)
            ctx.meta[f"{prefix}_last_time"] = round(self.last, 6)
        ctx.add_file("ids.txt", self.table())
        if self.overflow:
            ctx.warn(f"{prefix}: more than {MAX_KEYS} distinct ids; the table lists the first {MAX_KEYS}")


# --------------------------------------------------------------------------------------------- BLF
def _blf_header(buf: bytes):
    if len(buf) < BLF_HEADER.size:
        return None
    h = BLF_HEADER.unpack_from(buf)
    if h[0] != b"LOGG" or not 144 <= h[1] <= 4096:
        return None
    return h


def _systemtime(t) -> str | None:
    y, mo, _wd, d, hh, mi, ss, ms = t
    if not (1980 <= y <= 2200 and 1 <= mo <= 12 and 1 <= d <= 31 and hh < 24 and mi < 60 and ss < 61 and ms < 1000):
        return None
    return f"{y:04d}-{mo:02d}-{d:02d}T{hh:02d}:{mi:02d}:{ss:02d}.{ms:03d}"


class Blf(Handler):
    name = "blf"
    magics = [(0, b"LOGG")]
    priority = 45

    def probe(self, f, offset, size):
        head = read_at(f, offset, 8192)
        h = _blf_header(head)
        if h is None:
            return None
        size_decl, hsize = h[10], h[1]
        if size_decl < hsize:
            return None
        if size - offset > hsize and head[hsize:hsize + 4] != b"LOBJ":
            return None
        # the declared file size is the log's own end: used as the length only when it fits (a trailing byte is tolerated)
        return self.match(offset, size_decl if size_decl <= size - offset else None)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(offset)
            head = f.read(8192)
            h = _blf_header(head)
            if h is None:
                raise NotThisFormat("no BLF file header")
            hsize = h[1]
            remaining = max(0, os.path.getsize(src) - offset)
            avail = remaining if length is None else min(length, remaining)
            acc = _Acc()
            types: dict[int, int] = {}
            state = {"inflated": 0, "containers": 0, "bad": 0, "objects": 0, "pending": b"", "mismatch": 0, "bus": BusAcc(acc)}
            pos = hsize
            consumed = hsize
            f.seek(offset + hsize)
            while True:
                ctx.check()
                base = f.read(OBJ_BASE.size)
                if len(base) < OBJ_BASE.size:
                    if base.strip(b"\0"):
                        ctx.warn("blf: trailing bytes after the last object")
                    break
                sig, _hs, _hv, osize, otype = OBJ_BASE.unpack(base)
                if sig != b"LOBJ" or osize < OBJ_BASE.size or (avail is not None and pos + osize > avail):
                    ctx.warn(f"blf: object at offset {pos} is damaged or cut off; the walk stops")
                    state["bad"] += 1
                    break
                body = f.read(osize - OBJ_BASE.size)
                if len(body) < osize - OBJ_BASE.size:
                    ctx.warn(f"blf: object at offset {pos} is cut off ({len(body)} of {osize - OBJ_BASE.size} body bytes)")
                    state["bad"] += 1
                    break
                pad = osize % 4
                f.read(pad)
                pos += osize + pad
                consumed = pos
                state["objects"] += 1
                if otype == 10:
                    self._container(body, state, types, acc, ctx)
                else:  # a top-level object outside a container (uncommon): the same object parser
                    self._objects(base + body, 0, state, types, acc, ctx)
        if state["pending"].strip(b"\0"):
            ctx.warn("blf: an object at the end of the inflated stream is cut off")
        decl_size = h[10]
        sizes = "verified" if decl_size == consumed else f"mismatch (header {decl_size}, read {consumed})"
        if decl_size != consumed:
            ctx.warn(f"blf: header declares a file size of {decl_size}, the objects end at {consumed}")
        if length is None or consumed <= length:
            ctx.consumed = consumed
        counted = sum(types.values())
        ctx.meta.update(blf_application=h[2], blf_application_version=f"{h[3]}.{h[4]}.{h[5]}",
                        blf_log_version=f"{h[6]}.{h[7]}.{h[8]}.{h[9]}", blf_file_size=sizes,
                        blf_declared_objects=h[12], blf_objects=counted, blf_containers=state["containers"],
                        blf_container_errors=state["bad"],
                        blf_object_types={f"{t}": n for t, n in sorted(types.items())})
        for key, val in (("blf_start", _systemtime(h[14:22])), ("blf_stop", _systemtime(h[22:30]))):
            if val:
                ctx.meta[key] = val
        if state["mismatch"]:
            ctx.meta["blf_container_size_mismatches"] = state["mismatch"]
        acc.publish(ctx, "blf")
        state["bus"].publish(ctx)
        ctx.add_file("summary.txt", ("\n".join(f"{k}\t{v}" for k, v in ctx.meta.items()) + "\n").encode())

    def _container(self, body, state, types, acc, ctx):
        if len(body) < 16:
            state["bad"] += 1
            ctx.warn("blf: log container too short")
            return
        method, declared = struct.unpack_from("<H6xL", body)
        data = body[16:]
        state["containers"] += 1
        if declared > MAX_CONTAINER:
            state["bad"] += 1
            ctx.warn(f"blf: a log container declares {declared} inflated bytes; skipped")
            return
        if method == 0:
            raw = data
        elif method == 2:
            d = zlib.decompressobj()
            try:
                raw = d.decompress(data, declared + 1)
            except zlib.error as ex:
                state["bad"] += 1
                ctx.warn(f"blf: a log container does not inflate ({ex}); skipped")
                return
            if d.unconsumed_tail:
                state["bad"] += 1
                ctx.warn("blf: a log container inflates to more than it declares; skipped")
                return
        else:
            state["bad"] += 1
            ctx.warn(f"blf: log container with unknown compression method {method}; skipped")
            return
        if len(raw) != declared and method == 2:
            state["mismatch"] += 1
            ctx.warn(f"blf: a log container declares {declared} inflated bytes and holds {len(raw)}")
        state["inflated"] += len(raw)
        if state["inflated"] > MAX_INFLATED:
            raise NotThisFormat("inflated BLF content exceeds the limit")
        buf = state["pending"] + raw
        state["pending"] = b""
        end = self._objects(buf, 0, state, types, acc, ctx)
        state["pending"] = buf[end:]

    def _objects(self, buf, pos, state, types, acc, ctx) -> int:
        """Walk the objects in ``buf`` from ``pos``; returns the offset of the first incomplete object (or the end)."""
        n = len(buf)
        while pos + OBJ_BASE.size <= n:
            if buf[pos:pos + 4] != b"LOBJ":
                nxt = buf.find(b"LOBJ", pos, pos + 12)  # padding between objects (up to 8 zero bytes seen from writers)
                if nxt < 0:
                    if buf[pos:].strip(b"\0"):
                        ctx.warn("blf: bytes that are not an object inside a container; the rest is skipped")
                    return n
                pos = nxt
                continue
            _s, hsz, hver, osize, otype = OBJ_BASE.unpack_from(buf, pos)
            if osize < OBJ_BASE.size:
                ctx.warn(f"blf: object of size {osize} inside a container; the rest is skipped")
                return n
            if osize > MAX_OBJECT:  # would hold every later container in memory while waiting for its end
                state["bad"] += 1
                ctx.warn(f"blf: object of {osize} bytes inside a container (limit {MAX_OBJECT}); the rest is skipped")
                return n
            if pos + osize > n:
                return pos
            types[otype] = types.get(otype, 0) + 1
            if otype in (1, 86, 73, 100, 101) and hver in (1, 2):
                self._can(buf, pos, osize, otype, hver, acc)
            else:
                state["bus"].add(otype, buf, pos, osize, hver)
            pos += osize
            ctx.check()
        return pos

    @staticmethod
    def _can(buf, pos, osize, otype, hver, acc) -> None:
        hdr = pos + OBJ_BASE.size
        try:
            if hver == 1:
                flags, _c, _v, stamp = struct.unpack_from("<LHHQ", buf, hdr)
                hdr += 16
            else:
                flags, _st, _v, stamp = struct.unpack_from("<LBxHQ8x", buf, hdr)
                hdr += 24
            ts = stamp * (1e-5 if flags == 1 else 1e-9)
            end = pos + osize
            if otype in (1, 86):
                chan, fl, dlc, cid, _d = struct.unpack_from("<HBBL8s", buf, hdr)
                if hdr + 16 > end:
                    return
                rtr = bool(fl & 0x80)
                acc.frame(ts, str(chan), cid & 0x1FFFFFFF, bool(cid & 0x80000000), 0 if rtr else min(dlc, 8), not fl & 1,
                          remote=rtr)
            elif otype == 73:
                chan = struct.unpack_from("<H", buf, hdr)[0]
                acc.error(ts, str(chan))
            elif otype == 100:
                chan, fl, dlc, cid, _fl, _bc, fdf, valid = struct.unpack_from("<HBBLLBBB", buf, hdr)
                acc.frame(ts, str(chan), cid & 0x1FFFFFFF, bool(cid & 0x80000000), min(valid, 64), not fl & 1, fd=bool(fdf & 1))
            else:
                chan, dlc, valid, _tx, cid, _fl, _flags, _a, _b, _c, _d, _e, direction = struct.unpack_from("<BBBBLLLLLLLHB", buf, hdr)
                acc.frame(ts, str(chan), cid & 0x1FFFFFFF, bool(cid & 0x80000000), min(valid, 64), bool(direction), fd=True)
        except struct.error:
            acc.other += 1


# ------------------------------------------------------------------------------------------ text logs
def _lines(src, offset, length, ctx):
    """Decoded lines of the text (bounded in bytes, long lines cut)."""
    total = 0
    with open(src, "rb") as f:
        f.seek(offset)
        if length is not None:
            f.seek(offset)
        while True:
            raw = f.readline(MAX_LINE)
            if not raw:
                return
            total += len(raw)
            if length is not None and total > length:
                return
            if total > MAX_TEXT_BYTES:
                ctx.warn("can log: text beyond 8 GiB is not read")
                return
            yield raw.decode("latin-1")


def _head_lines(f, offset, n=48):
    raw = read_at(f, offset, 16384)
    if b"\0" in raw[:4096]:
        return None
    if raw[:3] == b"\xef\xbb\xbf":
        raw = raw[3:]
    return raw.decode("latin-1").splitlines()[:n]


_ASC_BASE = re.compile(r"^base\s+(hex|dec)\s+timestamps\s+(absolute|relative)\b", re.I)
_ASC_CAN = re.compile(r"^\s*(\d+(?:\.\d+)?)\s+(\d+)\s+([0-9A-Fa-f]+)(x?)\s+(Rx|Tx)\s+(d|r)(?:\s+([0-9A-Fa-f]+))?", re.I)
_ASC_FD = re.compile(r"^\s*(\d+(?:\.\d+)?)\s+CANFD\s+\d+\s+(?:Rx|Tx)\s", re.I)
_ASC_ERR = re.compile(r"^\s*(\d+(?:\.\d+)?)\s+(\d+)\s+ErrorFrame", re.I)


class Asc(Handler):
    name = "can-asc"
    magics = [(0, b"date "), (0, b"base "), (0, b"\xef\xbb\xbfdate ")]
    carvable = False
    priority = 38

    def probe(self, f, offset, size):
        lines = _head_lines(f, offset)
        if not lines:
            return None
        first = next((i for i, ln in enumerate(lines) if ln.strip()), None)
        if first is None:
            return None
        if not (lines[first].startswith("date ") or _ASC_BASE.match(lines[first])):
            return None
        if not any(_ASC_BASE.match(ln) for ln in lines[:6]):
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        acc = _Acc()
        base = 16
        n = 0
        kinds: dict[str, int] = {}
        date = None
        for ln in _lines(src, offset, length, ctx):
            n += 1
            if n & 4095 == 0:
                ctx.check()
            if n <= 8:
                if ln.startswith("date "):
                    date = ln[5:].strip()
                bm = _ASC_BASE.match(ln.lstrip("﻿"))
                if bm:
                    base = 16 if bm.group(1).lower() == "hex" else 10
                    kinds["timestamps"] = bm.group(2).lower()
            mm = _ASC_CAN.match(ln)
            if mm:
                try:
                    cid = int(mm.group(3), base)
                except ValueError:
                    acc.other += 1
                    continue
                remote = mm.group(6).lower() == "r"
                dlc = 0 if remote else min(int(mm.group(7) or "0", 16), 8)
                acc.frame(float(mm.group(1)), mm.group(2), cid, bool(mm.group(4)), dlc, mm.group(5).lower() == "tx",
                          remote=remote)
                continue
            mm = _ASC_FD.match(ln)
            if mm:
                t = ln.split()
                rest = t[5:]  # [name] brs esi dlc-code length data...
                if len(rest) < 5 or not (rest[0] in ("0", "1") and rest[1] in ("0", "1") and rest[2] in "0123456789abcdefABCDEF"
                                         and rest[3].isdigit()):
                    rest = t[6:]
                    rest = rest if len(rest) >= 4 else []
                try:
                    cid = int(t[4].rstrip("xX"), base)
                    plen = int(rest[3])
                except (ValueError, IndexError):
                    acc.other += 1
                    continue
                acc.frame(float(t[0]), t[2], cid, t[4][-1:] in "xX", min(plen, 64), t[3].lower() == "tx", fd=True)
                continue
            mm = _ASC_ERR.match(ln)
            if mm:
                acc.error(float(mm.group(1)), mm.group(2))
            elif ln.strip() and not ln.lstrip().startswith(("//", "date", "base", "internal", "Begin", "End")):
                acc.other += 1
        if acc.frames == 0 and acc.errors == 0:
            ctx.meta["opened_empty"] = True  # a valid header and no frame: an empty log
        if date:
            ctx.meta["asc_date"] = date
        if "timestamps" in kinds:
            ctx.meta["asc_timestamps"] = kinds["timestamps"]
        ctx.meta["asc_id_base"] = base
        ctx.meta["asc_other_lines"] = acc.other
        acc.publish(ctx, "asc")


# ----------------------------------------------------------------------------------------------- TRC
_TRC_VER = re.compile(r"^;\$FILEVERSION=(\d+)\.(\d+)")
_H = r"[0-9A-Fa-f]"
# row shapes per file version family; each yields (time ms, bus, id, direction, dlc)
_TRC_ROWS = {
    "2": re.compile(rf"^\s*\d+\s+(\d+(?:\.\d+)?)\s+(DT|FD|FB|FE|BI|RR)\s+(?:(\d+)\s+)?({_H}{{3,8}})\s+(Rx|Tx)\s+(?:-\s+)?(\d+)", re.I),
    "13": re.compile(rf"^\s*\d+\)\s+(\d+(?:\.\d+)?)\s+(?:(\d+)\s+)?(Tx|Rx|Warng|Error)\s+({_H}{{3,8}})\s+-?\s*(\d+)", re.I),
    "10": re.compile(rf"^\s*\d+\)\s+(\d+(?:\.\d+)?)\s+({_H}{{3,8}})\s+(\d+)\s", re.I),
}


def _trc_row(ln: str, family: str):
    """(time ms, bus, id, is_tx, dlc) of a data row, or None."""
    mm = _TRC_ROWS[family].match(ln)
    if mm is None:
        return None
    g = mm.groups()
    if family == "2":
        return float(g[0]), g[2] or "1", g[3], g[4].lower() == "tx", int(g[5]), g[1].upper() == "RR"
    rtr = "RTR" in ln[mm.end():].upper()
    if family == "13":
        return float(g[0]), g[1] or "1", g[3], g[2].lower() == "tx", int(g[4]), rtr
    return float(g[0]), "1", g[1], False, int(g[2]), rtr


def _trc_family(version: tuple[int, int] | None, lines: list[str]) -> str | None:
    if version is not None:
        if version[0] == 2:
            return "2"
        if version == (1, 3):
            return "13"
        if version[0] == 1 and version[1] in (1, 2):
            return "13"
        return "10" if version == (1, 0) else None
    for fam in ("10", "13"):
        rows = [r for r in (_trc_row(ln, fam) for ln in lines if not ln.startswith(";")) if r]
        if len(rows) >= 2:
            return fam
    return None


class Trc(Handler):
    name = "can-trc"
    magics = [(0, b";$FILEVERSION="), (0, b";##"), (0, b"; "), (0, b";-"), (0, b";\r"), (0, b";\n"), (0, b"\xef\xbb\xbf;")]
    carvable = False
    priority = 38

    def probe(self, f, offset, size):
        lines = _head_lines(f, offset, 64)
        if not lines or not lines[0].lstrip("﻿").startswith(";"):
            return None
        ver = None
        for ln in lines[:8]:
            vm = _TRC_VER.match(ln.lstrip("﻿"))
            if vm:
                ver = (int(vm.group(1)), int(vm.group(2)))
                break
        fam = _trc_family(ver, lines)
        if fam is None:
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        acc = _Acc()
        ver = None
        start = None
        fam = None
        n = 0
        with open(src, "rb") as f:
            head = (_head_lines(f, offset, 200) or [])
        for ln in head[:12]:
            vm = _TRC_VER.match(ln.lstrip("﻿"))
            if vm:
                ver = (int(vm.group(1)), int(vm.group(2)))
        fam = _trc_family(ver, head)
        if fam is None:
            raise NotThisFormat("no PEAK trace rows")
        for ln in _lines(src, offset, length, ctx):
            n += 1
            if n & 4095 == 0:
                ctx.check()
            ln = ln.lstrip("﻿")
            if ln.startswith(";"):
                if ln.startswith(";$STARTTIME="):
                    start = ln.split("=", 1)[1].strip()
                continue
            if not ln.strip():
                continue
            row = _trc_row(ln, fam)
            if row is None:
                acc.other += 1
                continue
            ms, bus, hid, tx, dlc, rtr = row
            try:
                cid = int(hid, 16)
            except ValueError:
                acc.other += 1
                continue
            if cid == 0xFFFFFFFF:  # a bus status row, not a frame
                acc.other += 1
                continue
            acc.frame(ms / 1000.0, bus, cid, len(hid) > 4 or cid > 0x7FF, 0 if rtr else min(dlc, 8), tx, remote=rtr)
        if acc.frames == 0:
            ctx.meta["opened_empty"] = True
        if ver:
            ctx.meta["trc_version"] = f"{ver[0]}.{ver[1]}"
        if start:
            ctx.meta["trc_start_time"] = start
        ctx.meta["trc_other_lines"] = acc.other
        acc.publish(ctx, "trc")


# -------------------------------------------------------------------------------------------- candump
_CD = re.compile(r"^\((\d+(?:\.\d+)?)\)\s+([A-Za-z0-9_.-]{1,32})\s+([0-9A-Fa-f]{3}|[0-9A-Fa-f]{8})(#{1,2})([0-9A-Fa-f.R]*)(?:\s+([RT]))?\s*$")
_HEXDOT = re.compile(r"[0-9A-Fa-f.]*")


def _cd_frame(ln: str):
    mm = _CD.match(ln)
    if mm is None:
        return None
    ts, chan, hid, sharp, rest, direction = mm.groups()
    fd = sharp == "##"
    rtr = rest.startswith("R") and not fd
    if rtr:
        rest = rest[1:]  # "R" may be followed by the requested length
        return float(ts), chan, int(hid, 16), len(hid) == 8, 0, False, True, direction == "T"
    if fd:  # one flags nibble comes first
        rest = rest[1:]
    data = rest.replace(".", "")
    if len(data) % 2 or len(data) > 128 or not _HEXDOT.fullmatch(rest):
        return None
    return float(ts), chan, int(hid, 16), len(hid) == 8, len(data) // 2, fd, False, direction == "T"


class Candump(Handler):
    name = "candump"
    magics = [(0, b"(")]
    carvable = False
    priority = 38

    def probe(self, f, offset, size):
        lines = _head_lines(f, offset, 24)
        if not lines:
            return None
        got = [_cd_frame(ln) for ln in lines if ln.strip()]
        if len(got) < 1 or any(g is None for g in got[:8]):
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        acc = _Acc()
        n = 0
        for ln in _lines(src, offset, length, ctx):
            n += 1
            if n & 4095 == 0:
                ctx.check()
            if not ln.strip():
                continue
            fr = _cd_frame(ln.rstrip("\r\n"))
            if fr is None:
                acc.other += 1
                continue
            ts, chan, cid, ext, dlc, fd, rtr, tx = fr
            if ext and cid & 0x20000000:  # SocketCAN error frame
                acc.error(ts, chan)
                continue
            acc.frame(ts, chan, cid, ext, dlc, tx, fd=fd, remote=rtr)
        if acc.frames == 0:
            raise NotThisFormat("no CAN frames")
        ctx.meta["candump_other_lines"] = acc.other
        acc.publish(ctx, "candump")


HANDLERS = [Blf, Asc, Trc, Candump]
