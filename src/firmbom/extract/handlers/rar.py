"""RAR archives (RAR 1.5-4.x and RAR5): list, extract stored entries, decompress LZ-coded entries in pure Python.

Layout. RAR 1.5-4.x ("Rar!\\x1a\\x07\\x00"): blocks of CRC16, type, flags, size (+ ADD_SIZE data); the main header
(0x73), file headers (0x74), service headers (0x7a) and the end block (0x7b). RAR5 ("Rar!\\x1a\\x07\\x01\\x00"):
blocks of CRC32, vint size, then type/flags/extra/data vints; main (1), file (2), service (3), encryption (4), end (5).

Decoding is in ``extract/rarlz.py`` (RAR 2.0 including multimedia mode, RAR 2.9/3.x with the standard filters and
PPMd text-mode blocks via ``extract/ppmd7.py``, RAR5) and ``extract/rar15.py`` (RAR 1.5). Not decoded, and reported
with the reason (never dropped): non-standard VM filters, PPMd models above the memory cap, and encrypted headers
or entries. Solid archives are decoded as one chain; if one member cannot be decoded the
following members that depend on it are reported. Multi-volume sets are followed through sibling files when the
first volume is read from disk; when a volume is missing the affected entries are reported. ``unrar`` / ``7z`` on
PATH is used only for the entries the Python decoders cannot read.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import struct
import subprocess
import calendar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable
from zlib import crc32

from ..base import Handler, LimitExceeded, NotThisFormat, read_at
from ..rar15 import Rar15
from ..rarlz import Rar2, Rar3, Rar5, RarError, RarUnsupported

SIG3 = b"Rar!\x1a\x07\x00"
SIG5 = b"Rar!\x1a\x07\x01\x00"
MAX_HEADER = 1 << 21
MAX_BLOCKS = 2_000_000
MAX_VOLUMES = 4096
MAX_ENTRY_BYTES = 1 << 30  # an entry larger than this is reported, not decoded in Python
MAX_PACKED_IN_MEMORY = 1 << 30


@dataclass
class Member:
    name: str = ""
    kind: str = "file"  # file | dir | symlink | hardlink | filecopy
    size: int | None = 0
    ver: int = 0  # unpack version: 15, 20, 26, 29, 36, 50
    method: int = 0  # 0 = stored
    solid: bool = False
    crc: int | None = None
    blake: bytes | None = None
    mode: int | None = None
    mtime: int | None = None
    encrypted: bool = False
    split_before: bool = False
    split_after: bool = False
    frags: list = field(default_factory=list)  # (path, offset, length)
    target: str | None = None
    dict_size: int = 0
    ext: bool = False
    service: bool = False


@dataclass
class Volume:
    version: int = 3
    members: list = field(default_factory=list)
    volume: bool = False
    first: bool = True
    more: bool = False
    header_encrypted: bool = False
    end: int = 0  # offset just past the last whole block
    truncated: bool = False
    bad_crc: bool = False
    solid: bool = False


def _dos_time(d: int) -> int | None:
    try:
        date, tm = d >> 16, d & 0xFFFF
        return calendar.timegm((1980 + (date >> 9), (date >> 5) & 15 or 1, date & 31 or 1, tm >> 11,
                                (tm >> 5) & 63, min((tm & 31) * 2, 59)))
    except (ValueError, OverflowError):
        return None


def _vint(b: bytes, pos: int) -> tuple[int, int]:
    v = 0
    for i in range(10):
        if pos + i >= len(b):
            raise ValueError("vint runs past the data")
        c = b[pos + i]
        v |= (c & 0x7F) << (7 * i)
        if not c & 0x80:
            return v, pos + i + 1
    raise ValueError("vint too long")


def _decode_name(raw: bytes, host: int) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("cp437" if host != 3 else "latin-1", "replace")


def _unicode_name(raw: bytes, host: int) -> str:
    """RAR3 name: ``name NUL encoded-unicode`` (flag 0x200)."""
    z = raw.find(b"\0")
    if z < 0:
        return _decode_name(raw, host)
    std, enc = raw[:z], raw[z + 1:]
    if not enc:
        return _decode_name(std, host)
    out: list[str] = []
    high = enc[0]
    p, flags, fbits = 1, 0, 0
    while p < len(enc) and len(out) < 4096:
        if fbits == 0:
            flags = enc[p]
            p += 1
            fbits = 8
            if p >= len(enc):
                break
        t = flags >> 6
        if t == 0:
            out.append(chr(enc[p]))
            p += 1
        elif t == 1:
            out.append(chr(enc[p] + (high << 8)))
            p += 1
        elif t == 2:
            if p + 1 >= len(enc):
                break
            out.append(chr(enc[p] + (enc[p + 1] << 8)))
            p += 2
        else:
            ln = enc[p]
            p += 1
            if ln & 0x80:
                if p >= len(enc):
                    break
                corr = enc[p]
                p += 1
                for _ in range((ln & 0x7F) + 2):
                    i = len(out)
                    out.append(chr(((std[i] if i < len(std) else 0) + corr & 0xFF) + (high << 8)))
            else:
                for _ in range(ln + 2):
                    i = len(out)
                    out.append(chr(std[i]) if i < len(std) else "\0")
        flags = (flags << 2) & 0xFF
        fbits -= 2
    s = "".join(out).encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")
    return s if s else _decode_name(std, host)


# ----------------------------------------------------------------------------------------------- parsing
def parse_rar3(f, path: Path, base: int, end: int) -> Volume:
    v = Volume(version=3)
    try:
        _parse_rar3(f, path, base, end, v)
    except (ValueError, struct.error):
        v.truncated = True
    return v


def _parse_rar3(f, path: Path, base: int, end: int, v: Volume) -> Volume:
    pos = base + 7
    while read_at(f, pos, 7) == SIG3 and pos < base + 4096:  # a doubled marker (archive glued to a copy of itself)
        pos += 7
    for _ in range(MAX_BLOCKS):
        h7 = read_at(f, pos, 7)
        if len(h7) < 7:
            break
        crc, typ, flags, hsize = struct.unpack("<HBHH", h7)
        if hsize < 7 or pos + hsize > end:
            v.truncated = pos + hsize > end and hsize >= 7
            break
        if typ < 0x72 or typ > 0x7B:
            break
        body = read_at(f, pos, hsize)
        if (crc32(body[2:]) & 0xFFFF) != crc and typ in (0x73, 0x7B):
            v.bad_crc = True
        add = 0
        if flags & 0x8000 and hsize >= 11:
            add = struct.unpack_from("<I", body, 7)[0]
        nxt = pos + hsize + add
        if typ == 0x73:
            v.volume = bool(flags & 1)
            v.solid = bool(flags & 8)
            v.first = bool(flags & 0x100) or not flags & 1
            if flags & 0x80:
                v.header_encrypted = True
                v.end = pos + hsize
                return v
        elif typ in (0x74, 0x7A):
            if hsize < 32:
                break
            m = _rar3_file(body, flags, path, pos + hsize, typ == 0x7A)
            if m is not None:
                v.members.append(m)
        elif typ == 0x7B:
            v.more = bool(flags & 1)
            v.end = nxt if nxt <= end else pos + hsize
            return v
        if nxt > end:
            v.truncated = True
            v.end = end
            return v
        pos = nxt
        v.end = pos
    return v


def _rar3_file(body: bytes, flags: int, path: Path, data_pos: int, service: bool) -> Member | None:
    pack, unp, host, fcrc, ftime, ver, method, nlen, attr = struct.unpack_from("<IIBIIBBHI", body, 7)
    off = 32
    if flags & 0x100:
        if len(body) < off + 8:
            return None
        hp, hu = struct.unpack_from("<II", body, off)
        pack |= hp << 32
        unp |= hu << 32
        off += 8
    raw = body[off:off + nlen]
    m = Member(ver=ver, method=method, solid=bool(flags & 0x10), crc=fcrc, size=unp, service=service)
    m.name = _unicode_name(raw, host) if flags & 0x200 else _decode_name(raw, host)
    m.encrypted = bool(flags & 0x04)
    m.split_before = bool(flags & 1)
    m.split_after = bool(flags & 2)
    m.mtime = _dos_time(ftime)
    m.dict_size = 0x10000 << ((flags >> 5) & 7) if (flags & 0xE0) != 0xE0 else 0
    if (flags & 0xE0) == 0xE0:
        m.kind = "dir"
    elif host == 3:
        m.mode = attr & 0xFFFF
        fmt = attr & 0xF000
        if fmt == 0x4000:
            m.kind = "dir"
        elif fmt == 0xA000:
            m.kind = "symlink"
    elif attr & 0x10:
        m.kind = "dir"
    m.method = 0 if method == 0x30 else method
    m.frags = [(path, data_pos, pack)] if pack else []
    return m


def parse_rar5(f, path: Path, base: int, end: int) -> Volume:
    v = Volume(version=5)
    try:
        _parse_rar5(f, path, base, end, v)
    except (ValueError, struct.error):
        v.truncated = True
    return v


def _parse_rar5(f, path: Path, base: int, end: int, v: Volume) -> Volume:
    pos = base + 8
    for _ in range(MAX_BLOCKS):
        head = read_at(f, pos, 14)
        if len(head) < 6:
            break
        try:
            crc = struct.unpack_from("<I", head, 0)[0]
            size, p = _vint(head, 4)
        except ValueError:
            break
        if size == 0 or size > MAX_HEADER or pos + p + size > end:
            v.truncated = size != 0 and size <= MAX_HEADER
            break
        body = read_at(f, pos + p, size)
        if crc32(head[4:p] + body) & 0xFFFFFFFF != crc:
            v.bad_crc = True
            break
        try:
            typ, o = _vint(body, 0)
            flags, o = _vint(body, o)
            extra = data = 0
            if flags & 1:
                extra, o = _vint(body, o)
            if flags & 2:
                data, o = _vint(body, o)
        except ValueError:
            break
        data_pos = pos + p + size
        nxt = data_pos + data
        if typ == 1:
            af, o2 = _vint(body, o)
            v.volume = bool(af & 1)
            v.solid = bool(af & 4)
            v.first = True
            if af & 2:
                vn, o2 = _vint(body, o2)
                v.first = vn == 0
        elif typ == 4:
            v.header_encrypted = True
            v.end = data_pos
            return v
        elif typ in (2, 3):
            try:
                m = _rar5_file(body, o, extra, flags, path, data_pos, data, typ == 3)
            except (ValueError, struct.error):
                m = None
            if m is not None:
                v.members.append(m)
        elif typ == 5:
            ef, _ = _vint(body, o)
            v.more = bool(ef & 1)
            v.end = min(nxt, end)
            return v
        if nxt > end:
            v.truncated = True
            v.end = end
            return v
        pos = nxt
        v.end = pos
    return v


def _rar5_file(body: bytes, o: int, extra: int, bflags: int, path: Path, data_pos: int, data: int,
               service: bool) -> Member:
    ff, o = _vint(body, o)
    unp, o = _vint(body, o)
    attr, o = _vint(body, o)
    m = Member(service=service)
    mtime = None
    if ff & 2:
        mtime = struct.unpack_from("<I", body, o)[0]
        o += 4
    if ff & 4:
        m.crc = struct.unpack_from("<I", body, o)[0]
        o += 4
    ci, o = _vint(body, o)
    host, o = _vint(body, o)
    nlen, o = _vint(body, o)
    m.name = body[o:o + nlen].decode("utf-8", "replace")
    o += nlen
    m.size = None if ff & 8 else unp
    m.ver = 50
    m.method = (ci >> 7) & 7
    m.solid = bool(ci & 0x40)
    cv = ci & 0x3F
    m.ext = cv >= 1
    if cv > 1:
        raise ValueError("unknown RAR5 compression version")
    d = 0x20000 << ((ci >> 10) & 15)
    if cv >= 1:
        d += (d >> 5) * ((ci >> 15) & 31)
    m.dict_size = d
    m.split_before = bool(bflags & 8)
    m.split_after = bool(bflags & 16)
    m.mtime = mtime
    if ff & 1:
        m.kind = "dir"
    if host == 1 and not ff & 1:
        m.mode = attr & 0xFFFF
    elif host == 1:
        m.mode = attr & 0xFFFF
    # extra area
    p = len(body) - extra
    while extra and p < len(body):
        try:
            sz, p2 = _vint(body, p)
            nxt = p2 + sz
            t, q = _vint(body, p2)
        except ValueError:
            break
        if t == 1:
            m.encrypted = True
        elif t == 2:
            ht, q2 = _vint(body, q)
            if ht == 0 and q2 + 32 <= len(body):
                m.blake = body[q2:q2 + 32]
        elif t == 3:
            tf, q2 = _vint(body, q)
            if tf & 2:
                if tf & 1:
                    m.mtime = struct.unpack_from("<I", body, q2)[0]
                else:
                    ft = struct.unpack_from("<Q", body, q2)[0]
                    m.mtime = max(0, ft // 10_000_000 - 11644473600)
        elif t == 5:
            rt, q2 = _vint(body, q)
            _rf, q2 = _vint(body, q2)
            ln, q2 = _vint(body, q2)
            tgt = body[q2:q2 + ln].decode("utf-8", "replace")
            m.target = tgt
            m.kind = {1: "symlink", 2: "symlink", 3: "symlink", 4: "hardlink", 5: "filecopy"}.get(rt, "file")
        p = nxt
    m.frags = [(path, data_pos, data)] if data else []
    return m


def parse_volume(f, path: Path, base: int, end: int) -> Volume:
    sig = read_at(f, base, 8)
    if sig[:7] == SIG3:
        return parse_rar3(f, path, base, end)
    if sig == SIG5:
        return parse_rar5(f, path, base, end)
    raise NotThisFormat("no RAR signature")


# ----------------------------------------------------------------------------------------------- volumes
def volume_name(name: str, step: int, present: Callable[[str], bool]) -> str | None:
    """The name of the volume ``step`` away from ``name`` (``X.part1.rar`` -> ``X.part2.rar``, ``X.rar`` -> ``X.r00`` ->
    ``X.r01`` ... ``X.s00``), when ``present(name)`` says that file exists. A pure function of names: the same rule
    serves files on disk, the sibling names the engine lists, and the members of a container."""
    m = re.search(r"(?i)\.part(\d+)\.rar$", name)
    if m:
        n = int(m.group(1)) + step
        if n < 1:
            return None
        cand = name[:m.start(1)] + str(n).zfill(len(m.group(1))) + name[m.end(1):]
        return cand if present(cand) else None
    if re.search(r"(?i)\.rar$", name):
        if step < 0:
            return None
        cand = name[:-3] + ("R00" if name[-3:].isupper() else "r00")
        return cand if present(cand) else None
    m = re.search(r"(?i)\.([r-z])(\d\d)$", name)
    if m:
        letter, num = m.group(1), int(m.group(2)) + step
        if step > 0 and num > 99:
            letter, num = chr(ord(letter) + 1), 0
            if letter > ("Z" if m.group(1).isupper() else "z"):
                return None
        if step < 0 and num < 0:
            if letter.lower() == "r":
                cand = name[:m.start()] + (".RAR" if letter.isupper() else ".rar")
                return cand if present(cand) else None
            letter, num = chr(ord(letter) - 1), 99
        cand = name[:m.start()] + "." + letter + f"{num:02d}"
        return cand if present(cand) else None
    return None


def _volume_neighbour(path: Path, step: int, names: frozenset[str] | None = None) -> Path | None:
    """The neighbouring volume of ``path``: among ``names`` (the sibling names the engine listed, which never include
    links) when given, else on disk."""
    present = (lambda n: n in names) if names is not None else (lambda n: path.with_name(n).exists())
    cand = volume_name(path.name, step, present)
    return path.with_name(cand) if cand else None


def volume_pattern(name: str) -> str | None:
    """Regular expression for the names beside ``name`` that can be volumes of its set (the handler's
    ``sibling_pattern``): same stem, ``.partN.rar`` or ``.rar`` / ``.rNN``."""
    m = re.search(r"(?i)\.part\d+\.rar$", name)
    if m:
        return re.escape(name[:m.start()]) + r"\.part\d+\.rar"
    m = re.search(r"(?i)\.(rar|[r-z]\d\d)$", name)
    if m:
        return re.escape(name[:m.start()]) + r"\.(?:rar|[r-z]\d\d)"
    return None


def blake2sp(data: bytes) -> bytes:
    def node(depth: int, offset: int, last: bool):
        return hashlib.blake2s(digest_size=32, fanout=8, depth=2, leaf_size=0, node_offset=offset,
                               node_depth=depth, inner_size=32, last_node=last)
    leaves = [node(0, i, i == 7) for i in range(8)]
    for i in range(8):
        for o in range(64 * i, len(data), 512):
            leaves[i].update(data[o:o + 64])
    root = node(1, 0, True)
    for lf in leaves:
        root.update(lf.digest())
    return root.digest()


class _Frags:
    """A readable stream over a member's fragments (one per volume), hashing as it is read."""

    def __init__(self, frags):
        self.frags = list(frags)
        self.i = 0
        self.f = None
        self.left = 0
        self.crc = 0

    def read(self, n: int = -1) -> bytes:
        out = []
        want = n if n >= 0 else 1 << 62
        while want > 0:
            if self.f is None:
                if self.i >= len(self.frags):
                    break
                p, off, ln = self.frags[self.i]
                self.i += 1
                self.f = open(p, "rb")
                self.f.seek(off)
                self.left = ln
            k = min(want, self.left, 1 << 20)
            chunk = self.f.read(k) if k else b""
            if not chunk:
                self.f.close()
                self.f = None
                continue
            self.left -= len(chunk)
            want -= len(chunk)
            self.crc = crc32(chunk, self.crc)
            out.append(chunk)
            if self.left <= 0:
                self.f.close()
                self.f = None
        return b"".join(out)


def _read_frags(frags) -> bytes:
    s = _Frags(frags)
    return s.read()


# ----------------------------------------------------------------------------------------------- handler
class Rar(Handler):
    name = "rar"
    fmt = "rar"
    magics = [(0, SIG3), (0, SIG5)]
    is_filesystem = True
    priority = 55
    uses_source_name = True  # the volumes that follow are the files beside this one
    sibling_pattern = staticmethod(volume_pattern)

    def probe(self, f, offset, size):
        sig = read_at(f, offset, 8)
        if sig[:7] != SIG3 and sig != SIG5:
            return None
        try:
            v = parse_volume(f, Path(getattr(f, "name", "")), offset, size)
        except (NotThisFormat, struct.error, OSError):
            return None
        if v.version == 3:
            if v.end <= offset + 7 and not v.members:
                return None
        elif v.end == 0 and not v.members and not v.header_encrypted:
            # the 8-byte RAR5 signature is distinctive: an archive whose first header is damaged is still reported
            return self.match(offset, None, version=5, damaged=True)
        length = (v.end - offset) if v.end > offset else None
        return self.match(offset, length, version=v.version)

    # -- extraction
    def extract(self, src, offset, length, ctx, m):
        src = Path(src)
        vols: list[Volume] = []
        paths: list[Path] = []
        with open(src, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            end = size if length is None else min(size, offset + length)
            first = parse_volume(f, src, offset, end)
        vols.append(first)
        paths.append(src)
        ctx.meta["rar_version"] = first.version
        if m.info.get("damaged"):
            ctx.add_other("rar-damaged-header", "rar-damaged")
            ctx.warn("RAR5 archive whose first header cannot be read (damaged or deliberately malformed): nothing extracted")
            return
        if first.header_encrypted:
            ctx.add_other("rar-encrypted-headers", "rar-encrypted")
            ctx.warn("RAR archive with encrypted headers: listing and contents need the password (not extracted)")
            ctx.consumed = first.end - offset if first.end > offset else None
            return
        if first.bad_crc and not first.members:
            ctx.warn("RAR header CRC mismatch: the listing may be incomplete")
        whole_file = offset == 0
        if whole_file and not first.first:
            # a continuation volume: its first volume (if next to it) reads the whole set
            prev = _volume_neighbour(src, -1, None if m.info.get("siblings") is None else
                                     frozenset(n for n in m.info["siblings"] if isinstance(n, str)))
            if prev is not None:
                ctx.add_other("rar-continuation-volume", "rar-continuation")
                ctx.warn(f"continuation volume of a multi-volume set; extracted from the first volume ({prev.name})")
                ctx.consumed = first.end - offset
                return
            ctx.warn("continuation volume whose first volume is not present: entries that began earlier are unread")
        cur = src
        last = first
        listed = m.info.get("siblings")  # the engine's list for a scanned input: plain files beside it, never links
        names = None if listed is None else frozenset(n for n in listed if isinstance(n, str)) | {src.name}
        while whole_file and len(vols) < MAX_VOLUMES and (last.more or (last.members and last.members[-1].split_after)):
            nxt = _volume_neighbour(cur, 1, names)
            if nxt is None:
                ctx.warn(f"multi-volume archive: the next volume after {cur.name} is missing; "
                         "entries that continue into it are incomplete")
                break
            try:
                with open(nxt, "rb") as f:
                    f.seek(0, 2)
                    vsize = f.tell()
                    last = parse_volume(f, nxt, 0, vsize)
            except (NotThisFormat, OSError):
                ctx.warn(f"multi-volume archive: {nxt.name} is not a RAR volume")
                break
            vols.append(last)
            paths.append(nxt)
            cur = nxt
        self.extract_volumes(vols, ctx, src, offset)
        ctx.consumed = first.end - offset if first.end > offset else None

    def extract_volumes(self, vols: list[Volume], ctx, src: Path, offset: int) -> None:
        """Members of a set of parsed volumes (their fragments name the files they sit in). ``offset`` is 0 for an archive
        on disk, where an external tool may be asked for what the built-in decoders cannot read, and -1 for a
        volume set held in one file, which no external tool can open."""
        ctx.meta["rar_volumes"] = len(vols)
        for i, v in enumerate(vols):
            if v.header_encrypted:
                ctx.warn(f"volume {i + 1}: encrypted headers")
            if v.truncated:
                ctx.warn(f"volume {i + 1}: truncated archive")
        members = self._merge(vols, ctx)
        self._extract_members(members, vols[0], ctx, src, offset)

    @staticmethod
    def _merge(vols, ctx) -> list[Member]:
        out: list[Member] = []
        for v in vols:
            for mem in v.members:
                if mem.service:
                    continue
                if mem.split_before and out and out[-1].split_after and out[-1].name == mem.name:
                    prev = out[-1]
                    prev.frags += mem.frags
                    prev.split_after = mem.split_after
                    prev.crc = mem.crc
                    if mem.blake:
                        prev.blake = mem.blake
                    continue
                out.append(mem)
        return out

    def _extract_members(self, members, vol0: Volume, ctx, src: Path, offset: int) -> None:
        decoders: dict[str, object] = {}
        chain_ok = True
        unread: list[tuple[Member, str]] = []
        count = 0
        for mem in members:
            ctx.check()
            if mem.service:
                continue
            count += 1
            name = mem.name
            if mem.kind == "dir":
                ctx.add_dir(name, mode=mem.mode)
                continue
            meta = {"mtime": mem.mtime} if mem.mtime else {}
            if mem.encrypted:
                chain_ok = chain_ok and not mem.solid
                self._unread(ctx, mem, "encrypted entry (password needed)", unread, "rar-encrypted")
                continue
            if mem.split_before and not mem.frags:
                self._unread(ctx, mem, "continues from a volume that is not present", unread, "rar-incomplete")
                continue
            if mem.split_after and mem.frags and not self._complete(mem):
                self._unread(ctx, mem, "continues into a volume that is not present", unread, "rar-incomplete")
                chain_ok = chain_ok and not mem.solid
                continue
            if mem.kind in ("hardlink", "filecopy"):
                self._link(ctx, mem, meta)
                continue
            if mem.kind == "symlink" and mem.target is not None:
                ctx.add_symlink(name, mem.target, mode=mem.mode, meta=meta)
                continue
            try:
                data = self._read_member(mem, decoders, chain_ok, ctx)
            except RarUnsupported as e:
                chain_ok = chain_ok and not mem.solid
                self._unread(ctx, mem, f"not decoded: {e}", unread, "rar-unread")
                continue
            except (RarError, struct.error, IndexError, MemoryError) as e:
                chain_ok = False if mem.solid else chain_ok
                self._unread(ctx, mem, f"damaged or unreadable compressed data: {e}", unread, "rar-damaged")
                continue
            except _Skip as e:
                self._unread(ctx, mem, str(e), unread, "rar-unread")
                continue
            if data is None:  # stored: streamed straight into the store
                self._store_stream(ctx, mem, meta)
                continue
            self._verify(ctx, mem, data)
            if mem.kind == "symlink":
                ctx.add_symlink(name, data.decode("utf-8", "replace"), mode=mem.mode, meta=meta)
            else:
                ctx.add_file(name, data, mode=mem.mode, meta=meta)
        if unread:
            self._fallback(ctx, unread, src, offset)
        ctx.meta["rar_entries"] = count
        if unread:
            ctx.meta["rar_unread"] = [{"name": m.name, "why": why} for m, why in unread][:50]

    @staticmethod
    def _complete(mem: Member) -> bool:
        have = sum(fr[2] for fr in mem.frags)
        return False if mem.size is None else (mem.method == 0 and have >= mem.size) or mem.method != 0 and not mem.split_after

    @staticmethod
    def _unread(ctx, mem: Member, why: str, unread: list, label: str) -> None:
        ctx.add_other(mem.name, label)
        ctx.warn(f"{mem.name}: {why}")
        unread.append((mem, why))

    def _link(self, ctx, mem: Member, meta: dict) -> None:
        tgt = (mem.target or "").replace("\\", "/")
        from ..base import norm_rel
        e = ctx.entries.get(norm_rel(tgt))
        if e is not None and e.kind == "file" and e.sha256:
            ctx.add_file(mem.name, ctx.store.path(e.sha256), mode=mem.mode, meta=meta)
        else:
            ctx.add_other(mem.name, f"rar-{mem.kind}")
            ctx.warn(f"{mem.name}: {mem.kind} to {tgt!r} not resolved")

    def _verify(self, ctx, mem: Member, data: bytes) -> None:
        if mem.crc is not None and (crc32(data) & 0xFFFFFFFF) != mem.crc:
            ctx.warn(f"{mem.name}: CRC32 mismatch after extraction")
        elif mem.crc is None and mem.blake is not None and len(data) <= 64 << 20 and blake2sp(data) != mem.blake:
            ctx.warn(f"{mem.name}: BLAKE2sp mismatch after extraction")

    def _store_stream(self, ctx, mem: Member, meta: dict) -> None:
        s = _Frags(mem.frags)
        size = sum(fr[2] for fr in mem.frags)
        if mem.size is not None and mem.size < size:
            size = mem.size
        if mem.kind == "symlink":
            ctx.add_symlink(mem.name, s.read(size).decode("utf-8", "replace"), mode=mem.mode, meta=meta)
            return
        ctx.add_file(mem.name, s, mode=mem.mode, length=size, meta=meta)
        if mem.size is not None and size < mem.size:
            ctx.warn(f"{mem.name}: stored data shorter than the declared size")
        if mem.crc is not None and (s.crc & 0xFFFFFFFF) != mem.crc:
            ctx.warn(f"{mem.name}: CRC32 mismatch after extraction")

    def _read_member(self, mem: Member, decoders: dict, chain_ok: bool, ctx):
        if mem.method == 0:
            return None
        room, _name, _ceil = ctx.budget.file_room()
        size = mem.size
        if size == 0 and not any(fr[2] for fr in mem.frags):
            # an empty file with no packed block: nothing to decode. A solid archive writes a block even for
            # an empty file, and that block carries the Huffman tables of the next member, so it must be read.
            return b""
        if size is not None and (size > room or size > MAX_ENTRY_BYTES):
            raise _Skip(f"unpacked size {size} exceeds the extraction budget")
        if mem.solid and not chain_ok:
            raise RarUnsupported("depends on an earlier solid entry that could not be decoded")
        packed = sum(fr[2] for fr in mem.frags)
        if packed > MAX_PACKED_IN_MEMORY:
            raise _Skip("packed data too large to decode in memory")
        data = _read_frags(mem.frags)
        tick = lambda: ctx.budget.check("time")  # noqa: E731
        limit = min(room, MAX_ENTRY_BYTES)
        if mem.ver < 20:
            dec = decoders.setdefault("1", Rar15())
            return dec.unpack(data, size, mem.solid, limit, tick)
        if mem.ver == 50:
            dec = decoders.setdefault("5", Rar5())
            return dec.unpack(data, size, mem.solid, limit, tick, ext=mem.ext, keep=max(mem.dict_size, 1 << 20))
        if mem.ver in (20, 26):
            dec = decoders.setdefault("2", Rar2())
            return dec.unpack(data, size, mem.solid, limit, tick)
        dec = decoders.setdefault("3", Rar3())
        return dec.unpack(data, size, mem.solid, limit, tick)

    # -- optional external fallback
    def _fallback(self, ctx, unread, src: Path, offset: int) -> None:
        tool = shutil.which("unrar") or shutil.which("7z") or shutil.which("7za") or shutil.which("7zz")
        if not tool or offset != 0:
            return
        wanted = {m.name.replace("\\", "/"): m for m, why in unread if not why.startswith(("encrypted", "continues"))}
        if not wanted:
            return
        tmp = ctx.tempdir()
        out = tmp / "x"
        out.mkdir()
        base = os.path.basename(tool).lower()
        cmd = ([tool, "x", "-idq", "-y", "-p-", "-o+", str(src), str(out) + os.sep] if "unrar" in base
               else [tool, "x", "-y", "-p-", f"-o{out}", str(src)])
        try:
            subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=600, check=False)
        except (OSError, subprocess.SubprocessError):
            return
        for rel, mem in wanted.items():
            p = out.joinpath(*[x for x in rel.split("/") if x and x != ".."])
            if p.is_file() and not p.is_symlink():
                try:
                    ctx.entries.pop(rel, None)
                    ctx.add_file(rel, p, mode=mem.mode)
                    ctx.warn(f"{rel}: read with the external {os.path.basename(tool)} (the built-in decoder could not)")
                except (OSError, LimitExceeded):
                    pass


class _Skip(Exception):
    pass


class RarSfx(Rar):
    """A RAR archive appended to an executable (a self-extractor): the engine asks this handler about executables
    that no other handler claims; the archive must run to the end of the file."""

    name = "rar-sfx"
    magics: list = []
    carvable = False
    priority = 10
    appended = True  # tried by the engine's appended-archive pass on executables
    SCAN_MAX = 64 << 20

    def probe(self, f, offset, size):
        if offset != 0 or size < 4096 or read_at(f, 0, 4)[:2] not in (b"MZ",) and read_at(f, 0, 4) != b"\x7fELF":
            return None
        limit = min(size, self.SCAN_MAX)
        pos = 0
        carry = b""
        while pos < limit:
            chunk = read_at(f, pos, 1 << 20)
            if not chunk:
                break
            buf = carry + chunk
            base = pos - len(carry)
            i = buf.find(b"Rar!\x1a\x07")
            while i >= 0:
                at = base + i
                if at >= 64:
                    m = Rar.probe(self, f, at, size)
                    if m is not None and m.length is not None and at + m.length >= size - 4096:
                        m.handler = self.name
                        m.info["sfx_offset"] = at
                        return m
                i = buf.find(b"Rar!\x1a\x07", i + 1)
            carry = buf[-8:]
            pos += len(chunk)
        return None


HANDLERS = [Rar, RarSfx]

