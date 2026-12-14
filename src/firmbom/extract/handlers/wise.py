"""Wise Installer (Wise Installation System 6-9) ``setup.exe``: a small PE stub followed by a ZIP-like file stream.

Layout. The overlay starts with a short header (sizes, fonts, the dialog title), then one ``PK\\x03\\x04`` record per
stored item: the flag word is 0x8000 and the data is raw deflate, so the records chain exactly
(``next = header + 30 + name length + extra length + compressed size``). The first items are dialog bitmaps, then
the compiled installation script (a record with no name and no entry in the central directory), the Wise runtime
DLL (``WISE0001.DLL``) and the installed files. A standard ZIP central directory closes the file; it names the
items by leaf name only (``PHP4TS.DLL``, ``FILE0003.DAT``).

The script is a sequence of opcodes. Its *install file* records hold ``deflate start, deflate end`` (both relative
to the first installed file's record), DOS date and time, the inflated size, and the CRC-32, followed by the
destination path (``%MAINDIR%\\lib\\x.dll``). Records are matched to stored items by CRC, size and offset, which
gives the files their install paths. The rest of the script (dialogs, registry writes, conditions) is not decoded:
files the script does not place keep their stored names under ``_wise/``. When no script is found the files keep
their stored names and the script is reported as unread.
"""

from __future__ import annotations

import re
import struct
import zlib
from collections import Counter

from ..base import Handler, NotThisFormat, read_at
from ..pe_util import PeLayout

LOCAL = struct.Struct("<4sHHHHHIIIHH")
MAX_ENTRIES = 100_000
MAX_SCRIPT = 8 << 20
STUB_SEARCH = 1 << 18


class Rec:
    __slots__ = ("off", "flags", "method", "crc", "csize", "usize", "name", "total", "data", "src", "dest")

    def __init__(self, off, method, crc, csize, usize, name, total, data, flags=0):
        self.off, self.method, self.crc, self.csize, self.usize = off, method, crc, csize, usize
        self.name, self.total, self.data, self.flags = name, total, data, flags
        self.src = ""  # "local" | "central"
        self.dest = ""


def _local(f, off: int, size: int) -> Rec | None:
    raw = read_at(f, off, LOCAL.size)
    if len(raw) < LOCAL.size:
        return None
    sig, _ver, flags, method, _t, _d, crc, csize, usize, nl, el = LOCAL.unpack(raw)
    if sig != b"PK\x03\x04" or method not in (0, 8):
        return None
    data = off + LOCAL.size + nl + el
    if data + csize > size:
        return None
    name = read_at(f, off + LOCAL.size, nl).decode("latin-1") if nl else ""
    r = Rec(off, method, crc, csize, usize, name, LOCAL.size + nl + el + csize, data, flags)
    r.src = "local"
    return r


def walk_local(f, start: int, size: int) -> list[Rec]:
    out: list[Rec] = []
    pos = start
    while len(out) < MAX_ENTRIES:
        r = _local(f, pos, size)
        if r is None:
            break
        out.append(r)
        pos += r.total
    return out


def central_directory(f, size: int) -> tuple[list[tuple], int] | None:
    """(entries (name, header offset, crc, csize, usize), end of local data) from the EOCD, or None."""
    tail_at = max(0, size - (65535 + 22))
    tail = read_at(f, tail_at, size - tail_at)
    i = tail.rfind(b"PK\x05\x06")
    if i < 0 or len(tail) - i < 22:
        return None
    _s, _d, _cd, _n, total, cdsize, cdoff, _cl = struct.unpack_from("<4sHHHHIIH", tail, i)
    eocd = tail_at + i
    concat = eocd - cdsize - cdoff
    if concat < 0 or total > MAX_ENTRIES:
        return None
    raw = read_at(f, cdoff + concat, cdsize)
    out, p = [], 0
    while p + 46 <= len(raw) and raw[p:p + 4] == b"PK\x01\x02" and len(out) < MAX_ENTRIES:
        (_s, _vm, _vn, _fl, method, _t, _d2, crc, csize, usize, nl, el, cl, _dn, _ia, _ea,
         hoff) = struct.unpack_from("<4sHHHHHHIIIHHHHHII", raw, p)
        name = raw[p + 46:p + 46 + nl].decode("latin-1")
        out.append((name, hoff + concat, crc, csize, usize, method))
        p += 46 + nl + el + cl
    return (out, cdoff + concat) if out else None


def find_wise(f, size: int) -> dict | None:
    try:
        lay = PeLayout(f, size)
    except (ValueError, struct.error):
        return None
    start, end = lay.overlay_start, lay.overlay_end
    if end - start < 64:
        return None
    head = read_at(f, start, 2048)
    k = head.find(b"PK\x03\x04")
    if k < 0 or k > 1024:
        return None
    first = _local(f, start + k, size)
    if first is None or first.flags != 0x8000:
        return None
    stub = read_at(f, 0, min(start, STUB_SEARCH))
    sure = b"WiseMain" in stub or b"Wise0132" in stub or b"WISE" in stub or b"Wise Installation" in stub
    return {"start": start, "first": start + k, "header": head[:k], "stub_marker": sure}


def _cstr(b: bytes, at: int, limit: int = 520) -> str | None:
    end = b.find(b"\0", at, at + limit)
    if end <= at:
        return None
    s = b[at:end]
    if any(c < 32 and c not in (9,) for c in s):
        return None
    return s.decode("latin-1")


def match_script(script: bytes, recs: list[Rec]) -> int:
    """Name the records from the script's install-file entries; returns how many records got a destination."""
    by_crc: dict[int, list[Rec]] = {}
    for r in recs:
        if r.crc:
            by_crc.setdefault(r.crc, []).append(r)
    found: list[tuple[int, int, str, int, int]] = []  # (crc, start, dest, usize, end)
    for crc, cands in by_crc.items():
        pat = struct.pack("<I", crc)
        i = script.find(pat, 36)
        while i != -1:
            usize = struct.unpack_from("<I", script, i - 24)[0]
            start, end = struct.unpack_from("<II", script, i - 36)
            dest = _cstr(script, i + 4)
            if dest and any(c.usize == usize and c.total == end - start for c in cands):
                found.append((crc, start, dest, usize, end))
            i = script.find(pat, i + 1)
    if not found:
        return 0
    votes: Counter = Counter()
    for crc, start, _d, usize, end in found:
        for c in by_crc[crc]:
            if c.usize == usize and c.total == end - start:
                votes[c.off - start] += 1
    if not votes:
        return 0
    base = votes.most_common(1)[0][0]
    by_off = {r.off: r for r in recs}
    n = 0
    for crc, start, dest, usize, end in found:
        r = by_off.get(base + start)
        if r is not None and r.crc == crc and not r.dest:
            r.dest = dest
            n += 1
    return n


def dest_rel(dest: str) -> str:
    s = re.sub(r"%([A-Za-z0-9_]+)%", r"$\1", dest.replace("\\", "/"))
    s = re.sub(r"^[A-Za-z]:/?", "", s)
    return s


def script_title(script: bytes) -> tuple[str | None, str | None]:
    """(product name, version) from the script's APPTITLE variable, substituting simple %VAR% references."""
    title = None
    m = re.search(rb"APPTITLE\x7f([^\x00\x7f]{1,120})\x00", script)
    if m:
        title = m.group(1).decode("latin-1")

        def sub(mm):
            key = re.escape(mm.group(1).encode())
            v = (re.search(rb"\x7f" + key + rb"\x7f([\x20-\x7e]{1,60})\x00", script)
                 or re.search(rb"\x00" + key + rb"\x00([\x20-\x7e]{1,60})\x00", script))
            return v.group(1).decode("latin-1") if v else mm.group(0)

        for _ in range(3):
            title = re.sub(r"%([A-Za-z0-9_]+)%", sub, title)
        if "%" in title:
            title = None
    if title is None:  # the header's dialog title: log path, font, language, title
        runs = re.findall(rb"[\x20-\x7e]{3,120}", script[:700])
        for i, run in enumerate(runs[:-1]):
            if re.search(rb"English|German|French|Spanish|Italian|Dutch|Swedish|Portuguese|Japanese|Deutsch", run):
                title = runs[i + 1].decode("latin-1")
                break
    if not title:
        return None, None
    v = re.match(r"^(.*?)[\s,_-]+[vV]?(\d+(?:\.\d+)+[A-Za-z0-9.]*)\s*$", title)
    if v:
        return v.group(1).strip(), v.group(2)
    return title.strip(), None


def inflate_to(f, rec: Rec, limit: int) -> bytes | None:
    """The item's data, at most ``limit`` bytes; None when the limit would be exceeded or the data is corrupt."""
    f.seek(rec.data)
    left = rec.csize
    if rec.method == 0:
        return f.read(rec.csize) if rec.csize <= limit else None
    d = zlib.decompressobj(-15)
    out = bytearray()
    try:
        while left > 0 and not d.eof:
            chunk = f.read(min(1 << 16, left))
            if not chunk:
                break
            left -= len(chunk)
            while chunk and not d.eof:
                out += d.decompress(chunk, limit + 1 - len(out))
                if len(out) > limit:
                    return None
                chunk = d.unconsumed_tail
        out += d.flush()
    except zlib.error:
        return None
    return bytes(out) if len(out) <= limit else None


read_local = _local


class Wise(Handler):
    name = "wise"
    magics = []
    is_filesystem = False
    carvable = False
    appended = True
    priority = 50

    def probe(self, f, offset, size):
        w = find_wise(f, size)
        return self.match(0, None, wise_start=w["first"]) if w else None

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            w = find_wise(f, size)
            if w is None:
                raise NotThisFormat("no Wise overlay")
            recs = walk_local(f, w["first"], size)
            ctx.meta["installer_format"] = "wise"
            cd = central_directory(f, size)
            by_off = {r.off: r for r in recs}
            if cd:
                for name, off, crc, csize, usize, method in cd[0]:
                    r = by_off.get(off)
                    if r is None:  # the chain broke before this item: take it from the directory
                        r = _local(f, off, size)
                        if r is None or r.off in by_off:
                            continue
                        recs.append(r)
                        by_off[r.off] = r
                    if not r.name:
                        r.name = name
                    r.src = "central"
            if not recs:
                raise NotThisFormat("no Wise items")
            ctx.meta["wise_items"] = len(recs)

            script = None
            for r in recs[:16]:
                if r.src == "local" and not r.name and r.usize <= MAX_SCRIPT:
                    data = inflate_to(f, r, MAX_SCRIPT)
                    if data and (b"APPTITLE" in data or b"MAINDIR" in data):
                        script = data
                        script_rec = r
                        break
            named = 0
            if script is not None:
                named = match_script(script, recs)
                title, ver = script_title(script)
                if title:
                    ctx.meta["installer_name"] = title[:300]
                if ver:
                    ctx.meta["installer_version"] = ver[:100]
                ctx.meta["wise_script"] = "install records read" if named else "install records not matched"
                ctx.add_file("_wise/WiseScript.bin", script)
            else:
                ctx.meta["wise_script"] = "not found"
                ctx.warn("Wise script not found: files keep their stored names, install paths unknown")
                ctx.add_other("_wise/script", "wise-script-unread")
            if script is not None and not named:
                ctx.warn("Wise script not decoded: files keep their stored names, install paths unknown")
                ctx.add_other("_wise/script_records", "wise-script-unread")
            ctx.meta["wise_named_by_script"] = named

            done = 0
            for i, r in enumerate(recs):
                ctx.check()
                if script is not None and r is script_rec:
                    continue
                room = ctx.budget.file_room()[0]
                if r.dest:
                    rel = dest_rel(r.dest)
                else:
                    rel = "_wise/" + (r.name or f"item_{i:05d}.bin")
                data = inflate_to(f, r, room)
                if data is None:
                    ctx.warn(f"{rel}: item unreadable or over budget")
                    ctx.add_other(rel, "wise-item-unreadable")
                    continue
                if len(data) != r.usize or (zlib.crc32(data) & 0xFFFFFFFF) != r.crc:
                    ctx.warn(f"{rel}: size or CRC-32 differs from the item header")
                ctx.add_file(rel, data, meta={"wise_offset": r.off})
                done += 1
            ctx.meta["wise_files"] = done


HANDLERS = [Wise]
