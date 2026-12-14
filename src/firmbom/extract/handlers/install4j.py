"""install4j installers (ej-technologies): a native launcher followed by the installer's data.

The PE overlay starts with a block of ``id, length, value`` records (little-endian u32 pairs) that is the
installer's configuration: id 0x65 is the application name (``SoapUI 5.7.2``), 0x7a the main class
(``com.install4j.runtime.installer.Installer``), 0x7d3 the list of bundled files (``i4jruntime.jar;i4jparams.conf;...``).
The data that follows is a zip *without* its end records: ``PK`` local entries whose every byte is XOR-ed with a
single key (0x88 in install4j 5-10), holding the runtime jar, ``i4jparams.conf``, the installed application and
the bundled JRE. Behind it come ordinary zips (the ``.i4j_external_*`` resources, the uninstaller's support files,
the JRE archive). The XOR-ed members are decoded one by one (``install4j/data/<name>``); each plain zip is passed
on as ``archive_<n>.zip`` for the zip handler. The data of a member with a data descriptor (no size in its
header) stops the walk and is reported as unread.
"""

from __future__ import annotations

import re
import struct

from ..base import Handler, NotThisFormat, read_at
from ..pe_util import PeLayout
from .wise import LOCAL, inflate_to, read_local as _local

STUB_SEARCH = 4 << 20
MAX_REGIONS = 64
XOR_SEARCH = 1 << 20


class XorFile:
    """A read-only view of ``f`` with every byte XOR-ed with ``key``."""

    def __init__(self, f, key: int):
        self.f, self.key = f, key
        self._table = bytes(b ^ key for b in range(256))

    def seek(self, pos, whence=0):
        return self.f.seek(pos, whence)

    def tell(self):
        return self.f.tell()

    def read(self, n=-1):
        return self.f.read(n).translate(self._table)


def parse_params(buf: bytes) -> tuple[dict[int, bytes], int] | None:
    """(records, end offset in ``buf``) of the configuration block, or None."""
    for hdr in range(0, 64, 4):
        if hdr + 4 > len(buf):
            break
        count = struct.unpack_from("<I", buf, hdr)[0]
        if not 5 <= count <= 4096:
            continue
        pos = hdr + 4
        recs: dict[int, bytes] = {}
        n = 0
        while n < count + 8 and pos + 8 <= len(buf):
            rid, ln = struct.unpack_from("<II", buf, pos)
            if rid > 0xFFFF or ln > 1 << 20 or pos + 8 + ln > len(buf):
                break
            recs.setdefault(rid, buf[pos + 8:pos + 8 + ln])
            pos += 8 + ln
            n += 1
        if n >= 10 and 0x65 in recs:
            return recs, pos
    return None


def _walk(f, start: int, size: int) -> list:
    out = []
    pos = start
    while len(out) < 200_000:
        r = _local(f, pos, size)
        if r is None or (r.flags & 8 and not r.csize and r.method == 8):
            break
        out.append(r)
        pos += r.total
    return out


def find_xor_region(f, start: int, size: int) -> tuple[int, int] | None:
    """(offset of the first XOR-ed entry, key) in the bytes after the configuration block."""
    win = read_at(f, start, min(XOR_SEARCH, size - start))
    for i in range(len(win) - 8):
        k = win[i] ^ 0x50
        if win[i + 1] ^ k != 0x4B or win[i + 2] ^ k != 0x03 or win[i + 3] ^ k != 0x04:
            continue
        r = _local(XorFile(f, k), start + i, size)
        if r is not None and r.name and r.flags in (0, 8, 0x800, 0x808):
            return start + i, k
    return None


def find_zip_regions(f, start: int, size: int):
    """Plain zips (a local-entry chain closed by a central directory) from ``start``; yields (offset, end)."""
    pos = start
    n = 0
    while pos < size and n < MAX_REGIONS:
        window = read_at(f, pos, 4 << 20)
        if not window:
            return
        i = window.find(b"PK\x03\x04")
        if i < 0:
            pos += max(1, len(window) - 3)
            continue
        at = pos + i
        recs = _walk(f, at, size)
        end = at
        if recs:
            end = recs[-1].off + recs[-1].total
        if recs and read_at(f, end, 4) == b"PK\x01\x02":
            eocd = _find_eocd(f, end, size)
            if eocd is not None:
                n += 1
                yield at, eocd
                pos = eocd
                continue
        pos = at + 4


def _find_eocd(f, start: int, size: int) -> int | None:
    pos = start
    while pos < size:
        buf = read_at(f, pos, (1 << 20) + 22)
        i = buf.find(b"PK\x05\x06")
        if i >= 0 and i + 22 <= len(buf):
            clen = struct.unpack_from("<H", buf, i + 20)[0]
            return min(size, pos + i + 22 + clen)
        if len(buf) <= 22:
            return None
        pos += 1 << 20
    return None


class Install4j(Handler):
    name = "install4j"
    magics = []
    is_filesystem = False
    carvable = False
    appended = True
    priority = 49

    @staticmethod
    def _find(f, size):
        try:
            lay = PeLayout(f, size)
        except (ValueError, struct.error):
            return None
        start, end = lay.overlay_start, lay.overlay_end
        if end - start < 64:
            return None
        head = read_at(f, start, 1 << 16)
        p = parse_params(head)
        if p is None:
            return None
        recs, plen = p
        stub = read_at(f, 0, min(start, STUB_SEARCH))
        if b"install4j" not in stub and b"i4jparams" not in stub and b"com.install4j" not in head[:plen]:
            return None
        return {"start": start, "end": end, "records": recs, "data": start + plen}

    def probe(self, f, offset, size):
        d = self._find(f, size)
        return self.match(0, None, params_end=d["data"]) if d else None

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            d = self._find(f, size)
            if d is None:
                raise NotThisFormat("no install4j configuration block")
            recs = d["records"]
            end = d["end"]
            ctx.meta["installer_format"] = "install4j"
            name = recs[0x65].decode("utf-8", "replace").strip()
            if name:
                v = re.match(r"^(.*?)[\s_-]+[vV]?(\d+(?:\.\d+)+[\w.]*)$", name)
                if v:
                    ctx.meta["installer_name"], ctx.meta["installer_version"] = v.group(1).strip()[:300], v.group(2)[:100]
                else:
                    ctx.meta["installer_name"] = name[:300]
            if recs.get(0x7A):
                ctx.meta["install4j_main_class"] = recs[0x7A].decode("latin-1")[:200]
            if recs.get(0x7D3):
                ctx.meta["install4j_files"] = recs[0x7D3].decode("latin-1")[:500]
            pos = d["data"]
            xr = find_xor_region(f, pos, end)
            done = 0
            if xr is not None:
                xpos, key = xr
                xf = XorFile(f, key)
                recs_x = _walk(xf, xpos, end)
                ctx.meta["install4j_xor_key"] = f"{key:#04x}"
                for r in recs_x:
                    ctx.check()
                    if r.name.endswith(("/", "\\")):
                        continue
                    data = inflate_to(xf, r, ctx.budget.file_room()[0])
                    rel = "install4j/data/" + r.name
                    if data is None:
                        ctx.warn(f"{rel}: unreadable or over budget")
                        ctx.add_other(rel, "install4j-entry-unreadable")
                        continue
                    ctx.add_file(rel, data)
                    done += 1
                pos = (recs_x[-1].off + recs_x[-1].total) if recs_x else xpos
                nxt = read_at(xf, pos, 4)
                if nxt in (b"PK\x01\x02",):  # the (XOR-ed) central directory, skipped
                    e = _find_eocd(xf, pos, end)
                    pos = e if e else pos
                elif pos < end - 64 and read_at(f, pos, 4) != b"PK\x03\x04":
                    pass
            else:
                ctx.warn("install4j: the XOR-ed data stream was not located")
                ctx.add_other("install4j/data", "install4j-data-unread")
            ctx.meta["install4j_entries"] = done
            n = 0
            for at, stop in find_zip_regions(f, pos, end):
                f.seek(at)
                ctx.add_file(f"archive_{n}.zip", f, length=stop - at)
                n += 1
            ctx.meta["install4j_archives"] = n


HANDLERS = [Install4j]

