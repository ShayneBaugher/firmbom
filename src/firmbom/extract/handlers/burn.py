"""WiX Burn bundles (``setup.exe`` chained installers): a PE with a ``.wixburn`` section.

The section holds BURN_SECTION_HEADER {magic 0x00F14300, version, bundle GUID, stub size, original checksum,
original signature offset and size, [format (version 2)], container count, container sizes}. The attached
containers (the UX container first, then the payload containers) are CAB files that follow the stub at file
offset ``stub size``, one after the other. Each becomes ``container_<n>.cab`` for the ``cab`` handler; the
bundle manifest inside the UX container (``0``) names the bundle (``Arp`` DisplayName / DisplayVersion /
Publisher), which becomes the product metadata.
"""

from __future__ import annotations

import re
import struct

from ..base import Handler, NotThisFormat, read_at
from ..pe_util import PeLayout
from .cab import Cab

MAGIC = 0x00F14300
MAX_CONTAINERS = 64


def parse_section(f, size: int) -> dict | None:
    try:
        lay = PeLayout(f, size)
    except (ValueError, struct.error):
        return None
    for name, (rva, vsize, rptr, rsize) in zip(lay.names, lay.sections):
        if name != ".wixburn" or rsize < 40:
            continue
        raw = read_at(f, rptr, min(rsize, 4096))
        if len(raw) < 48:  # a section that runs past the end of the file
            return None
        magic, version = struct.unpack_from("<II", raw, 0)
        if magic != MAGIC or version not in (2,):
            return None
        stub, _chk, _sigoff, _sigsize = struct.unpack_from("<IIII", raw, 24)
        pos = 40
        fmt = 0
        if version >= 2:
            fmt = struct.unpack_from("<I", raw, pos)[0]
            pos += 4
        count = struct.unpack_from("<I", raw, pos)[0]
        if not 0 < count <= MAX_CONTAINERS or pos + 4 + 4 * count > len(raw):
            return None
        sizes = list(struct.unpack_from(f"<{count}I", raw, pos + 4))
        off = stub
        out = []
        for s in sizes:
            if off + s > size:
                return None
            out.append((off, s))
            off += s
        return {"stub": stub, "containers": out, "format": fmt}
    return None


class _Collect:
    """Stands in for the context to read small members out of a cabinet."""

    def __init__(self, ctx):
        self._ctx = ctx
        self.meta: dict = {}
        self.consumed = None
        self.files: dict[str, bytes] = {}

    def __getattr__(self, item):
        return getattr(self._ctx, item)

    def add_file(self, name, data=None, **kw):
        if isinstance(data, (bytes, bytearray)) and len(data) <= 4 << 20 and (name == "0" or name.endswith(".xml")):
            self.files[name] = bytes(data)
        return name

    def add_other(self, name, what, **kw):
        return name

    def warn(self, msg):
        pass


def manifest_info(xml: bytes) -> dict[str, str]:
    text = xml.decode("utf-8", "replace")
    out: dict[str, str] = {}
    m = re.search(r"<Arp\b[^>]*>", text)
    if m:
        for key, attr in (("DisplayName", "name"), ("DisplayVersion", "version"), ("Publisher", "vendor")):
            a = re.search(key + r'="([^"]*)"', m.group(0))
            if a:
                out[attr] = a.group(1)
    pk = re.findall(r"<(?:Msi|Exe|Msp|Msu)Package\b[^>]*\bId=\"([^\"]*)\"", text)
    if pk:
        out["packages"] = ", ".join(pk[:30])
    return out


class Burn(Handler):
    name = "burn"
    magics = []
    is_filesystem = False
    carvable = False
    appended = True
    priority = 46

    def probe(self, f, offset, size):
        s = parse_section(f, size)
        return self.match(0, None, containers=len(s["containers"])) if s else None

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            s = parse_section(f, size)
            if s is None:
                raise NotThisFormat("no Burn section")
            ctx.meta.update(installer_format="burn", burn_containers=len(s["containers"]))
            for i, (off, n) in enumerate(s["containers"]):
                ctx.check()
                if read_at(f, off, 4) != b"MSCF":
                    # a signed bundle keeps its certificate table between the containers: the cabinet follows it
                    k = read_at(f, off, 1 << 17).find(b"MSCF\0\0\0\0")
                    if k > 0:
                        off += k
                        n = min(n, size - off)
                f.seek(off)
                if read_at(f, off, 4) != b"MSCF":
                    ctx.warn(f"container {i} is not a cabinet")
                    ctx.add_other(f"container_{i}.bin", "burn-container-unknown")
                    continue
                if i == 0:  # the UX container: read the manifest
                    tmp = ctx.tempdir() / "ux.cab"
                    tmp.write_bytes(read_at(f, off, n))
                    col = _Collect(ctx)
                    try:
                        Cab().extract(tmp, 0, n, col, None)
                    except Exception:  # noqa: BLE001 - the manifest is optional
                        pass
                    info = manifest_info(col.files.get("0") or next(iter(col.files.values()), b""))
                    if info.get("name"):
                        ctx.meta["installer_name"] = info["name"][:300]
                    if info.get("version"):
                        ctx.meta["installer_version"] = info["version"][:100]
                    if info.get("vendor"):
                        ctx.meta["installer_vendor"] = info["vendor"][:300]
                    if info.get("packages"):
                        ctx.meta["burn_packages"] = info["packages"][:500]
                f.seek(off)
                ctx.add_file(f"container_{i}.cab", f, length=n)


HANDLERS = [Burn]
