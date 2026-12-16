"""ASAM MDF 3.x measurement files (``MDF     3.xx``): named, with their channel groups and channels listed.

Layout: the ASAM MDF 3.3 block definitions (``IDBLOCK`` 64 bytes, then ``HDBLOCK`` -> ``DGBLOCK`` -> ``CGBLOCK`` ->
``CNBLOCK`` chains linked by 32-bit file offsets, ``CCBLOCK`` for the unit, ``TXBLOCK`` for long names) as implemented by
the open-source ``asammdf`` (``v3_blocks.py``, read for the layout only). Per channel: short or long name, unit (from the
conversion block), bit offset / count and data type; per group: record count. The sample data are not read. All block
fields are little-endian; a file declaring big-endian block fields (never seen) is named only.
"""

from __future__ import annotations

import struct

from ..base import Handler, NotThisFormat, Window, read_at

MAX_CHANNELS = 200_000
MAX_GROUPS = 20_000


class Mdf3(Handler):
    name = "mdf3"
    magics = [(0, b"MDF     3.")]
    carvable = False
    priority = 45

    def probe(self, f, offset, size):
        head = read_at(f, offset, 70)
        if len(head) < 68 or head[:8] != b"MDF     " or not head[8:10] == b"3." or head[64:66] != b"HD":
            return None
        return self.match(offset, None)

    @staticmethod
    def _cstr(b: bytes) -> str:
        return " ".join(b.split(b"\0")[0].decode("latin-1").split())

    def _tx(self, f, pos: int, size: int) -> str:
        if not pos or pos + 4 > size:
            return ""
        h = read_at(f, pos, 4)
        if h[:2] != b"TX":
            return ""
        n = struct.unpack_from("<H", h, 2)[0]
        return self._cstr(read_at(f, pos + 4, min(max(n - 4, 0), 4096)))

    @staticmethod
    def _blk(f, pos: int, size: int, ident: bytes, need: int):
        """The block's bytes (``need`` at least) when ``pos`` holds an ``ident`` block that fits the file."""
        if not pos or pos + 4 > size:
            return None
        h = read_at(f, pos, max(need, 4))
        if len(h) < need or h[:2] != ident:
            return None
        return h

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as raw:
            f = Window(raw, offset, length)
            size = f.size()
            head = read_at(f, 0, 64)
            big = struct.unpack_from("<H", head, 24)[0] != 0
            ctx.meta.update(mdf_version=head[8:16].decode("latin-1").strip("\0 "),
                            mdf_program=head[16:24].decode("latin-1").strip("\0 "))
            hd = read_at(f, 64, 20)
            if len(hd) < 20:
                raise NotThisFormat("short header block")
            rows: list[str] = []
            groups = chans = 0
            if big:
                ctx.warn("mdf3: big-endian block fields are not read; the file is named only")
            else:
                groups, chans = self._walk(f, struct.unpack_from("<I", hd, 4)[0], size, ctx, rows)
            ctx.meta["mdf_groups"], ctx.meta["mdf_channels"] = groups, chans
            if rows:
                ctx.add_file("channels.txt", ("\n".join(rows) + "\n").encode("utf-8", "replace"))
            ctx.add_other("measurement-data.mdf3", "mdf3-data")

    def _walk(self, f, dg: int, size: int, ctx, rows: list[str]) -> tuple[int, int]:
        groups = chans = 0
        seen: set[int] = set()
        while dg and dg not in seen and len(seen) < MAX_GROUPS:
            ctx.check()
            seen.add(dg)
            d = self._blk(f, dg, size, b"DG", 24)
            if d is None:
                ctx.warn(f"mdf3: data group at {dg} is damaged; the list stops")
                break
            cg, cgseen = struct.unpack_from("<I", d, 8)[0], set()
            while cg and cg not in cgseen and len(cgseen) < MAX_GROUPS:
                cgseen.add(cg)
                g = self._blk(f, cg, size, b"CG", 26)
                if g is None:
                    ctx.warn(f"mdf3: channel group at {cg} is damaged; the list stops")
                    break
                groups += 1
                rows.append(f"group\t{self._tx(f, struct.unpack_from('<I', g, 12)[0], size)}\t"
                            f"{struct.unpack_from('<I', g, 22)[0]} records")
                cn, cnseen = struct.unpack_from("<I", g, 8)[0], set()
                while cn and cn not in cnseen and chans < MAX_CHANNELS:
                    ctx.check()
                    cnseen.add(cn)
                    c = self._blk(f, cn, size, b"CN", 222)
                    if c is None:
                        ctx.warn(f"mdf3: channel at {cn} is damaged; the list stops")
                        break
                    name = self._cstr(c[26:58])
                    long_name = self._tx(f, struct.unpack_from("<I", c, 218)[0], size)
                    cc = self._blk(f, struct.unpack_from("<I", c, 8)[0], size, b"CC", 42)
                    unit = self._cstr(cc[22:42]) if cc else ""
                    off, bits, dtype = struct.unpack_from("<HHH", c, 186)
                    rows.append(f"channel\t{long_name or name}\t{unit}\tbitoffset={off} bits={bits} datatype={dtype}")
                    chans += 1
                    cn = struct.unpack_from("<I", c, 4)[0]
                cg = struct.unpack_from("<I", g, 4)[0]
            dg = struct.unpack_from("<I", d, 4)[0]
        return groups, chans


HANDLERS = [Mdf3]
