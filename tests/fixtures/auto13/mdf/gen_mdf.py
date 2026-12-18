"""Builds the small MDF 4 fixtures of this directory (python 3, no dependencies): `python gen_mdf.py <outdir>`.

A hand-written writer of the ASAM MDF 4.1 block layout (the layout as implemented by asammdf). Every channel group has a
master channel (float64, time) and one value channel (uint16); a record is 10 bytes (11 with a one-byte record id).
"""

from __future__ import annotations

import struct
import sys
import zlib
from pathlib import Path

REC = 10
T0 = 1_700_000_000_000_000_000


def block(ident: bytes, links: list[int], data: bytes) -> bytes:
    head = struct.pack("<4s4xQQ", ident, 24 + 8 * len(links) + len(data), len(links))
    return head + b"".join(struct.pack("<Q", x) for x in links) + data


class File:
    def __init__(self) -> None:
        self.buf = bytearray(64)

    def add(self, blk: bytes) -> int:
        self.buf += b"\0" * (-len(self.buf) % 8)
        pos = len(self.buf)
        self.buf += blk
        return pos

    def patch(self, pos: int, link: int, value: int) -> None:
        struct.pack_into("<Q", self.buf, pos + 24 + 8 * link, value)

    def tx(self, text: str) -> int:
        return self.add(block(b"##TX", [], text.encode() + b"\0"))

    def md(self, xml: str) -> int:
        return self.add(block(b"##MD", [], xml.encode() + b"\0"))


def group_records(n: int, k: int, rid: int | None = None) -> list[bytes]:
    pre = bytes([rid]) if rid is not None else b""
    return [pre + struct.pack("<dH", i * 0.01, (i * (k + 3)) % 65536) for i in range(n)]


def dz(raw: bytes, transposed: bool, cols: int) -> bytes:
    if transposed:
        rows = len(raw) // cols
        mat = b"".join(raw[c:rows * cols:cols] for c in range(cols)) + raw[rows * cols:]
        z = zlib.compress(mat)
        return block(b"##DZ", [], struct.pack("<2sBBIQQ", b"DT", 1, 0, cols, len(raw), len(z)) + z)
    z = zlib.compress(raw)
    return block(b"##DZ", [], struct.pack("<2sBBIQQ", b"DT", 0, 0, 0, len(raw), len(z)) + z)


def cn_data(ctype: int, sync: int, dtype: int, byte_off: int, bits: int) -> bytes:
    return struct.pack("<BBBBIIIIBBH6d", ctype, sync, dtype, 0, byte_off, bits, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)


def build(groups: list[int], *, version: int = 410, mode: str = "dt", split: int = 0, unfin: int = 0,
          unsorted: bool = False, cg_flags: tuple[int, ...] = ()) -> bytes:
    """``groups``: records per channel group. ``mode``: dt (plain blocks), dz (deflate), dzt (transposed deflate). ``split``:
    records per data block (a DL list, under an HL for compressed data). ``unfin``: id_unfin_flags: 1 counts are zero, 4 the
    last DT has only its header as length (its data run to the end of the file), 16 the last DL lists no data block (they follow it).
    ``unsorted``: every group in one data group, records led by a one-byte record id."""
    f = File()
    hd = f.add(block(b"##HD", [0, 0, 0, 0, 0, 0], struct.pack("<QhhBBBxdd", T0, 60, 0, 2, 0, 0, 0.0, 0.0)))
    fh_md = f.md("<FHcomment><TX>created</TX><tool_id>acmelog</tool_id><tool_vendor>Acme</tool_vendor>"
                 "<tool_version>1.2</tool_version></FHcomment>")
    fh = f.add(block(b"##FH", [0, fh_md], struct.pack("<QhhB3x", T0, 60, 0, 2)))
    hd_md = f.md("<HDcomment><TX>fixture file</TX></HDcomment>")
    f.patch(hd, 1, fh)
    f.patch(hd, 5, hd_md)
    plans = [(list(range(len(groups))), groups)] if unsorted else [([i], [n]) for i, n in enumerate(groups)]
    dgs: list[tuple[int, list[bytes], int]] = []
    for idxs, ns in plans:
        cgs = []
        for j, (gi, n) in enumerate(zip(idxs, ns)):
            unit = f.tx("km/h")
            cn2 = f.add(block(b"##CN", [0, 0, f.tx(f"Value{gi}"), 0, 0, 0, unit, 0], cn_data(0, 0, 0, 8, 16)))
            cn1 = f.add(block(b"##CN", [cn2, 0, f.tx("t"), 0, 0, 0, 0, 0], cn_data(2, 1, 4, 0, 64)))
            fl = cg_flags[gi] if gi < len(cg_flags) else 0
            cgs.append(f.add(block(b"##CG", [0, cn1, f.tx(f"Group{gi}"), 0, 0, 0],
                                   struct.pack("<QQHHIII", j + 1 if unsorted else 0, 0 if unfin & 1 else n, fl, 0, 0, REC, 0))))
        for a, b in zip(cgs, cgs[1:]):
            f.patch(a, 0, b)
        dg = f.add(block(b"##DG", [0, cgs[0], 0, 0], struct.pack("<B7x", 1 if unsorted else 0)))
        if unsorted:  # records of the groups interleaved in rounds, each led by its record id
            lists = [group_records(n, gi, j + 1) for j, (gi, n) in enumerate(zip(idxs, ns))]
            recs = [lst[r] for r in range(max(ns)) for lst in lists if r < len(lst)]
        else:
            recs = group_records(ns[0], idxs[0])
        dgs.append((dg, recs, len(recs[0])))
    for (a, _r, _s), (b, _r2, _s2) in zip(dgs, dgs[1:]):
        f.patch(a, 0, b)
    f.patch(hd, 0, dgs[0][0])
    # the data blocks come last, so that an unfinalized file ends in its open DT block
    for n_dg, (dg, recs, rsize) in enumerate(dgs):
        per = split or len(recs)
        parts = [b"".join(recs[i:i + per]) for i in range(0, len(recs), per)]
        last_dg = n_dg == len(dgs) - 1
        addrs: list[int] = []
        dl = hl = 0
        if mode != "dt" or len(parts) > 1:  # the list block precedes the data blocks it lists (its links are patched below)
            if mode != "dt":
                hl = f.add(block(b"##HL", [0], struct.pack("<HB5x", 0, 1 if mode == "dzt" else 0)))
            dl = f.add(block(b"##DL", [0] * (1 + len(parts)), struct.pack("<B3xIQ", 1, len(parts), per * rsize)))
            if hl:
                f.patch(hl, 0, dl)
        for i, part in enumerate(parts):
            if mode == "dt":
                if unfin & 4 and last_dg and i == len(parts) - 1:
                    addrs.append(f.add(block(b"##DT", [], b"")))  # open block: only the header counted in its length
                    f.buf += part
                else:
                    addrs.append(f.add(block(b"##DT", [], part)))
            else:
                addrs.append(f.add(dz(part, mode == "dzt", rsize)))
        if mode == "dt" and len(addrs) == 1:
            f.patch(dg, 2, addrs[0])
            continue
        listed = [] if unfin & 16 else addrs
        for i, a in enumerate(listed):
            f.patch(dl, 1 + i, a)
        f.patch(dg, 2, hl or dl)
    ident = struct.pack("<8s8s8sIH30sHH", b"MDF     ", f"{version // 100}.{version % 100:02d}".ljust(8).encode(), b"acmelog ",
                        0, version, b"\0" * 30, unfin, 0)
    f.buf[0:64] = ident
    return bytes(f.buf)


VARIANTS = {
    "plain.mf4": dict(groups=[300, 120]),
    "split.mf4": dict(groups=[300, 120], split=64),
    "deflate.mf4": dict(groups=[300, 120], mode="dz", split=64),
    "transposed.mf4": dict(groups=[300, 120], mode="dzt", split=64),
    "unsorted.mf4": dict(groups=[90, 40, 25], unsorted=True),
    "unsorted_dzt.mf4": dict(groups=[90, 40, 25], unsorted=True, mode="dzt", split=32),
    "unfin_dt.mf4": dict(groups=[300, 120], unfin=1 | 4),
}

if __name__ == "__main__":
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    for name, kw in VARIANTS.items():
        (out / name).write_bytes(build(**kw))



