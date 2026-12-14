"""Minimal bounded PE reader for installer handlers: section table, overlay start and resource lookup."""

from __future__ import annotations

import struct

from .base import read_at

MAX_SECTIONS = 96


class PeLayout:
    def __init__(self, f, size: int):
        mz = read_at(f, 0, 64)
        if len(mz) < 64 or mz[:2] != b"MZ":
            raise ValueError("not an MZ file")
        self.f = f
        self.size = size
        e = struct.unpack_from("<I", mz, 0x3C)[0]
        hdr = read_at(f, e, 24)
        if len(hdr) < 24 or hdr[:4] != b"PE\0\0":
            raise ValueError("no PE header")
        self.machine, nsec, _ts, _sym, _nsym, optsize, _chars = struct.unpack_from("<HHIIIHH", hdr, 4)
        if not 0 < nsec <= MAX_SECTIONS or optsize < 96:
            raise ValueError("implausible PE header")
        opt = read_at(f, e + 24, optsize)
        magic = struct.unpack_from("<H", opt, 0)[0]
        if magic not in (0x10B, 0x20B):
            raise ValueError("bad optional header magic")
        self.pe64 = magic == 0x20B
        dd = 112 if self.pe64 else 96
        self.headers_size = struct.unpack_from("<I", opt, 60)[0]
        ndd = struct.unpack_from("<I", opt, dd - 4)[0]
        self.dirs = [struct.unpack_from("<II", opt, dd + 8 * i) for i in range(min(ndd, 16)) if dd + 8 * i + 8 <= len(opt)]
        raw = read_at(f, e + 24 + optsize, 40 * nsec)
        self.sections: list[tuple[int, int, int, int]] = []  # (rva, virtual size, raw pointer, raw size)
        self.names: list[str] = []
        for i in range(min(nsec, len(raw) // 40)):
            nm, vsize, rva, rsize, rptr = struct.unpack_from("<8sIIII", raw, 40 * i)
            self.names.append(nm.split(b"\0", 1)[0].decode("latin-1"))
            self.sections.append((rva, vsize, rptr, rsize))
        end = self.headers_size
        for _rva, _vs, rptr, rsize in self.sections:
            if rptr and rsize:
                end = max(end, rptr + rsize)
        self.overlay_start = min(end, size)
        # the Authenticode signature (a file offset, not an RVA) sits in the overlay: it is not payload
        self.cert = self.dirs[4] if len(self.dirs) > 4 and self.dirs[4][0] else None
        self.overlay_end = size
        if self.cert and self.overlay_start <= self.cert[0] <= size and self.cert[0] + self.cert[1] >= size - 8:
            self.overlay_end = self.cert[0]

    def rva_to_offset(self, rva: int) -> int | None:
        for srva, vsize, rptr, rsize in self.sections:
            if srva <= rva < srva + max(vsize, rsize):
                off = rptr + rva - srva
                return off if off < self.size else None
        return None

    def find_resource(self, type_id: int, name_id: int | None = None) -> tuple[int, int] | None:
        """(file offset, size) of the first resource of an integer type (and name) id."""
        if len(self.dirs) < 3 or not self.dirs[2][0]:
            return None
        base = self.rva_to_offset(self.dirs[2][0])
        if base is None:
            return None

        def entries(off: int) -> list[tuple[int, int]]:
            head = read_at(self.f, base + off, 16)
            if len(head) < 16:
                return []
            nnamed, nid = struct.unpack_from("<HH", head, 12)
            n = min(nnamed + nid, 4096)
            raw = read_at(self.f, base + off + 16, 8 * n)
            return [struct.unpack_from("<II", raw, 8 * i) for i in range(len(raw) // 8)]

        want = [type_id, name_id, None]
        off = 0
        for level in range(3):
            chosen = None
            for ident, target in entries(off):
                if ident & 0x80000000:
                    continue  # named entry
                if want[level] is None or ident == want[level]:
                    chosen = target
                    break
            if chosen is None:
                return None
            if level < 2:
                if not chosen & 0x80000000:
                    return None
                off = chosen & 0x7FFFFFFF
            else:
                data = read_at(self.f, base + (chosen & 0x7FFFFFFF), 8)
                if len(data) < 8:
                    return None
                rva, sz = struct.unpack("<II", data)
                foff = self.rva_to_offset(rva)
                return (foff, sz) if foff is not None else None
        return None
