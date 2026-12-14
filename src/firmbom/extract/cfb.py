"""Compound File Binary (OLE2 / CFB) reader: header, DIFAT/FAT, mini-FAT and the directory tree.

Every walk is bounded: chains stop at the number of sectors the file can hold (so a looping FAT ends), the
directory is read at most once per entry, and a stream is never longer than the file.
"""

from __future__ import annotations

import struct
from array import array
from typing import Iterator

from .base import read_at

MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
FREESECT, ENDOFCHAIN, FATSECT, DIFSECT = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD, 0xFFFFFFFC
NOSTREAM = 0xFFFFFFFF
MAX_DIR_ENTRIES = 1 << 20


class CfbError(Exception):
    pass


class Entry:
    __slots__ = ("sid", "name", "type", "left", "right", "child", "clsid", "start", "size")

    def __init__(self, sid: int, raw: bytes, v3: bool):
        nlen = struct.unpack_from("<H", raw, 64)[0]
        nlen = min(max(nlen, 2), 64)
        self.sid = sid
        self.name = raw[:nlen - 2].decode("utf-16-le", "replace")
        self.type = raw[66]
        self.left, self.right, self.child = struct.unpack_from("<III", raw, 68)
        self.clsid = raw[80:96]
        self.start = struct.unpack_from("<I", raw, 116)[0]
        size = struct.unpack_from("<Q", raw, 120)[0]
        self.size = size & 0xFFFFFFFF if v3 else size


class Cfb:
    def __init__(self, f, base: int, size: int):
        """``size``: the bytes available from ``base``."""
        self.f = f
        self.base = base
        hdr = read_at(f, base, 512)
        if len(hdr) < 512 or hdr[:8] != MAGIC:
            raise CfbError("no CFB signature")
        major, byteorder, ssh, msh = struct.unpack_from("<HHHH", hdr, 0x1A)
        if byteorder != 0xFFFE or major not in (3, 4) or ssh not in (9, 12) or msh != 6:
            raise CfbError("implausible CFB header")
        if (major == 3) != (ssh == 9):
            raise CfbError("CFB version and sector size disagree")
        self.v3 = major == 3
        self.ssz = 1 << ssh
        self.msz = 64
        nfat, self.dir_start, _txn, self.cutoff, self.mfat_start, nmfat, difat_start, ndifat = struct.unpack_from(
            "<IIIIIIII", hdr, 0x2C)
        self.nsect = max(0, (size - self.ssz) // self.ssz)
        if not 0 < nfat <= self.nsect or self.cutoff > 1 << 20 or ndifat > self.nsect:
            raise CfbError("CFB sector counts out of range")
        self.size = size
        difat = list(struct.unpack_from("<109I", hdr, 0x4C))
        sec, seen = difat_start, 0
        per = self.ssz // 4 - 1
        while sec < FATSECT and seen < ndifat and len(difat) < nfat + 2 * per:
            data = self._sector(sec)
            if len(data) < self.ssz:
                break
            vals = struct.unpack(f"<{per + 1}I", data)
            difat.extend(vals[:per])
            sec = vals[per]
            seen += 1
        self.fat = array("I")
        for s in difat:
            if len(self.fat) >= nfat * (self.ssz // 4):
                break
            if s >= self.nsect:
                continue
            data = self._sector(s)
            if len(data) < self.ssz:
                raise CfbError("truncated FAT sector")
            self.fat.extend(struct.unpack(f"<{self.ssz // 4}I", data))
        if not self.fat:
            raise CfbError("empty FAT")
        self.entries = self._directory()
        self.root = self.entries[0]
        if self.root.type != 5:
            raise CfbError("no root storage")
        self._mfat: array | None = None
        self._mini: bytes | None = None

    # -- sectors ------------------------------------------------------------------------------
    def _sector(self, sid: int) -> bytes:
        return read_at(self.f, self.base + (sid + 1) * self.ssz, self.ssz)

    def chain(self, start: int) -> list[int]:
        out: list[int] = []
        sec = start
        while sec < FATSECT:
            if sec >= len(self.fat) or sec >= self.nsect or len(out) >= self.nsect:
                raise CfbError("sector chain out of range or looping")
            out.append(sec)
            sec = self.fat[sec]
        return out

    def _directory(self) -> list[Entry]:
        out: list[Entry] = []
        for sec in self.chain(self.dir_start):
            data = self._sector(sec)
            for i in range(0, len(data) - 127, 128):
                out.append(Entry(len(out), data[i:i + 128], self.v3))
                if len(out) >= MAX_DIR_ENTRIES:
                    raise CfbError("too many directory entries")
        if not out:
            raise CfbError("empty directory")
        return out

    # -- streams ------------------------------------------------------------------------------
    def _load_mini(self) -> None:
        if self._mfat is not None:
            return
        mf = array("I")
        for sec in self.chain(self.mfat_start) if self.mfat_start < FATSECT else []:
            data = self._sector(sec)
            mf.extend(struct.unpack(f"<{len(data) // 4}I", data[:len(data) // 4 * 4]))
        self._mfat = mf
        self._mini = b"".join(self._sector(s) for s in self.chain(self.root.start)) if self.root.start < FATSECT else b""

    def iter_stream(self, e: Entry, limit: int | None = None) -> Iterator[bytes]:
        """The stream's bytes in chunks (at most ``limit``)."""
        size = e.size if limit is None else min(e.size, limit)
        if size <= 0:
            return
        if e.size < self.cutoff and e.type != 5:
            self._load_mini()
            assert self._mfat is not None and self._mini is not None
            out = bytearray()
            sec, n = e.start, 0
            while sec < FATSECT and len(out) < size:
                if sec >= len(self._mfat) or n > len(self._mfat):
                    raise CfbError("mini sector chain out of range")
                out += self._mini[sec * 64:sec * 64 + 64]
                sec = self._mfat[sec]
                n += 1
            yield bytes(out[:size])
            return
        left = size
        run_start, run_len = -1, 0
        for sec in self.chain(e.start):
            if left <= 0:
                break
            if run_len and sec == run_start + run_len and run_len < 256:
                run_len += 1
                continue
            if run_len:
                data = read_at(self.f, self.base + (run_start + 1) * self.ssz, run_len * self.ssz)[:left]
                left -= len(data)
                yield data
            run_start, run_len = sec, 1
        if run_len and left > 0:
            yield read_at(self.f, self.base + (run_start + 1) * self.ssz, run_len * self.ssz)[:left]

    def read_stream(self, e: Entry, limit: int = 64 << 20) -> bytes:
        if e.size > limit:
            raise CfbError("stream too large")
        return b"".join(self.iter_stream(e, limit))

    # -- tree ---------------------------------------------------------------------------------
    def children(self, parent: Entry) -> list[Entry]:
        """The entries directly below a storage (walk of its red-black tree, each entry visited once)."""
        out: list[Entry] = []
        seen: set[int] = set()
        stack = [parent.child]
        while stack:
            sid = stack.pop()
            if sid == NOSTREAM or sid >= len(self.entries) or sid in seen:
                continue
            seen.add(sid)
            e = self.entries[sid]
            out.append(e)
            stack.append(e.left)
            stack.append(e.right)
        return out
