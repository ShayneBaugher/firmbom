"""Microsoft Compiled HTML Help (``.chm``, ITSF): the files of the help system, read from the directory and, for the
``MSCompressed`` section, from the LZX stream.

Layout (Matthew Russotto's description, http://www.russotto.net/chm/chmformat.html; libmspack ``chmd`` and chmlib read for the
layout only):

* ITSF header (``ITSF``, version 2 or 3, header length 0x58 / 0x60, two header sections ``(offset, length)`` at 0x38; version 3
  adds the content offset at 0x58, version 2 puts the content right after the directory).
* Header section 0 (0x18 bytes: the file's total length at +8); header section 1 is the directory: ``ITSP`` header (0x54 bytes,
  chunk size, first and last listing chunk, chunk count), then the chunks. ``PMGL`` listing chunks hold entries ``encint name
  length, name (UTF-8), encint section, encint offset, encint length`` and end in a quick-reference area; ``PMGI`` index chunks
  only speed up lookups and are skipped.
* Section 0 is stored as is at ``content + offset``. Section 1 (``::DataSpace/NameList`` names it ``MSCompressed``) lives in
  the file ``::DataSpace/Storage/MSCompressed/Content``: an LZX stream (window and reset interval in ``ControlData``, the compressed
  offset of every 32 KiB block in ``Transform/{7FC28940-...}/InstanceData/ResetTable``), decoded by ``codecs/lzx_chm.py``.

A file is opened when its range lies inside its section; the LZX stream must decode to the stated length with every
segment used up. Entries whose names start with ``::`` are the system's own files (name list, control data, reset table) and are
not added. A directory that does not parse, or a section that is not LZX (any other transform, e.g. encryption), is reported
and the plain section-0 files are still opened.
"""

from __future__ import annotations

import struct
from pathlib import Path

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from ..codecs import CodecError, lzx_chm

LZX_GUID = "{7FC28940-9D31-11D0-9B27-00A0C91E9C7C}"
CONTENT = "::DataSpace/Storage/MSCompressed/Content"
CONTROL = "::DataSpace/Storage/MSCompressed/ControlData"
RESET = f"::DataSpace/Storage/MSCompressed/Transform/{LZX_GUID}/InstanceData/ResetTable"
NAMELIST = "::DataSpace/NameList"
TRANSFORMS = "::DataSpace/Storage/MSCompressed/Transform/List"
MAX_ENTRIES = 1 << 20
MAX_CHUNKS = 1 << 20
MAX_NAME = 4096
MAX_RESET_BLOCKS = 1 << 24


def _encint(buf: bytes, pos: int) -> tuple[int, int]:
    v = 0
    for _ in range(10):  # 64 bits take ten 7-bit groups
        if pos >= len(buf):
            raise ValueError("encoded integer cut short")
        b = buf[pos]
        pos += 1
        v = (v << 7) | (b & 0x7F)
        if not b & 0x80:
            return v, pos
    raise ValueError("encoded integer too long")


def _ascii(b: bytes) -> str:
    """Text of a name list or transform list: UTF-16 in Windows-written files, single bytes in some writers."""
    return b.replace(b"\0", b"").decode("latin-1")


class _Header:
    def __init__(self, f, base: int, size: int):
        h = read_at(f, base, 0x60)
        if len(h) < 0x58 or h[:4] != b"ITSF":
            raise NotThisFormat("no ITSF header")
        self.version, hlen = struct.unpack_from("<II", h, 4)
        if self.version not in (2, 3) or hlen != (0x58 if self.version == 2 else 0x60) or len(h) < hlen:
            raise NotThisFormat("unknown ITSF version or header length")
        self.hs0_off, self.hs0_len, self.hs1_off, self.hs1_len = struct.unpack_from("<QQQQ", h, 0x38)
        avail = size - base
        if not (hlen <= self.hs0_off and self.hs0_len >= 0x18 and self.hs0_off + self.hs0_len <= avail
                and self.hs0_off + self.hs0_len <= self.hs1_off and self.hs1_len >= 0x54
                and self.hs1_off + self.hs1_len <= avail):
            raise NotThisFormat("ITSF header sections do not fit the file")
        self.dir_end = self.hs1_off + self.hs1_len
        self.content = struct.unpack_from("<Q", h, 0x58)[0] if self.version == 3 else self.dir_end
        hs0 = read_at(f, base + self.hs0_off, 0x18)
        self.total = struct.unpack_from("<Q", hs0, 8)[0] if len(hs0) >= 16 else 0
        d = read_at(f, base + self.hs1_off, 0x54)
        if len(d) < 0x54 or d[:4] != b"ITSP":
            raise NotThisFormat("no ITSP directory header")
        ver, dlen, _unk, self.chunk, _dens, _depth, _root, self.first, self.last, _m1, self.nchunks = \
            struct.unpack_from("<IIIIIIiiiiI", d, 4)
        if ver != 1 or dlen != 0x54 or not 0x100 <= self.chunk <= 1 << 20 or self.chunk & 3:
            raise NotThisFormat("unknown ITSP header")
        if not 1 <= self.nchunks <= MAX_CHUNKS or self.hs1_off + dlen + self.nchunks * self.chunk > avail:
            raise NotThisFormat("ITSP chunks do not fit the file")
        # some writers state a directory length that covers the ITSP header only: the chunks follow it anyway
        self.dir_end = max(self.dir_end, self.hs1_off + dlen + self.nchunks * self.chunk)
        if self.version == 2:
            self.content = self.dir_end
        if self.content < self.hs1_off + dlen or self.content > avail:
            raise NotThisFormat("ITSF content offset outside the file")
        if not (0 <= self.first <= self.last < self.nchunks) and not self.first == self.last == -1:
            raise NotThisFormat("ITSP listing chunks out of range")


def _entries(f, base: int, hd: _Header, ctx: ExtractContext | None) -> tuple[list[tuple[str, int, int, int]], str | None]:
    """((name, section, offset, length) of every entry of the PMGL chunks in directory order, the reason the listing
    stopped early or None)."""
    out: list[tuple[str, int, int, int]] = []
    try:
        _list_chunks(f, base, hd, ctx, out)
    except ValueError as e:
        return out, str(e)
    return out, None


def _list_chunks(f, base: int, hd: _Header, ctx: ExtractContext | None, out: list) -> None:
    seen_chunks = set()
    if hd.first < 0:
        return
    cur = hd.first
    while 0 <= cur < hd.nchunks and cur not in seen_chunks:
        seen_chunks.add(cur)
        if ctx is not None:
            ctx.check()
        ch = read_at(f, base + hd.hs1_off + 0x54 + cur * hd.chunk, hd.chunk)
        if len(ch) < hd.chunk or ch[:4] != b"PMGL":
            raise ValueError(f"directory chunk {cur} is not a listing chunk")
        free, _unk, _prev, nxt = struct.unpack_from("<IIii", ch, 4)
        end = hd.chunk - free
        if not 20 <= end <= hd.chunk:
            raise ValueError("listing chunk free space out of range")
        pos = 20
        while pos < end:
            n, pos = _encint(ch, pos)
            if n > MAX_NAME or pos + n > end:
                raise ValueError("entry name outside its chunk")
            name = ch[pos:pos + n].decode("utf-8", "replace")
            pos += n
            sec, pos = _encint(ch, pos)
            off, pos = _encint(ch, pos)
            ln, pos = _encint(ch, pos)
            if pos > end:
                raise ValueError("entry runs past its chunk")
            out.append((name, sec, off, ln))
            if len(out) > MAX_ENTRIES:
                raise ValueError("too many entries")
        if cur == hd.last:
            break
        cur = nxt


class Chm(Handler):
    name = "chm"
    fmt = "chm"
    magics = [(0, b"ITSF")]
    priority = 50

    def probe(self, f, offset, size):
        try:
            hd = _Header(f, offset, size)
        except (NotThisFormat, struct.error):
            return None
        length = hd.total if 0 < hd.total <= size - offset else None
        return self.match(offset, length, version=hd.version)

    def extract(self, src: Path, offset: int, length: int | None, ctx: ExtractContext, m: Match) -> None:
        with open(src, "rb") as f:
            f.seek(0, 2)
            end = f.tell() if length is None else min(f.tell(), offset + length)
            hd = _Header(f, offset, end)
            ents, why = _entries(f, offset, hd, ctx)
            if why:
                ctx.warn(f"chm: the directory listing stops early ({why}); {len(ents)} entries read")
            by_name = {n: (s, o, ln) for n, s, o, ln in ents}
            comp = None
            if CONTENT in by_name:
                comp = self._compressed(f, offset, hd, by_name, ctx)
            info = {"version": hd.version, "entries": len(ents), "compressed": comp is not None and comp != "closed"}
            if comp == "closed":
                info["compressed_section"] = "not decoded"
            ctx.meta["chm"] = info
            ctx.consumed = hd.total if 0 < hd.total <= end - offset else None
            self._add_files(f, offset, end, hd, ents, comp, ctx)

    @staticmethod
    def _read_meta(f, base: int, hd: _Header, ent) -> bytes:
        sec, off, ln = ent
        if sec != 0 or ln > 1 << 24:
            raise ValueError("system file outside section 0 or too large")
        return read_at(f, base + hd.content + off, ln)

    def _compressed(self, f, base: int, hd: _Header, by_name, ctx):
        """The decoded MSCompressed section (bytes), "closed" when it cannot be read, with the reason warned."""
        try:
            nl = self._read_meta(f, base, hd, by_name[NAMELIST]) if NAMELIST in by_name else b""
            tl = self._read_meta(f, base, hd, by_name[TRANSFORMS]) if TRANSFORMS in by_name else b""
            if tl and LZX_GUID[:19] not in _ascii(tl):  # one writer stores only the first 19 characters of the GUID
                ctx.warn("chm: the compressed section uses a transform other than LZX (encrypted or unknown); its files are not opened")
                return "closed"
            if nl and "MSCompressed" not in _ascii(nl):
                ctx.warn("chm: no MSCompressed section in the name list; compressed files are not opened")
                return "closed"
            cd = self._read_meta(f, base, hd, by_name[CONTROL])
            rt = self._read_meta(f, base, hd, by_name[RESET])
            sec, off, ln = by_name[CONTENT]
            if sec != 0:
                raise ValueError("content stream is not in section 0")
            window_bits, reset_frames = self._control(cd)
            blocks, size = self._reset_table(rt, ln)
            if size > ctx.budget.file_room()[0]:
                raise ctx.budget.overrun(*ctx.budget.file_room()[1:])

            def seg(k: int) -> bytes:
                lo = k * reset_frames
                hi = min(lo + reset_frames, len(blocks) - 1)
                if lo >= len(blocks) - 1:
                    raise CodecError("segment outside the reset table")
                if not blocks[lo] <= blocks[hi] <= ln:
                    raise CodecError("reset table offsets are not increasing")
                return read_at(f, base + hd.content + off + blocks[lo], blocks[hi] - blocks[lo])

            return lzx_chm.decompress(seg, window_bits, size, reset_frames, ctx.check)
        except (ValueError, KeyError, CodecError, struct.error) as e:
            ctx.warn(f"chm: the compressed section is not decoded: {e}")
            return "closed"

    @staticmethod
    def _control(cd: bytes) -> tuple[int, int]:
        if len(cd) < 28 or cd[4:8] != b"LZXC":
            raise ValueError("no LZXC control data")
        ver, interval, window = struct.unpack_from("<III", cd, 8)
        if ver == 2:
            interval, window = interval * 0x8000, window * 0x8000
        elif ver != 1:
            raise ValueError(f"unknown LZXC version {ver}")
        if window < 0x8000 or window & (window - 1) or window > 1 << 21:
            raise ValueError(f"LZX window size {window}")
        if interval < 0x8000 or interval % 0x8000:
            raise ValueError(f"LZX reset interval {interval}")
        return window.bit_length() - 1, interval // 0x8000

    @staticmethod
    def _reset_table(rt: bytes, stream_len: int) -> tuple[list[int], int]:
        if len(rt) < 0x28:
            raise ValueError("reset table cut short")
        ver, n, esize, toff, usize, csize, blen = struct.unpack_from("<IIIIQQQ", rt, 0)
        if ver != 2 or esize != 8 or blen != 0x8000 or not 1 <= n <= MAX_RESET_BLOCKS or toff < 0x28 or toff + n * 8 > len(rt):
            raise ValueError("unsupported reset table")
        need = (usize + 0x7FFF) // 0x8000
        if usize < 1 or n not in (need, need + 1) or csize > stream_len:
            raise ValueError("reset table does not match the stream")
        starts = list(struct.unpack_from(f"<{n}Q", rt, toff))
        if n == need + 1 and starts[-1] != csize:  # one writer ends the table with the compressed length
            raise ValueError("reset table end entry is not the compressed length")
        blocks = starts[:need] + [csize]
        if blocks[0] != 0 or any(b > c for b, c in zip(blocks, blocks[1:])):
            raise ValueError("reset table offsets are not increasing")
        return blocks, usize

    def _add_files(self, f, base, end, hd, ents, comp, ctx) -> None:
        seen: set[str] = set()
        skipped = 0
        for name, sec, off, ln in ents:
            ctx.check()
            if name.startswith("::") or name in ("", "/"):
                continue
            rel = name.lstrip("/")
            if name.endswith("/"):
                if rel and rel not in seen:
                    seen.add(rel)
                    ctx.add_dir(rel)
                continue
            if rel in seen:
                ctx.warn(f"chm: duplicate entry {name!r} skipped")
                continue
            data = None
            if sec == 0:
                lo = base + hd.content + off
                if off + ln <= end - base - hd.content:
                    data = read_at(f, lo, ln)
            elif sec == 1 and isinstance(comp, (bytes, bytearray)):
                if off + ln <= len(comp):
                    data = comp[off:off + ln]
            if data is None or len(data) != ln:
                skipped += 1
                continue
            seen.add(rel)
            ctx.add_file(rel, data)
        if skipped:
            ctx.warn(f"chm: {skipped} files lie outside their section or in a section that is not decoded")


HANDLERS = [Chm]
