"""Expert Witness Format (EWF-E01, EWF-S01, EnCase 1 to 7 / ewfacquire "ewf", "smart", "ftk"), first segment.

Layout from Joachim Metz's "Expert Witness Compression Format (EWF) specification" in the libewf documentation
(https://github.com/libyal/libewf/blob/main/documentation/Expert%20Witness%20Compression%20Format%20(EWF).asciidoc):
a 13-byte file header ("EVF\\x09\\x0d\\x0a\\xff\\x00", 0x01, segment number u16), then sections, each with a 76-byte
descriptor (type[16], next section offset u64, section size u64, Adler-32 of the first 72 bytes at 72) chained by
``next``. "volume" / "disk" gives chunk count, sectors per chunk, bytes per sector and sector count; every "table"
section lists chunk offsets (u32: bit 31 = zlib-compressed, the rest an offset from the table's base offset, or from
the start of the file when the base is 0). A stored chunk is followed by its Adler-32; a compressed chunk is a zlib
stream (its own Adler-32 is checked by zlib). The "hash" / "digest" section holds the MD5 of the whole image, which is
compared with the rebuilt raw image.

A chunk that fails its checksum is emitted as zeros and reported. A set of segments (E01, E02... E99, EAA...; S01...) is joined when the later
segments sit beside the first one under their own names (the chunks of every segment are rebuilt in order, and the
image counts as complete only when the last segment ends with a "done" section and holds every chunk); otherwise the
raw image is cut where the first file's data ends and the missing segments are named. A later segment
alone, EWF2 (Ex01) and logical evidence (L01) are named but closed.
"""

from __future__ import annotations

import hashlib
import re
import struct
import zlib
from pathlib import Path
from typing import Iterator

from ..base import Handler, NotThisFormat, read_at
from .fs_util import emit_raw
from .partitions import file_end

SIG = b"EVF\x09\x0d\x0a\xff\x00"
SIG2 = b"EVF2\x0d\x0a\x81\x00"
SIG_L = b"LVF\x09\x0d\x0a\xff\x00"
DESC = 76
MAX_SECTIONS = 100_000
MAX_CHUNK = 64 << 20
MAX_CHUNKS = 1 << 24
MAX_SEGMENTS = 2000


def sections(f, offset: int, end: int) -> Iterator[tuple[str, int, int, int]]:
    """(type, start, next, size) for each section descriptor whose Adler-32 is right, following ``next``."""
    pos = 13
    for _ in range(MAX_SECTIONS):
        d = read_at(f, offset + pos, DESC)
        if len(d) < DESC or zlib.adler32(d[:72]) != struct.unpack_from("<I", d, 72)[0]:
            return
        typ = d[:16].split(b"\0", 1)[0].decode("latin-1")
        nxt, size = struct.unpack_from("<QQ", d, 16)
        if not typ.isprintable() or not typ:
            return
        yield typ, pos, nxt, size
        if nxt <= pos or offset + nxt >= end + 1:
            return
        pos = nxt


def file_header(f, offset: int) -> dict:
    h = read_at(f, offset, 13)
    if len(h) < 13:
        raise NotThisFormat("short EWF header")
    if h[:8] == SIG2:
        return {"kind": "ewf2"}
    if h[:8] == SIG_L:
        return {"kind": "logical"}
    if h[:8] != SIG or h[8] != 1 or h[11:13] != b"\0\0":
        raise NotThisFormat("no EWF signature")
    seg = struct.unpack_from("<H", h, 9)[0]
    if seg == 0:
        raise NotThisFormat("EWF segment number 0")
    return {"kind": "ewf1", "segment": seg}


def _text(f, offset: int, start: int, size: int) -> list[str]:
    raw = read_at(f, offset + start + DESC, min(max(size - DESC, 0), 1 << 20))
    try:
        txt = zlib.decompressobj().decompress(raw, 1 << 20)
    except zlib.error:
        return []
    try:
        s = txt.decode("utf-16") if txt[:2] in (b"\xff\xfe", b"\xfe\xff") else txt.decode("latin-1")
    except UnicodeError:
        return []
    return [ln.rstrip("\r") for ln in s.splitlines()]


def _case_meta(lines: list[str]) -> dict:
    names = {"c": "case_number", "n": "evidence_number", "a": "description", "e": "examiner", "t": "notes",
             "m": "acquired", "u": "system_date", "av": "acquiry_software", "ov": "acquiry_os"}
    for i, ln in enumerate(lines[:-1]):
        keys = ln.split("\t")
        if "c" in keys and "n" in keys and len(keys) > 3:
            vals = lines[i + 1].split("\t")
            return {names[k]: v for k, v in zip(keys, vals) if k in names and v}
    return {}


def parse(f, offset: int, end: int, later: bool = False) -> dict:
    """Everything needed to rebuild the image from this segment (``later``: a continuation segment, which has no
    volume section: only its chunks and its end marker are read)."""
    hd = file_header(f, offset)
    if hd["kind"] != "ewf1" or (hd["segment"] != 1 and not later):
        return hd
    vol: dict | None = None
    chunks: list[tuple[int, bool, int]] = []  # absolute file position, compressed, length
    case: dict = {}
    md5 = None
    done = False
    last_data_end = None
    for typ, start, nxt, size in sections(f, offset, end):
        if typ in ("volume", "disk", "data") and vol is None:
            v = read_at(f, offset + start + DESC, 24)
            if len(v) == 24:
                cc, spc, bps, nsec = struct.unpack_from("<xxxxIIIQ", v, 0)
                vol = {"chunk_count": cc, "sectors_per_chunk": spc, "bytes_per_sector": bps, "sectors": nsec}
        elif typ in ("header", "header2") and not case:
            case = _case_meta(_text(f, offset, start, size))
        elif typ == "sectors":
            last_data_end = start + size
        elif typ == "table":
            t = read_at(f, offset + start + DESC, 24)
            if len(t) < 24:
                continue
            n, base = struct.unpack_from("<IxxxxQ", t, 0)
            if n == 0 or n > MAX_CHUNKS or len(chunks) + n > MAX_CHUNKS:
                continue
            raw = read_at(f, offset + start + DESC + 24, 4 * n)
            if len(raw) != 4 * n:
                continue
            ents = struct.unpack(f"<{n}I", raw)
            limit = last_data_end if last_data_end is not None else start + size
            for i, e in enumerate(ents):
                pos = base + (e & 0x7FFFFFFF)
                nxt_pos = base + (ents[i + 1] & 0x7FFFFFFF) if i + 1 < n else limit
                chunks.append((pos, bool(e >> 31), max(0, nxt_pos - pos)))
        elif typ in ("hash", "digest"):
            md5 = read_at(f, offset + start + DESC, 16)
        elif typ == "done":
            done = True
    if later:
        return {**hd, "chunks": chunks, "done": done, "md5": md5}
    if vol is None or not chunks:
        raise NotThisFormat("EWF without a volume section or chunk table")
    chunk_size = vol["sectors_per_chunk"] * vol["bytes_per_sector"]
    if not 512 <= chunk_size <= MAX_CHUNK or vol["bytes_per_sector"] not in (512, 1024, 2048, 4096):
        raise NotThisFormat("implausible EWF chunk size")
    return {**hd, "vol": vol, "chunks": chunks, "chunk_size": chunk_size, "done": done, "case": case, "md5": md5}


def _next_ext(ext: str) -> str | None:
    """The extension of the next segment: E01..E99, then EAA..EZZ (EnCase), digits for S01/L01 the same way."""
    if len(ext) != 4 or ext[0] != "." or not ext[1].isalpha():
        return None
    head, tail = ext[1], ext[2:]
    if tail.isdigit():
        n = int(tail) + 1
        if n <= 99:
            return f".{head}{n:02d}"
        base = "A" if head.isupper() else "a"
        return f".{head}{base}{base}"
    if tail.isalpha() and tail[1].lower() < "z":
        return f".{head}{tail[0]}{chr(ord(tail[1]) + 1)}"
    if tail.isalpha() and tail[0].lower() < "z":
        return f".{head}{chr(ord(tail[0]) + 1)}{'A' if tail[0].isupper() else 'a'}"
    return None


def _later_segments(src, names: frozenset[str] | None = None) -> Iterator[str]:
    """Paths of the files that follow ``src`` (X.E01 -> X.E02, X.E03 ...) in its directory, while they exist: among
    ``names`` (the sibling names the engine listed, plain files only) when given, else on disk."""
    p = Path(src)
    ext = p.suffix
    if len(ext) != 4 or not ext[2:].isdigit() or int(ext[2:]) != 1:
        return
    for _ in range(MAX_SEGMENTS):
        ext = _next_ext(ext)
        if ext is None:
            return
        nxt = p.with_suffix(ext)
        if not (nxt.name in names if names is not None else nxt.is_file()):
            return
        yield str(nxt)


def _sibling_pattern(name: str) -> str | None:
    """Names beside the first segment (``X.E01``, ``X.S01``) that can be later segments of its set."""
    p = Path(name)
    ext = p.suffix
    if len(ext) != 4 or not ext[1].isalpha() or not ext[2:].isdigit() or int(ext[2:]) != 1:
        return None
    return re.escape(p.stem) + r"\." + re.escape(ext[1]) + r"(?:\d\d|[a-z]{2})"


class Ewf(Handler):
    name = "ewf"
    fmt = "ewf"
    uses_source_name = True  # a set's later segments are the files next to this one
    sibling_pattern = staticmethod(_sibling_pattern)
    magics = [(0, SIG), (0, SIG2), (0, SIG_L)]
    priority = 60

    def probe(self, f, offset, size):
        try:
            hd = file_header(f, offset)
            if hd["kind"] != "ewf1":
                return self.match(offset, None, kind=hd["kind"])
            first = next(iter(sections(f, offset, size)), None)
        except (NotThisFormat, struct.error):
            return None
        if first is None:
            return None
        return self.match(offset, None, kind="ewf1", segment=hd["segment"])

    def extract(self, src, offset, length, ctx, m):
        f = open(src, "rb")
        end = file_end(f, offset, length)
        try:
            h = parse(f, offset, end)
        except (NotThisFormat, struct.error) as ex:
            f.close()
            raise NotThisFormat(str(ex)) from ex
        kind = h["kind"]
        if kind != "ewf1":
            f.close()
            ctx.add_other("ewf-volume", f"ewf-{kind}")
            ctx.warn("ewf: " + ("EWF2 (Ex01) images are recognised but not read" if kind == "ewf2" else
                                "EWF logical evidence (L01) is recognised but not read"))
            return
        if h["segment"] != 1:
            f.close()
            ctx.add_other("ewf-volume", "ewf-later-segment")
            ctx.warn(f"ewf: segment {h['segment']} of a set; the image can only be rebuilt from the first segment "
                     f"(E01 / S01) together with the others")
            return
        vol, cs = h["vol"], h["chunk_size"]
        # chunks as (file index, position, compressed, length); files[i] is open, offs[i] its base offset
        chunks = [(0, *c) for c in h["chunks"]]
        files, offs, joined, done = [f], [offset], [], h["done"]
        listed = m.info.get("siblings")
        for path in _later_segments(src, None if listed is None else frozenset(n for n in listed if isinstance(n, str))):
            if done:
                break
            try:
                g = open(path, "rb")
                try:
                    gend = file_end(g, 0, None)
                    seg = parse(g, 0, gend, later=True)
                except (NotThisFormat, struct.error):
                    g.close()
                    break
            except OSError:
                break
            if seg["kind"] != "ewf1" or seg["segment"] != len(files) + 1:
                g.close()
                break
            files.append(g)
            offs.append(0)
            joined.append(Path(path).name)
            chunks.extend((len(files) - 1, *c) for c in seg["chunks"])
            done = seg["done"]
            if seg["md5"] and not h["md5"]:
                h["md5"] = seg["md5"]
        total = vol["sectors"] * vol["bytes_per_sector"] if vol["sectors"] else vol["chunk_count"] * cs
        have = len(chunks) * cs
        complete = done and have >= total
        size = total if complete else min(total, have)
        if not complete:
            ctx.warn(f"ewf: this segment holds {len(chunks)} of {-(-total // cs)} chunks; the other segments of the "
                     f"set are needed for the rest of the image (the raw image stops where this file's data ends)")
        md5 = hashlib.md5()
        bad = [0]

        def gen() -> Iterator[bytes]:
            try:
                left = size
                for fi, pos, comp, ln in chunks:
                    if left <= 0:
                        break
                    ctx.check()
                    want = min(cs, left)
                    raw = read_at(files[fi], offs[fi] + pos, ln if ln else cs + 4)
                    data = None
                    if comp:
                        try:
                            d = zlib.decompressobj()
                            data = d.decompress(raw, want + 1)
                            if len(data) != want or not d.eof:
                                data = None
                        except zlib.error:
                            data = None
                    elif len(raw) >= want + 4 and zlib.adler32(raw[:want]) == struct.unpack_from("<I", raw, want)[0]:
                        data = raw[:want]
                    if data is None:
                        bad[0] += 1
                        if bad[0] <= 3:
                            ctx.warn(f"ewf: a chunk at file offset {pos} fails its checksum or is cut off; "
                                     f"emitted as zeros")
                        data = bytes(want)
                    md5.update(data)
                    left -= want
                    yield data
            finally:
                for fh in files:
                    fh.close()
                if bad[0] > 3:
                    ctx.warn(f"ewf: {bad[0]} chunks in all failed their checksum")
                if complete and not bad[0] and h["md5"] and any(h["md5"]):
                    ctx.meta.setdefault("ewf", {})["md5_verified"] = md5.digest() == h["md5"]
                    if md5.digest() != h["md5"]:
                        ctx.warn("ewf: the rebuilt image's MD5 differs from the one stored in the file")

        ctx.consumed = end - offset
        info = {"segment": 1, "complete": complete, "chunk_size": cs, "virtual_size": total, "sectors": vol["sectors"],
                "bytes_per_sector": vol["bytes_per_sector"], **h["case"]}
        if joined:
            info["segments"] = [Path(src).name, *joined]
        emit_raw(ctx, "disk.raw", size, gen(), {"ewf": info})


HANDLERS = [Ewf]
