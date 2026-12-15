"""SPIFFS (Peter Andersson's SPI Flash File System, https://github.com/pellepl/spiffs; layout from ``spiffs_nucleus.h``).

SPIFFS has no magic number, and its build-time parameters are not stored, so a reader has to find them: the page size
and the block size (powers of two), the object name length and the object metadata length (compile-time constants
of the build; ESP-IDF's default is a name of 32 bytes with no metadata, the ESP8266 SDK uses the same).

Layout, all little endian with 16-bit object ids, page indexes and span indexes:

- the image is blocks of ``block size`` bytes, each of ``pages per block`` pages;
- the first ``max(1, pages_per_block * 2 / page_size)`` pages of a block are its *object lookup* pages: one u16 per
  remaining page of the block, naming the object that owns that page (0xFFFF free, 0x0000 deleted; bit 15 set marks an
  object *index* page). The trailing words of the last lookup page hold an erase count and, when the build uses
  ``SPIFFS_USE_MAGIC``, a block magic; they are not entries;
- every other page starts with a 5-byte header: u16 object id, u16 span index, u8 flags. Flags are active low: bit 0
  used, bit 1 final, bit 2 index page, bit 7 deleted (a data page has bit 2 set and a valid page has bit 7 set);
- a file's *index header* page (span 0) continues with 3 padding bytes, u32 size, u8 type (1 file), the name
  (NUL padded), the metadata and then page indexes (u16) of the file's data pages; later index pages (span 1..) hold
  only page indexes after an 8-byte header; a data page holds ``page size - 5`` bytes.

Detection tries the common (page, block) pairs, accepts one only when every used lookup entry points at a page whose
header carries the same object id and sane flags and at least one file header exists, then finds name and metadata
lengths by checking that the header's page indexes lead to data pages of the right object and span. Anything else
stays unrecognised. Extraction is not mounted: it reads the structures, so damaged blocks cost only their files.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at

MAX_IMAGE = 64 << 20
PAGE_SIZES = (256, 512, 128, 1024, 64, 2048, 4096)
FLAG_USED, FLAG_FINAL, FLAG_INDEX, FLAG_IXDELE, FLAG_DELET = 0x01, 0x02, 0x04, 0x40, 0x80
IX_FLAG = 0x8000
FREE, DELETED = 0xFFFF, 0x0000
NAME_LENS = (32, 16, 64, 24, 48, 128, 20, 12, 256)
META_LENS = (0, 4, 8, 16, 2, 12, 32)
HDR_FIXED = 13  # page header (5) + padding (3) + size (4) + type (1), then the name


@dataclass(frozen=True)
class Geometry:
    page: int
    block: int

    @property
    def ppb(self) -> int:
        return self.block // self.page

    @property
    def lookup_pages(self) -> int:
        return max(1, (self.ppb * 2) // self.page)

    @property
    def entries(self) -> int:
        return self.ppb - self.lookup_pages


def _block_candidates(size: int, page: int):
    b = page * 2
    while b <= 1 << 20:
        if size % b == 0 and size // b >= 2 and b // page >= 2:
            yield b
        b *= 2


def _entries(data: bytes, g: Geometry, nblocks: int):
    """Yield (block, entry, object id, page index) of every used lookup entry."""
    for b in range(nblocks):
        base = b * g.block
        raw = data[base:base + g.entries * 2]
        vals = struct.unpack(f"<{g.entries}H", raw)
        for e, oid in enumerate(vals):
            if oid != FREE and oid != DELETED:
                yield b, e, oid, b * g.ppb + g.lookup_pages + e


def _header(data: bytes, g: Geometry, pix: int) -> tuple[int, int, int] | None:
    pos = pix * g.page
    if pos + 5 > len(data):
        return None
    return struct.unpack_from("<HHB", data, pos)


def _valid_index(flags: int) -> bool:
    """A finished, live index page (a header page being deleted has bit 6 clear)."""
    return not flags & (FLAG_USED | FLAG_FINAL | FLAG_INDEX) and bool(flags & FLAG_IXDELE and flags & FLAG_DELET)


def _valid_data(flags: int) -> bool:
    return not flags & (FLAG_USED | FLAG_FINAL) and flags & FLAG_INDEX and flags & FLAG_DELET


def _structure_ok(data: bytes, g: Geometry) -> int:
    """Number of index headers (files) when every used lookup entry matches its page header, else 0."""
    nblocks = len(data) // g.block
    headers = bad = total = 0
    for _b, _e, oid, pix in _entries(data, g, nblocks):
        total += 1
        h = _header(data, g, pix)
        if h is None or h[0] != oid:
            bad += 1
        elif h[2] & FLAG_USED:  # an entry whose page was never written
            bad += 1
        elif oid & IX_FLAG:
            if h[2] & FLAG_INDEX:
                bad += 1
            elif h[1] == 0 and _valid_index(h[2]):
                headers += 1
        elif not h[2] & FLAG_INDEX:
            bad += 1
        if bad * 16 > total + 16:  # more than about 6% of the entries disagree with their pages: not this geometry
            return 0
    return headers


@dataclass
class Layout:
    geo: Geometry
    name_len: int
    meta_len: int
    aligned: bool

    @property
    def header_size(self) -> int:
        n = HDR_FIXED + self.name_len + self.meta_len
        return n + (n & 1) if self.aligned else n


def _index_maps(data: bytes, g: Geometry):
    """(index pages by (id, span), data pages by (id, span)) of valid pages; later pages replace earlier ones."""
    idx: dict[tuple[int, int], int] = {}
    dat: dict[tuple[int, int], int] = {}
    nblocks = len(data) // g.block
    for _b, _e, oid, pix in _entries(data, g, nblocks):
        h = _header(data, g, pix)
        if h is None or h[0] != oid:
            continue
        if oid & IX_FLAG:
            if _valid_index(h[2]):
                idx[(oid & ~IX_FLAG, h[1])] = pix
        elif _valid_data(h[2]):
            dat[(oid, h[1])] = pix
    return idx, dat


def _check_layout(data: bytes, g: Geometry, lay: Layout, idx, dat) -> tuple[int, int]:
    """(headers that agree, headers that disagree) for a name/metadata/alignment guess."""
    good = bad = 0
    page = g.page
    for (oid, span), pix in idx.items():
        if span != 0:
            continue
        base = pix * page
        size, typ = struct.unpack_from("<IB", data, base + 8)
        name = data[base + HDR_FIXED:base + HDR_FIXED + lay.name_len]
        nul = name.find(b"\0")
        if typ != 1 or size == 0xFFFFFFFF or nul <= 0 or any(c < 0x20 or c > 0x7E for c in name[:nul]):
            bad += 1
            continue
        if name[nul:].strip(b"\0"):
            bad += 1
            continue
        first = struct.unpack_from("<H", data, base + lay.header_size)[0] if size else None
        if first is None:
            good += 1
            continue
        d = dat.get((oid, 0))
        if first != FREE and d is not None and first == d:
            good += 1
        else:
            bad += 1
    return good, bad


def detect(data: bytes) -> Layout | None:
    """The parameters of the SPIFFS image in ``data``, or None."""
    if len(data) < 4096 or len(data) > MAX_IMAGE or not data.strip(b"\xff"):
        return None
    for page in PAGE_SIZES:
        for block in _block_candidates(len(data), page):
            g = Geometry(page, block)
            if g.entries < 1 or not _structure_ok(data, g):
                continue
            idx, dat = _index_maps(data, g)
            best = None
            # metadata length outermost: name 64 + meta 0 and name 32 + meta 32 lay out the same bytes, and the
            # reading without metadata is the one that cannot cut a long name
            for meta_len in META_LENS:
                for name_len in NAME_LENS:
                    for aligned in (False, True):
                        lay = Layout(g, name_len, meta_len, aligned)
                        if lay.header_size + 2 > page:
                            continue
                        good, bad = _check_layout(data, g, lay, idx, dat)
                        if good and not bad:
                            return lay
                        if good and best is None:
                            best = (bad, lay)
            if best is not None and best[0] <= 1:
                return best[1]
    return None


def read_files(data: bytes, lay: Layout, ctx: ExtractContext, prefix: str = "") -> int:
    """Add every readable file of the image to ``ctx`` under ``prefix``; returns how many."""
    g = lay.geo
    idx, dat = _index_maps(data, g)
    page, dpage = g.page, g.page - 5
    hdr_len = (page - lay.header_size) // 2
    ix_len = (page - 8) // 2
    added = 0
    for (oid, span), pix in sorted(idx.items()):
        ctx.check()
        if span != 0:
            continue
        base = pix * page
        size, typ = struct.unpack_from("<IB", data, base + 8)
        raw = data[base + HDR_FIXED:base + HDR_FIXED + lay.name_len]
        name = raw.split(b"\0", 1)[0]
        if typ != 1 or not name or name[0] == 0xFF:
            continue
        rel = prefix + name.decode("utf-8", "surrogateescape")
        if size == 0xFFFFFFFF:
            ctx.warn(f"{rel}: file was never finished (length undefined)")
            ctx.add_other(rel, "unfinished")
            continue
        npages = -(-size // dpage)
        if npages > len(data) // page:
            ctx.warn(f"{rel}: size {size} exceeds the image")
            ctx.add_other(rel, "damaged")
            continue
        out = bytearray()
        problem = ""
        for k in range(npages):
            if k < hdr_len:
                tbl, entry = pix, struct.unpack_from("<H", data, base + lay.header_size + 2 * k)[0]
            else:
                sp = 1 + (k - hdr_len) // ix_len
                tbl = idx.get((oid, sp))
                if tbl is None:
                    problem = f"index page {sp} missing"
                    break
                entry = struct.unpack_from("<H", data, tbl * page + 8 + 2 * ((k - hdr_len) % ix_len))[0]
            want = dat.get((oid, k))
            if entry == FREE or want is None or entry != want:
                problem = f"data page {k} missing"
                break
            take = min(dpage, size - len(out))
            out += data[entry * page + 5:entry * page + 5 + take]
        if problem:
            ctx.warn(f"{rel}: {problem}; {len(out)} of {size} bytes recovered")
            if not out:
                ctx.add_other(rel, "damaged")
                continue
        ctx.add_file(rel, bytes(out), meta={"spiffs_size": size, "spiffs_truncated": bool(problem)})
        added += 1
    return added


def describe(lay: Layout) -> dict:
    return {"spiffs_page_size": lay.geo.page, "spiffs_block_size": lay.geo.block, "spiffs_name_length": lay.name_len,
            "spiffs_meta_length": lay.meta_len}


def extract_region(f, start: int, length: int, ctx: ExtractContext, prefix: str) -> bool:
    """Open the SPIFFS image at ``start`` in ``f`` into ``ctx`` under ``prefix`` (used for a flash partition that the
    partition table labels SPIFFS). False when it is not one."""
    if length > MAX_IMAGE:
        return False
    data = read_at(f, start, length)
    lay = detect(data)
    if lay is None:
        return False
    if read_files(data, lay, ctx, prefix) == 0:
        return False
    ctx.meta.setdefault("spiffs", {})[prefix or "/"] = describe(lay)
    return True


class Spiffs(Handler):
    """SPIFFS has no magic number, so the engine never carves it: it is reached through the ESP partition table
    (see ``mcu_images``) and by a caller that knows a region holds one. ``probe`` and ``extract`` serve both."""

    name = "spiffs"
    fmt = "spiffs"
    magics: list = []
    carvable = False
    priority = 30

    def probe(self, f, offset, size):
        n = size - offset
        if n < 4096 or n > MAX_IMAGE:
            return None
        lay = detect(read_at(f, offset, n))
        if lay is None:
            return None
        return self.match(offset, n - n % lay.geo.block, **describe(lay))

    def extract(self, src: Path, offset: int, length: int | None, ctx: ExtractContext, m: Match) -> None:
        with open(src, "rb") as f:
            f.seek(0, 2)
            end = f.tell() if length is None else min(f.tell(), offset + length)
            if end - offset > MAX_IMAGE:
                raise NotThisFormat("SPIFFS image too large")
            data = read_at(f, offset, end - offset)
        lay = detect(data)
        if lay is None:
            raise NotThisFormat("no SPIFFS layout found")
        ctx.meta.update(describe(lay))
        if read_files(data, lay, ctx) == 0:
            raise NotThisFormat("SPIFFS image holds no readable file")


HANDLERS = [Spiffs]
