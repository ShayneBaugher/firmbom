"""Raw NAND dumps with the spare (out-of-band) area stored after every page.

A chip-off or programmer dump interleaves each page with its OOB bytes (ECC and bad-block markers): 512+16,
2048+64, 2048+128, 4096+128, 4096+224. Filesystem parsers read the pages as if they were contiguous, so UBI, JFFS2
and squashfs behind such a dump fail. This handler recognises these three by a periodic-structure test, and emits the data
pages alone (``nand-data.ubi``, ``nand-data.jffs2``, ``nand-data.squashfs``), which the engine then identifies:

- UBI: the ``UBI#`` erase counter header sits at the start of every erase block, which is ``pages_per_block * (page + oob)``
  bytes apart in the dump and not ``pages_per_block * page``; the volume ID header follows.
- JFFS2: nodes follow one another across page boundaries, each with a CRC-protected header. In the data pages alone at
  least eight consecutive node headers are valid and the chain crosses a page boundary; read straight from the dump the
  chain breaks where the first OOB area interrupts it.
- squashfs 4: the metadata blocks of the inode table chain exactly (each starts where the previous one's two-byte size says it
  ends) up to the start of the directory table. The chain is walked through the page mapping of the candidate layout, and
  must break in the dump read as is. An image whose tables all lie within the first page cannot be told apart and is left alone.

YAFFS2 needs no step here: ``fs_b.py`` reads a yaffs2 image with its spare area after every chunk and takes the tags from it.
ECC is not checked and bad blocks are not skipped. A candidate layout is accepted only when the test passes for it and fails
on the raw dump, so a plain image is never rewritten."""

from __future__ import annotations

import binascii
import struct

from ..base import ExtractContext, Handler, NotThisFormat, read_at

LAYOUTS = ((512, 16), (2048, 64), (2048, 128), (4096, 128), (4096, 224), (8192, 448))
PAGES_PER_BLOCK = (32, 64, 128, 256, 512)
UBI_MAGIC = b"UBI#"
UBI_VID_MAGIC = b"UBI!"
JFFS2_LE, JFFS2_BE = b"\x85\x19", b"\x19\x85"
SQUASHFS_MAGIC = b"hsqs"
JFFS2_NODE_TYPES = frozenset({0xE001, 0xE002, 0xE003, 0xE004, 0xE006, 0x2004, 0x2006, 0x2007, 0x2008})
JFFS2_MIN_NODES = 8
JFFS2_MAX_NODE = 1 << 20
SQUASH_MAX_HOPS = 1 << 16
EXTENSIONS = {"ubi": "nand-data.ubi", "jffs2": "nand-data.jffs2", "squashfs": "nand-data.squashfs"}


class _Pages:
    """The data of a dump with an OOB area after each page, addressed as if the OOB areas were not there."""

    def __init__(self, f, offset: int, size: int, page: int, oob: int):
        self.f, self.offset, self.page, self.stride = f, offset, page, page + oob
        self.length = (size - offset) // self.stride * page

    def read(self, pos: int, n: int) -> bytes:
        out = bytearray()
        while n > 0 and pos < self.length:
            idx, inner = divmod(pos, self.page)
            take = min(n, self.page - inner, self.length - pos)
            chunk = read_at(self.f, self.offset + idx * self.stride + inner, take)
            out += chunk
            if len(chunk) < take:
                break
            pos += take
            n -= take
        return bytes(out)


class _Plain:
    """The same interface over the dump read as is."""

    def __init__(self, f, offset: int, size: int):
        self.f, self.offset, self.length = f, offset, size - offset

    def read(self, pos: int, n: int) -> bytes:
        return read_at(self.f, self.offset + pos, max(0, min(n, self.length - pos)))


def _jffs2_crc(data: bytes) -> int:
    return (binascii.crc32(data, -1) ^ -1) & 0xFFFFFFFF


def _jffs2_walk(src) -> tuple[int, int]:
    """(valid consecutive node headers from offset 0, offset after the last one)."""
    pos, count = 0, 0
    while pos + 12 <= src.length and count < 4096:
        hdr = src.read(pos, 12)
        if len(hdr) < 12 or hdr[:2] not in (JFFS2_LE, JFFS2_BE):
            break
        e = "<" if hdr[:2] == JFFS2_LE else ">"
        _magic, ntype, totlen, hcrc = struct.unpack_from(e + "HHII", hdr, 0)
        if ntype not in JFFS2_NODE_TYPES or not 12 <= totlen <= JFFS2_MAX_NODE or _jffs2_crc(hdr[:8]) != hcrc:
            break
        pos += (totlen + 3) & ~3
        count += 1
    return count, pos


def _jffs2_ok(logical, raw, page: int) -> bool:
    count, end = _jffs2_walk(logical)
    if count < JFFS2_MIN_NODES or end <= page:
        return False
    raw_count, raw_end = _jffs2_walk(raw)
    return raw_end < end


def _squash_chain(src) -> bool | None:
    """True when the inode table's metadata blocks chain to the directory table; None when it is not squashfs 4."""
    sb = src.read(0, 96)
    if len(sb) < 96 or sb[:4] != SQUASHFS_MAGIC:
        return None
    major = struct.unpack_from("<H", sb, 28)[0]
    used, inode_start, dir_start = struct.unpack_from("<QQQ", sb, 40)[0], struct.unpack_from("<Q", sb, 64)[0], \
        struct.unpack_from("<Q", sb, 72)[0]
    if major != 4 or not 96 <= inode_start < dir_start <= used:
        return None
    pos = inode_start
    for _ in range(SQUASH_MAX_HOPS):
        if pos == dir_start:
            return True
        if pos > dir_start:
            return False
        hdr = src.read(pos, 2)
        if len(hdr) < 2:
            return False
        size = struct.unpack("<H", hdr)[0] & 0x7FFF
        if size == 0 or size > 8192:
            return False
        pos += 2 + size
    return False


def _squash_ok(logical, raw, page: int) -> bool:
    if _squash_chain(logical) is not True:
        return False
    sb = logical.read(0, 96)
    inode_start, dir_start = struct.unpack_from("<QQ", sb, 64)
    if dir_start <= page:  # every table inside the first page: indistinguishable from a plain image
        return False
    return _squash_chain(raw) is not True


def _ubi_ok(f, offset: int, size: int, page: int, oob: int) -> int | None:
    """Pages per block when the dump is UBI with an OOB area after each page, else None."""
    if read_at(f, offset, 4) != UBI_MAGIC:
        return None
    stride = page + oob
    if size - offset < stride * 64:
        return None
    for ppb in PAGES_PER_BLOCK:
        block = ppb * stride
        if offset + 2 * block + 4 > size:
            continue
        if (read_at(f, offset + block, 4) == UBI_MAGIC and read_at(f, offset + 2 * block, 4) == UBI_MAGIC
                and read_at(f, offset + ppb * page, 4) != UBI_MAGIC
                # the volume ID header ("UBI!") follows in the next page, or at 512 on sub-page NAND: this is
                # what tells 2048+64 from 512+16 (both divide the dump into the same blocks)
                and any(read_at(f, offset + k * block + off, 4) == UBI_VID_MAGIC
                        for k in (0, 1) for off in (stride, 512) if off < block)):
            return ppb
    return None


def detect(f, offset: int, size: int) -> tuple[str, int, int, int | None] | None:
    """(kind, page, oob, pages per block or None) when the dump at ``offset`` is a supported file system with OOB areas."""
    head = read_at(f, offset, 4)
    if head == UBI_MAGIC:
        kind = "ubi"
    elif head[:2] in (JFFS2_LE, JFFS2_BE):
        kind = "jffs2"
    elif head == SQUASHFS_MAGIC:
        kind = "squashfs"
    else:
        return None
    raw = _Plain(f, offset, size)
    best: tuple[int, int, int] | None = None  # (reach in the data pages, page, oob) of the best-fitting layout
    for page, oob in LAYOUTS:
        stride = page + oob
        if (size - offset) % stride or size - offset < stride * 2:
            continue
        if kind == "ubi":
            ppb = _ubi_ok(f, offset, size, page, oob)
            if ppb is not None:
                return kind, page, oob, ppb
            continue
        logical = _Pages(f, offset, size, page, oob)
        if kind == "jffs2" and _jffs2_ok(logical, raw, page):
            reach = _jffs2_walk(logical)[1]  # a wrong page size breaks the chain sooner than the right one
        elif kind == "squashfs" and _squash_ok(logical, raw, page):
            reach = page
        else:
            continue
        if best is None or reach > best[0]:
            best = (reach, page, oob)
    return (kind, best[1], best[2], None) if best else None


def detect_layout(f, offset: int, size: int):
    """(page, oob, pages_per_block) when the dump at ``offset`` is UBI with an OOB area after each page."""
    got = detect(f, offset, size)
    if got is None or got[0] != "ubi":
        return None
    return got[1], got[2], got[3]


class NandOob(Handler):
    name = "nand-oob"
    magics = [(0, UBI_MAGIC), (0, JFFS2_LE), (0, JFFS2_BE), (0, SQUASHFS_MAGIC)]
    carvable = False  # a whole-dump property: recognised at offset 0 only
    priority = 70  # above the plain UBI, JFFS2 and squashfs handlers, which this layout would otherwise fail in

    def probe(self, f, offset, size):
        got = detect(f, offset, size)
        if got is None:
            return None
        kind, page, oob, ppb = got
        info = {"page": page, "oob": oob, "contains": kind}
        if ppb is not None:
            info["pages_per_block"] = ppb
        return self.match(offset, size - offset, **info)

    def extract(self, src, offset, length, ctx: ExtractContext, m):
        page, oob, kind = m.info["page"], m.info["oob"], m.info.get("contains", "ubi")
        stride = page + oob
        out = ctx.tempdir() / EXTENSIONS[kind]
        n = 0
        with open(src, "rb") as f, open(out, "wb") as w:
            f.seek(offset)
            remaining = length if length is not None else None
            while remaining is None or remaining >= stride:
                ctx.check()
                chunk = f.read(stride * 1024 if remaining is None else min(stride * 1024, remaining // stride * stride))
                if len(chunk) < stride:
                    break
                for i in range(0, len(chunk) - stride + 1, stride):
                    w.write(chunk[i:i + page])
                    n += 1
                if remaining is not None:
                    remaining -= len(chunk)
        if not n:
            raise NotThisFormat("no whole pages")
        nand = {"page_size": page, "oob_size": oob, "pages": n}
        if "pages_per_block" in m.info:
            nand["pages_per_block"] = m.info["pages_per_block"]
        ctx.meta["nand"] = nand
        with open(out, "rb") as r:
            ctx.add_file(EXTENSIONS[kind], r)
        ctx.warn(f"OOB areas ({oob} bytes after each {page}-byte page) removed; ECC was not checked")


HANDLERS = [NandOob]
