"""Pure-Python reader for squashfs 1.x, 2.x and 3.x, both byte orders: the root filesystem of routers and cameras
built before 2009.

The layouts were checked against an independent reader (sasquatch unsquashfs) on images written for the purpose
(tests/sq_writer.py). Fields are given little-endian first; a big-endian image swaps every field and counts bit fields
from the high end.

Superblock (packed): magic, inodes, bytes_used u32 (byte 8), uid_start, guid_start, inode_table_start,
directory_table_start (u32 each), major u16 (28), minor, block_size u16 (32), block_log, flags u8, no_uids u8,
no_guids u8, mkfs_time (39), root_inode u64 (43). 2.x and 3.x add block_size u32 (51), fragments (55),
fragment_table_start (59). 3.x adds 64-bit bytes_used (63), uid_start, guid_start, inode_table_start,
directory_table_start, fragment_table_start, lookup_table_start, which supersede the 32-bit ones.

Metadata blocks: u16 length (bit 15 set: stored), at most 8192 bytes once decoded. An inode or directory position is
(offset of its block in the table, offset inside the decoded block).

Inodes start with type:4 | mode:12 | uid | gid (uid and gid are 4 bits each in 1.x, 8 in 2.x and 3.x); 3.x follows
with mtime and inode number. Types: 1 directory, 2 file, 3 symlink, 4/5 devices, 6 fifo, 7 socket, 8 large directory,
9 large file (3.x). In 1.x the type also carries high uid bits: (type - 1) % 5 + 1, with 0 for fifos and sockets.

- directory: 3.x nlink, size:19 | offset:13, start_block, parent; 1.x/2.x size:19 | offset:13, mtime, start_block:24.
  Large: size:27 | offset:13 (3.x after nlink, then start_block u32; 2.x then mtime, start_block:24).
- file: 3.x start_block u64, fragment, offset, size u32 (large: nlink, start u64, fragment, offset, size u64);
  2.x mtime, start_block, fragment, offset, size; 1.x mtime, start_block, size. Then one word per block: u32 in
  2.x/3.x (bit 24: stored; 0: zeros), u16 in 1.x (bit 15: stored).
- symlink: 3.x nlink u32 first; then length u16 and the target.
- directory listing: 3.x header (count-1 u8, start_block u32, inode u32) and entries (offset:13 | type:3, length-1 u8,
  inode delta s16, name), file_size - 3 bytes long; 1.x/2.x header (count-1:8, start_block:24) and entries
  (offset:13 | type:3 | length-1:8, name), file_size bytes long.
- fragments: an index of offsets (u64 in 3.x, u32 in 2.x) of metadata blocks of {start, size, [unused]}.

Blocks are zlib; vendor tool chains (``sqlz``, ``shsq`` ... magics) use LZMA, with either framing, tried when zlib
fails.
"""

from __future__ import annotations

import lzma
import struct
import zlib

from ..base import ExtractContext, NotThisFormat

INVALID_FRAG = 0xFFFFFFFF
MAX_FILES = 200_000
LITTLE = (b"hsqs", b"shsq", b"hsqt", b"sqlz")
BIG = (b"sqsh", b"qshs", b"tqsh")


class Corrupt(Exception):
    """A structure inside the image is inconsistent."""


def _decompress(data: bytes, want: int) -> bytes:
    try:
        d = zlib.decompressobj()
        out = d.decompress(data, want or 0)
        if out or not data:
            return out
    except zlib.error:
        pass
    try:
        out = lzma.LZMADecompressor(lzma.FORMAT_ALONE).decompress(data)
        if out:
            return out
    except lzma.LZMAError:
        pass
    if len(data) > 6 and data[0] < 225:
        filt = [{"id": lzma.FILTER_LZMA1, "dict_size": max(int.from_bytes(data[1:5], "little"), 4096),
                 "lc": data[0] % 9, "lp": (data[0] // 9) % 5, "pb": data[0] // 45}]
        try:
            return lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=filt).decompress(data[5:], max_length=want)
        except lzma.LZMAError:
            pass
    raise Corrupt("block does not decompress")


class _Image:
    def __init__(self, f, base: int, limit: int, E: str):
        self.f, self.base, self.limit, self.E = f, base, limit, E

    def read(self, pos: int, n: int) -> bytes:
        if pos < 0 or n < 0 or pos + n > self.limit:
            raise Corrupt("read outside the image")
        self.f.seek(self.base + pos)
        b = self.f.read(n)
        if len(b) != n:
            raise Corrupt("short read")
        return b

    def block(self, pos: int) -> tuple[bytes, int]:
        """The decoded metadata block at ``pos`` and the position after it."""
        (hdr,) = struct.unpack(self.E + "H", self.read(pos, 2))
        n = hdr & 0x7FFF
        if n == 0 or n > 8192 + 64:
            raise Corrupt("bad metadata block length")
        raw = self.read(pos + 2, n)
        return (raw if hdr & 0x8000 else _decompress(raw, 8192)), pos + 2 + n

    def table(self, start: int, end: int) -> tuple[bytes, dict[int, int]]:
        """The decoded metadata blocks in [start, end): the bytes, and block offset -> position in them."""
        out = bytearray()
        index: dict[int, int] = {}
        pos = start
        while pos < end:
            index[pos - start] = len(out)
            blk, pos = self.block(pos)
            out += blk
            if len(out) > 256 << 20:
                raise Corrupt("metadata table too large")
        return bytes(out), index


def _split(word: int, E: str, *widths: int) -> list[int]:
    """The bit fields of ``word`` (as many bits as ``widths`` add to), in declaration order."""
    total, used, out = sum(widths), 0, []
    for w in widths:
        shift = used if E == "<" else total - used - w
        out.append((word >> shift) & ((1 << w) - 1))
        used += w
    return out


def read_legacy(f, offset: int, length: int, ctx: ExtractContext) -> None:
    f.seek(offset)
    magic = f.read(4)
    if magic in LITTLE:
        E = "<"
    elif magic in BIG:
        E = ">"
    else:
        raise NotThisFormat("not a squashfs magic")
    order = "little" if E == "<" else "big"
    img = _Image(f, offset, length, E)
    sb = img.read(0, 51)
    inodes, used, uid_start, gid_start, it_start, dt_start = struct.unpack_from(E + "IIIIII", sb, 4)
    major, _minor, block_size = struct.unpack_from(E + "HHH", sb, 28)
    (root_ref,) = struct.unpack_from(E + "Q", sb, 43)
    if major not in (1, 2, 3):
        raise NotThisFormat(f"squashfs version {major}")
    fragments = frag_start = 0
    if major >= 2:
        block_size, fragments, frag_start = struct.unpack_from(E + "III", img.read(51, 12), 0)
    if major == 3:
        used, uid_start, gid_start, it_start, dt_start, frag_start = struct.unpack_from(E + "QQQQQQ", img.read(63, 48))
    if not 512 <= block_size <= 1 << 20 or block_size & (block_size - 1):
        raise Corrupt("block size")
    if not it_start < dt_start < length:
        raise Corrupt("table offsets")

    # the fragment table: an index of metadata blocks, which lie between the directory table and the index
    frag_entries: list[tuple[int, int]] = []
    dt_end = min((x for x in (uid_start, gid_start, used) if dt_start < x <= length), default=length)
    if fragments:
        size, fmt = (16, "QII") if major == 3 else (8, "II")
        iw, ifmt = (8, "Q") if major == 3 else (4, "I")
        for i in range((fragments * size + 8191) // 8192):
            (mpos,) = struct.unpack(E + ifmt, img.read(frag_start + iw * i, iw))
            if i == 0 and mpos > dt_start:
                dt_end = mpos
            blk, _ = img.block(mpos)
            for j in range(0, len(blk) - size + 1, size):
                rec = struct.unpack_from(E + fmt, blk, j)
                frag_entries.append((rec[0], rec[1]))
    itab, iidx = img.table(it_start, dt_start)
    dtab, didx = img.table(dt_start, dt_end)
    frag_cache: dict[int, bytes] = {}

    def fragment(idx: int) -> bytes:
        if idx not in frag_cache:
            if idx >= len(frag_entries):
                raise Corrupt("fragment index")
            start, size = frag_entries[idx]
            raw = img.read(start, size & 0xFFFFFF)
            if len(frag_cache) > 64:
                frag_cache.clear()
            frag_cache[idx] = raw if size & (1 << 24) else _decompress(raw, block_size)
        return frag_cache[idx]

    def blocks_of(size: int, frag: int, at: int) -> tuple:
        nb = size // block_size if frag != INVALID_FRAG else (size + block_size - 1) // block_size
        if not 0 <= nb <= (len(itab) - at) // (2 if major == 1 else 4):
            raise Corrupt("block list")
        return struct.unpack_from(f"{E}{nb}{'H' if major == 1 else 'I'}", itab, at)

    def inode_at(ref: int) -> dict:
        blk, off = ref >> 16, ref & 0xFFFF
        if blk not in iidx:
            raise Corrupt("inode block")
        p = iidx[blk] + off
        mtime = 0
        if major == 1:
            t, mode, _u, _g = _split(int.from_bytes(itab[p:p + 3], order), E, 4, 12, 4, 4)
            t = (t - 1) % 5 + 1 if t else 6
            body = p + 3
        else:
            t, mode, _u, _g = _split(int.from_bytes(itab[p:p + 4], order), E, 4, 12, 8, 8)
            body = p + 4
            if major == 3:
                (mtime,) = struct.unpack_from(E + "I", itab, body)
                body += 8
        node = {"t": t, "mode": mode, "mtime": mtime}
        if t == 1 or (t == 8 and major > 1):
            if major == 3:
                body += 4  # nlink
            if t == 8:
                size, doff = _split(int.from_bytes(itab[body:body + 5], order), E, 27, 13)
                body += 5
            else:
                size, doff = _split(int.from_bytes(itab[body:body + 4], order), E, 19, 13)
                body += 4
            if major == 3:
                (start,) = struct.unpack_from(E + "I", itab, body)
            else:
                start = int.from_bytes(itab[body + 4:body + 7], order)
            node.update(t=1, size=size, off=doff, start=start)
        elif t == 2 or (t == 9 and major == 3):
            if major == 1:
                node["mtime"], start, size = struct.unpack_from(E + "III", itab, body)
                frag, foff, at = INVALID_FRAG, 0, body + 12
            elif major == 2:
                node["mtime"], start, frag, foff, size = struct.unpack_from(E + "IIIII", itab, body)
                at = body + 20
            elif t == 2:
                start, frag, foff, size = struct.unpack_from(E + "QIII", itab, body)
                at = body + 20
            else:
                _nlink, start, frag, foff, size = struct.unpack_from(E + "IQIIQ", itab, body)
                at = body + 28
            node.update(t=2, start=start, frag=frag, off=foff, size=size, blocks=blocks_of(size, frag, at))
        elif t == 3:
            if major == 3:
                body += 4  # nlink
            (n,) = struct.unpack_from(E + "H", itab, body)
            node["target"] = itab[body + 2:body + 2 + n]
        return node

    def file_bytes(ino: dict):
        if ino["size"] > ctx.limits.max_file_bytes:
            raise Corrupt("file larger than the limit")
        pos, total = ino["start"], 0
        for w in ino["blocks"]:
            ctx.check()
            if major == 1:
                n, stored = (w & 0x7FFF) or (0x8000 if w else 0), bool(w & 0x8000)
            else:
                n, stored = w & 0xFFFFFF, bool(w & (1 << 24))
            if n == 0:
                chunk = bytes(min(block_size, ino["size"] - total))
            else:
                raw = img.read(pos, n)
                chunk = raw if stored else _decompress(raw, block_size)
                pos += n
            total += len(chunk)
            yield chunk
        if ino["frag"] != INVALID_FRAG and ino["size"] > total:
            yield fragment(ino["frag"])[ino["off"]:ino["off"] + ino["size"] - total]

    count = 0
    seen_dirs: set[tuple[int, int]] = set()

    def walk(dir_ino: dict, rel: str, depth: int) -> None:
        nonlocal count
        listing = dir_ino["size"] - (3 if major == 3 else 0)
        if listing <= 0:
            return
        key = (dir_ino["start"], dir_ino["off"])
        if depth > 64 or key in seen_dirs:
            ctx.warn(f"directory loop or nesting too deep at {rel}")
            return
        seen_dirs.add(key)
        if dir_ino["start"] not in didx:
            raise Corrupt("directory block")
        p = didx[dir_ino["start"]] + dir_ino["off"]
        end = min(p + listing, len(dtab))
        header = 9 if major == 3 else 4
        while p + header <= end:
            if major == 3:
                cnt, start, _ino = struct.unpack_from(E + "BII", dtab, p)
            else:
                cnt, start = _split(int.from_bytes(dtab[p:p + 4], order), E, 8, 24)
            p += header
            for _ in range(cnt + 1):
                if major == 3:
                    if p + 5 > len(dtab):
                        raise Corrupt("directory entry")
                    off, _t = _split(int.from_bytes(dtab[p:p + 2], order), E, 13, 3)
                    size = dtab[p + 2]
                    p += 5
                else:
                    if p + 3 > len(dtab):
                        raise Corrupt("directory entry")
                    off, _t, size = _split(int.from_bytes(dtab[p:p + 3], order), E, 13, 3, 8)
                    p += 3
                name = dtab[p:p + size + 1].decode("utf-8", "replace")
                p += size + 1
                count += 1
                if count > MAX_FILES:
                    raise Corrupt("too many entries")
                ctx.check()
                child = f"{rel}/{name}" if rel else name
                ino = inode_at((start << 16) | off)
                t = ino["t"]
                if t == 1:
                    ctx.add_dir(child, mode=ino["mode"])
                    walk(ino, child, depth + 1)
                elif t == 2:
                    ctx.add_file(child, b"".join(file_bytes(ino)), mode=ino["mode"], meta={"mtime": ino["mtime"]})
                elif t == 3:
                    ctx.add_symlink(child, ino["target"].decode("utf-8", "replace"), mode=ino["mode"])
                elif t in (4, 5, 6, 7):
                    ctx.add_other(child, "device" if t in (4, 5) else "fifo", mode=ino["mode"])
                else:
                    ctx.warn(f"{child}: unknown squashfs {major} inode type {t}, not extracted")

    root = inode_at(root_ref)
    if root["t"] != 1:
        raise Corrupt("root is not a directory")
    ctx.meta["squashfs"] = {"version": major, "block_size": block_size, "inodes": inodes, "fragments": fragments}
    walk(root, "", 0)
