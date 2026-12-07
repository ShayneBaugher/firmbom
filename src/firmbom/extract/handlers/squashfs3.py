"""Pure-Python reader for squashfs 3.x (little-endian): the root filesystem of many routers and cameras built before 2009.

The format was checked against an independent reader (sasquatch/unsquashfs) on images written for the purpose:

- superblock (packed): magic, inodes, bytes_used_2, uid_start_2, guid_start_2, inode_table_start_2,
  directory_table_start_2, major u16 (byte 28), minor u16, block_size_1 u16, block_log u16, flags u8, no_uids u8,
  no_guids u8, mkfs_time u32 (byte 39), root_inode u64 (43), block_size u32 (51), fragments u32 (55),
  fragment_table_start_2 u32 (59), then the 64-bit bytes_used (63), uid_start, guid_start, inode_table_start,
  directory_table_start, fragment_table_start, lookup_table_start;
- metadata blocks: u16 length (bit 15 set: stored uncompressed), at most 8192 bytes once decoded; an inode or directory
  position is (offset of its block in the table) and (offset inside the decoded block);
- inode: type:4 | mode:12 | uid:8 | gid:8, mtime, inode_number; a regular file adds start_block u64, fragment u32,
  offset u32, file_size u32 and one u32 per block (bit 24: stored uncompressed; 0: a block of zeros); a directory adds
  nlink u32, file_size:19 | offset:13, start_block u32; a symlink adds nlink u32, size u16 and the target;
- directory: header (count-1 u8, start_block u32, inode_number u32, 9 bytes) and entries (offset:13 | type:3 as u16,
  size-1 u8, inode delta s16, name), the listing being file_size - 3 bytes long;
- fragments: an index of u64 offsets of metadata blocks of {start_block u64, size u32, unused u32}.

Blocks are zlib; images from vendor tool chains (``sqlz``, ``shsq`` ... magics) use LZMA with either framing, which
is tried when zlib fails. Big-endian images are read too (every field swapped, bit fields counted from the high end); the "large" inode\ntypes are not read here (reported by the caller).
"""

from __future__ import annotations

import lzma
import struct
import zlib

from ..base import ExtractContext, NotThisFormat

INVALID_FRAG = 0xFFFFFFFF
MAX_FILES = 200_000
DIR_T, REG_T, LNK_T = 1, 2, 3
ENTRY_TYPES = {1: "dir", 2: "reg", 3: "lnk"}


class _Bad(Exception):
    pass


def _decompress(data: bytes, want: int) -> bytes:
    try:
        d = zlib.decompressobj()
        out = d.decompress(data, want or 0) if want else d.decompress(data)
        if out or not data:
            return out
    except zlib.error:
        pass
    try:
        d2 = lzma.LZMADecompressor(lzma.FORMAT_ALONE)
        out = d2.decompress(data)
        if out:
            return out
    except lzma.LZMAError:
        pass
    if len(data) > 6 and data[0] < 225:
        filt = [{"id": lzma.FILTER_LZMA1, "dict_size": max(int.from_bytes(data[1:5], "little"), 4096),
                 "lc": data[0] % 9, "lp": (data[0] // 9) % 5, "pb": data[0] // 45}]
        try:
            d3 = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=filt)
            return d3.decompress(data[5:], max_length=want) if want else d3.decompress(data[5:])
        except lzma.LZMAError:
            pass
    raise _Bad("block does not decompress")


class _Image:
    def __init__(self, f, base: int, limit: int, E: str = "<"):
        self.f, self.base, self.limit, self.E = f, base, limit, E

    def read(self, pos: int, n: int) -> bytes:
        if pos < 0 or n < 0 or pos + n > self.limit:
            raise _Bad("read outside the image")
        self.f.seek(self.base + pos)
        b = self.f.read(n)
        if len(b) != n:
            raise _Bad("short read")
        return b

    def table(self, start: int, end: int) -> tuple[bytes, dict[int, int]]:
        """The decoded metadata blocks in [start, end): the bytes, and block offset -> position in them."""
        out = bytearray()
        index: dict[int, int] = {}
        pos = start
        while pos < end:
            (hdr,) = struct.unpack(self.E + "H", self.read(pos, 2))
            n = hdr & 0x7FFF
            if n == 0 or n > 8192 + 64:
                raise _Bad("bad metadata block length")
            raw = self.read(pos + 2, n)
            index[pos - start] = len(out)
            out += raw if hdr & 0x8000 else _decompress(raw, 8192)
            pos += 2 + n
            if len(out) > 256 << 20:
                raise _Bad("metadata table too large")
        return bytes(out), index


def read_squashfs3(f, offset: int, length: int, ctx: ExtractContext) -> None:
    head = f.read(4) if f.seek(offset) is not None else b""
    if head in (b"hsqs", b"shsq", b"hsqt", b"sqlz"):
        E = "<"
    elif head in (b"sqsh", b"qshs", b"tqsh"):
        E = ">"
    else:
        raise NotThisFormat("not a squashfs 3 magic")
    img = _Image(f, offset, length, E)
    sb = img.read(0, 119)
    major, minor = struct.unpack_from(E + "HH", sb, 28)
    if major != 3:
        raise NotThisFormat(f"squashfs version {major}")
    (inodes,) = struct.unpack_from(E + "I", sb, 4)
    flags = sb[36]
    (root_inode,) = struct.unpack_from(E + "Q", sb, 43)
    block_size, fragments = struct.unpack_from(E + "II", sb, 51)
    used, uid_start, gid_start, it_start, dt_start, frag_start, _lookup = struct.unpack_from(E + "QQQQQQQ", sb, 63)
    if not 512 <= block_size <= 1 << 20 or block_size & (block_size - 1):
        raise _Bad("block size")
    if not it_start < dt_start <= length:
        raise _Bad("table offsets")
    # the directory table ends where the next table begins
    dt_end = frag_start if fragments and frag_start > dt_start else min(uid_start, gid_start, used)
    if dt_end <= dt_start:
        dt_end = min(x for x in (uid_start, gid_start, used) if x > dt_start)
    itab, iidx = img.table(it_start, dt_start)
    dtab, didx = img.table(dt_start, dt_end)

    frag_entries: list[tuple[int, int]] = []
    if fragments and frag_start < length:
        nblocks = (fragments * 16 + 8191) // 8192
        for i in range(nblocks):
            (mpos,) = struct.unpack(E + "Q", img.read(frag_start + 8 * i, 8))
            (hdr,) = struct.unpack(E + "H", img.read(mpos, 2))
            n = hdr & 0x7FFF
            raw = img.read(mpos + 2, n)
            blk = raw if hdr & 0x8000 else _decompress(raw, 8192)
            for j in range(0, len(blk) - 15, 16):
                start, size, _ = struct.unpack_from(E + "QII", blk, j)
                frag_entries.append((start, size))
    frag_cache: dict[int, bytes] = {}

    def fragment(idx: int) -> bytes:
        if idx not in frag_cache:
            if idx >= len(frag_entries):
                raise _Bad("fragment index")
            start, size = frag_entries[idx]
            n = size & 0xFFFFFF
            raw = img.read(start, n)
            frag_cache[idx] = raw if size & (1 << 24) else _decompress(raw, block_size)
        return frag_cache[idx]

    def inode_at(ref: int):
        blk, off = ref >> 16, ref & 0xFFFF
        if blk not in iidx:
            raise _Bad("inode block")
        p = iidx[blk] + off
        w, mtime, ino = struct.unpack_from(E + "III", itab, p)
        # type:4 | mode:12 | uid:8 | gid:8, counted from the low bit (little-endian) or the high bit (big-endian)
        t, mode = (w & 0xF, (w >> 4) & 0xFFF) if E == "<" else (w >> 28, (w >> 16) & 0xFFF)
        body = p + 12
        if t == DIR_T:
            nlink, w2, start = struct.unpack_from(E + "III", itab, body)
            size, off = (w2 & 0x7FFFF, w2 >> 19) if E == "<" else (w2 >> 13, w2 & 0x1FFF)
            return {"t": t, "mode": mode, "mtime": mtime, "size": size, "off": off, "start": start}
        if t == REG_T:
            start, frag, off2, size = struct.unpack_from(E + "QIII", itab, body)
            nb = size // block_size if frag != INVALID_FRAG else (size + block_size - 1) // block_size
            blocks = struct.unpack_from(f"{E}{nb}I", itab, body + 20) if nb else ()
            return {"t": t, "mode": mode, "mtime": mtime, "start": start, "frag": frag, "off": off2, "size": size,
                    "blocks": blocks}
        if t == LNK_T:
            _nlink, n = struct.unpack_from(E + "IH", itab, body)
            return {"t": t, "mode": mode, "mtime": mtime, "target": itab[body + 6:body + 6 + n]}
        return {"t": t, "mode": mode, "mtime": mtime}

    def file_bytes(ino: dict):
        pos = ino["start"]
        total = 0
        for w in ino["blocks"]:
            ctx.check()
            n = w & 0xFFFFFF
            if n == 0:
                chunk = bytes(min(block_size, ino["size"] - total))
            else:
                raw = img.read(pos, n)
                chunk = raw if w & (1 << 24) else _decompress(raw, block_size)
                pos += n
            total += len(chunk)
            yield chunk
        if ino["frag"] != INVALID_FRAG:
            tail = ino["size"] - total
            if tail > 0:
                yield fragment(ino["frag"])[ino["off"]:ino["off"] + tail]

    count = 0

    def walk(dir_ino: dict, rel: str, depth: int) -> None:
        nonlocal count
        if depth > 64 or dir_ino["size"] < 3:
            return
        blk = dir_ino["start"]
        if blk not in didx:
            raise _Bad("directory block")
        p = didx[blk] + dir_ino["off"]
        end = p + dir_ino["size"] - 3
        while p + 9 <= end:
            cnt, start, _ino = struct.unpack_from(E + "BII", dtab, p)
            p += 9
            for _ in range(cnt + 1):
                if p + 5 > len(dtab):
                    raise _Bad("directory entry")
                w, size, _delta = struct.unpack_from(E + "HBh", dtab, p)
                p += 5
                name = dtab[p:p + size + 1].decode("utf-8", "replace")
                p += size + 1
                count += 1
                if count > MAX_FILES:
                    raise _Bad("too many entries")
                ctx.check()
                child = f"{rel}/{name}" if rel else name
                ino = inode_at((start << 16) | ((w & 0x1FFF) if E == "<" else (w >> 3)))
                t = ino["t"]
                if t == DIR_T:
                    ctx.add_dir(child, mode=ino["mode"])
                    walk(ino, child, depth + 1)
                elif t == REG_T:
                    ctx.add_file(child, b"".join(file_bytes(ino)), mode=ino["mode"], meta={"mtime": ino["mtime"]})
                elif t == LNK_T:
                    ctx.add_symlink(child, ino["target"].decode("utf-8", "replace"), mode=ino["mode"])
                else:
                    ctx.add_other(child, "device" if t in (4, 5) else "fifo", mode=ino["mode"])

    root = inode_at(root_inode)
    if root["t"] != DIR_T:
        raise _Bad("root is not a directory")
    ctx.meta["squashfs"] = {"version": 3, "block_size": block_size, "inodes": inodes, "fragments": fragments,
                            "flags": flags}
    walk(root, "", 0)
