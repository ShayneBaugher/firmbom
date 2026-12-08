#!/usr/bin/env python3
"""Make a big-endian SquashFS 4.0 image from a little-endian one written by squashfs-tools 4.x.

squashfs-tools 4.x always writes little-endian v4 images, even on a big-endian host, so no tool here
produces a big-endian v4 image. This converter is therefore NOT tool-built. It is used only on an image that
mksquashfs wrote with ``-noI -no-xattrs -no-exports``, which leaves every metadata table uncompressed:

  * the superblock, inode table, directory table, fragment table and id table are byte-swapped field by field,
    following the on-disk v4 structures (squashfs 4.x fs/squashfs_fs.h, unsquashfs 4.x read_fs.c);
  * metadata block headers are rewritten big-endian; sizes and positions do not change, so no relayout;
  * data blocks (compressed file contents) are copied unchanged: they are byte streams with no field order.

Only the basic inode types (1..7) are handled; the tree the fixtures use has no extended inodes, xattrs or
exports, and the converter refuses anything else rather than guessing.

Usage: swap_v4.py <little-endian.sqsh> <big-endian.sqsh>
The result is verified by the caller against the input tree (see build_fixtures.py); this file does not
judge its own output.
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

NO_FRAG = 0xFFFFFFFF


def _segments(img: bytes, start: int, end: int) -> list[tuple[int, int]]:
    """(file position, length) of each uncompressed metadata payload between start and end."""
    out = []
    pos = start
    while pos < end:
        (hdr,) = struct.unpack_from("<H", img, pos)
        if not hdr & 0x8000:
            raise SystemExit(f"compressed metadata block at {pos:#x}: build with -noI")
        size = hdr & 0x7FFF
        out.append((pos, size))
        pos += 2 + size
    if pos != end:
        raise SystemExit(f"metadata stream does not end at {end:#x} (ends at {pos:#x})")
    return out


def _flatten(img: bytes, segs: list[tuple[int, int]]) -> bytearray:
    return bytearray(b"".join(img[p + 2:p + 2 + n] for p, n in segs))


def _swap_fields(src: bytes, dst: bytearray, pos: int, fields: list[tuple[str, int]]) -> None:
    """Read each little-endian field of ``src`` at ``pos`` and store it big-endian in ``dst``."""
    p = pos
    for fmt, size in fields:
        (v,) = struct.unpack_from("<" + fmt, src, p)
        struct.pack_into(">" + fmt, dst, p, v)
        p += size


def convert(src: Path, dst: Path) -> None:
    img = src.read_bytes()
    le = bytes(img)
    sb = bytearray(img[:96])
    magic = le[:4]
    if magic != b"hsqs":
        raise SystemExit("input is not a little-endian squashfs image")
    (inodes, mkfs, block_size, fragments) = struct.unpack_from("<IIII", le, 4)
    (comp, block_log, flags, no_ids, major, minor) = struct.unpack_from("<HHHHHH", le, 20)
    if major != 4 or minor != 0:
        raise SystemExit("input is not squashfs 4.0")
    (root, bytes_used, id_table, xattr, inode_table, dir_table, frag_table, lookup) = struct.unpack_from(
        "<QQQQQQQQ", le, 32)
    if xattr != 0xFFFFFFFFFFFFFFFF or lookup != 0xFFFFFFFFFFFFFFFF:
        raise SystemExit("xattr or export tables present: build with -no-xattrs -no-exports")
    out = bytearray(img)

    # --- superblock (field-by-field, magic becomes "sqsh") ------------------
    _swap_fields(le, out, 4, [("I", 4), ("I", 4), ("I", 4), ("I", 4), ("H", 2), ("H", 2), ("H", 2), ("H", 2),
                              ("H", 2), ("H", 2)])
    _swap_fields(le, out, 32, [("Q", 8)] * 8)
    out[0:4] = b"sqsh"

    # --- metadata stream extents -------------------------------------------
    # The fragment and id index arrays and their blocks are found through the superblock pointers.
    frag_index_n = (fragments * 16 + 8191) // 8192
    frag_blocks = [struct.unpack_from("<Q", le, frag_table + 8 * i)[0] for i in range(frag_index_n)]
    id_index_n = (no_ids * 4 + 8191) // 8192
    id_blocks = [struct.unpack_from("<Q", le, id_table + 8 * i)[0] for i in range(id_index_n)]
    tail = sorted(p for p in [frag_table, id_table, *frag_blocks, *id_blocks] if p > dir_table)
    dir_end = tail[0] if tail else bytes_used

    inode_segs = _segments(le, inode_table, dir_table)
    dir_segs = _segments(le, dir_table, dir_end)
    iflat = _flatten(le, inode_segs)
    dflat = _flatten(le, dir_segs)
    iout = bytearray(iflat)
    dout = bytearray(dflat)

    # --- inode table ---------------------------------------------------------
    dir_listings: list[tuple[int, int]] = []  # (flat offset in the directory stream, byte length)
    pos = 0
    bs = block_size
    while pos < len(iflat):
        _swap_fields(iflat, iout, pos, [("H", 2), ("H", 2), ("H", 2), ("H", 2), ("I", 4), ("I", 4)])
        typ = struct.unpack_from("<H", iflat, pos)[0]
        if typ == 1:  # basic dir: block_index, link_count, file_size(u16), block_offset(u16), parent
            _swap_fields(iflat, iout, pos + 16, [("I", 4), ("I", 4), ("H", 2), ("H", 2), ("I", 4)])
            block_index, file_size, block_offset = (struct.unpack_from("<I", iflat, pos + 16)[0],
                                                    struct.unpack_from("<H", iflat, pos + 24)[0],
                                                    struct.unpack_from("<H", iflat, pos + 26)[0])
            dir_listings.append((block_index, block_offset, file_size))
            pos += 32
        elif typ == 2:  # basic file: blocks_start, fragment, block_offset, file_size, block list
            _swap_fields(iflat, iout, pos + 16, [("I", 4), ("I", 4), ("I", 4), ("I", 4)])
            frag, file_size = struct.unpack_from("<I", iflat, pos + 20)[0], struct.unpack_from("<I", iflat, pos + 28)[0]
            if frag == NO_FRAG:
                nblocks = (file_size + bs - 1) // bs
            else:
                nblocks = file_size // bs
            _swap_fields(iflat, iout, pos + 32, [("I", 4)] * nblocks)
            pos += 32 + 4 * nblocks
        elif typ == 3:  # basic symlink: link_count, symlink_size, target bytes
            _swap_fields(iflat, iout, pos + 16, [("I", 4), ("I", 4)])
            tlen = struct.unpack_from("<I", iflat, pos + 20)[0]
            pos += 24 + tlen
        elif typ in (4, 5):  # basic device: link_count, rdev
            _swap_fields(iflat, iout, pos + 16, [("I", 4), ("I", 4)])
            pos += 24
        elif typ in (6, 7):  # basic fifo / socket: link_count
            _swap_fields(iflat, iout, pos + 16, [("I", 4)])
            pos += 20
        elif typ == 8:  # extended dir: link, file_size, block_index, parent, index_count(H), block_offset(H), xattr
            _swap_fields(iflat, iout, pos + 16, [("I", 4), ("I", 4), ("I", 4), ("I", 4), ("H", 2), ("H", 2), ("I", 4)])
            file_size = struct.unpack_from("<I", iflat, pos + 20)[0]
            block_index = struct.unpack_from("<I", iflat, pos + 24)[0]
            index_count = struct.unpack_from("<H", iflat, pos + 32)[0]
            block_offset = struct.unpack_from("<H", iflat, pos + 34)[0]
            dir_listings.append((block_index, block_offset, file_size))
            p = pos + 40
            for _ in range(index_count):  # dir index: index u32, start_block u32, size u8, name
                _swap_fields(iflat, iout, p, [("I", 4), ("I", 4)])
                p += 9 + iflat[p + 8] + 1
            pos = p
        elif typ == 9:  # extended file: blocks_start Q, file_size Q, sparse Q, link, fragment, block_offset, xattr
            _swap_fields(iflat, iout, pos + 16, [("Q", 8), ("Q", 8), ("Q", 8), ("I", 4), ("I", 4), ("I", 4), ("I", 4)])
            file_size = struct.unpack_from("<Q", iflat, pos + 24)[0]
            frag = struct.unpack_from("<I", iflat, pos + 44)[0]
            if frag == NO_FRAG:
                nblocks = (file_size + bs - 1) // bs
            else:
                nblocks = file_size // bs
            _swap_fields(iflat, iout, pos + 56, [("I", 4)] * nblocks)
            pos += 56 + 4 * nblocks
        elif typ == 10:  # extended symlink: link, target_size, target, xattr after the target
            _swap_fields(iflat, iout, pos + 16, [("I", 4), ("I", 4)])
            tlen = struct.unpack_from("<I", iflat, pos + 20)[0]
            _swap_fields(iflat, iout, pos + 24 + tlen, [("I", 4)])
            pos += 28 + tlen
        elif typ in (11, 12):  # extended device: link, rdev, xattr
            _swap_fields(iflat, iout, pos + 16, [("I", 4), ("I", 4), ("I", 4)])
            pos += 28
        elif typ in (13, 14):  # extended fifo / socket: link, xattr
            _swap_fields(iflat, iout, pos + 16, [("I", 4), ("I", 4)])
            pos += 24
        else:
            raise SystemExit(f"inode type {typ} at inode-stream offset {pos:#x} is not handled by this converter")
    # inodes were swapped in place in iout; check the stream ended exactly
    if pos != len(iflat):
        raise SystemExit("inode stream does not end on a record boundary")

    # --- directory listings --------------------------------------------------
    # Each directory's listing starts at (its block, its offset) in the directory stream; the block is a file
    # position relative to the directory table, so map it to the flat stream first.
    base_of = {}
    off = 0
    for p, n in dir_segs:
        base_of[p - dir_table] = off
        off += n
    for block_index, block_offset, file_size in dir_listings:
        if block_index not in base_of:
            raise SystemExit("directory inode points at a block that is not a metadata block start")
        start = base_of[block_index] + block_offset
        n = file_size - 3
        p = start
        end = start + n
        while p < end:
            _swap_fields(dflat, dout, p, [("I", 4), ("I", 4), ("I", 4)])  # count, start_block, inode_number
            count = struct.unpack_from("<I", dflat, p)[0] + 1
            p += 12
            for _ in range(count):
                _swap_fields(dflat, dout, p, [("H", 2), ("h", 2), ("H", 2), ("H", 2)])
                sz = struct.unpack_from("<H", dflat, p + 6)[0] + 1
                p += 8 + sz

    # --- fragment table and its index ---------------------------------------
    for i in range(frag_index_n):
        struct.pack_into(">Q", out, frag_table + 8 * i, frag_blocks[i])
    for i, bp in enumerate(frag_blocks):
        (hdr,) = struct.unpack_from("<H", le, bp)
        if not hdr & 0x8000:
            raise SystemExit("compressed fragment table block: build with -noI")
        n_entries = min(512, fragments - i * 512)
        for k in range(n_entries):
            e = bp + 2 + 16 * k
            _swap_fields(le, out, e, [("Q", 8), ("I", 4), ("I", 4)])
        struct.pack_into(">H", out, bp, hdr)

    # --- id table ------------------------------------------------------------
    for i in range(id_index_n):
        struct.pack_into(">Q", out, id_table + 8 * i, id_blocks[i])
    for i, bp in enumerate(id_blocks):
        (hdr,) = struct.unpack_from("<H", le, bp)
        if not hdr & 0x8000:
            raise SystemExit("compressed id table block: build with -noI")
        n_entries = min(2048, no_ids - i * 2048)
        for k in range(n_entries):
            _swap_fields(le, out, bp + 2 + 4 * k, [("I", 4)])
        struct.pack_into(">H", out, bp, hdr)

    # --- metadata headers and streams -----------------------------------------
    for p, n in inode_segs + dir_segs:
        struct.pack_into(">H", out, p, struct.unpack_from("<H", le, p)[0])
    # the swapped flats (inode, directory) are written back into their block payloads
    off = 0
    for p, n in inode_segs:
        out[p + 2:p + 2 + n] = iout[off:off + n]
        off += n
    off = 0
    for p, n in dir_segs:
        out[p + 2:p + 2 + n] = dout[off:off + n]
        off += n

    dst.write_bytes(bytes(out))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    convert(Path(sys.argv[1]), Path(sys.argv[2]))
