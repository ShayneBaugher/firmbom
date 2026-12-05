"""Virtual machine disk images: QCOW2, VMDK (monolithic sparse, streamOptimized), VHD (dynamic), VDI.

Virtual appliances and x86 firmware builds (OpenWrt's x86 targets, network and security appliances) ship
their disks in these formats. Each is expanded to one raw disk image, in guest order and streamed, so the
partition table and filesystems inside are found as for a plain disk. Unallocated space reads as zeros.

QCOW2 (big-endian): header ("QFI\\xfb", version 2/3, cluster_bits, virtual size, L1 table), two-level
tables mapping guest clusters to host clusters; L2 entries flag compressed clusters (raw deflate) and, in
version 3, all-zero clusters. A backing file, encryption or extended L2 entries are reported, not guessed.
Version 1 (VirtualBox and old QEMU) has its own header with an explicit L2 size and marks compressed
clusters in bit 63, the compressed length in the bits above the host offset.

VMDK sparse extent (little-endian, "KDMV"): capacity and grain size in sectors, a grain directory of grain
tables of grain offsets (0 unallocated, 1 zero). streamOptimized extents compress each grain (zlib) behind
a 12-byte marker and may keep the directory in a footer at the end of the file.

VHD dynamic disk: a 512-byte footer ("conectix", copied at the start), a dynamic header ("cxsparse") with
the block allocation table; each allocated block is a sector bitmap followed by the block's data.
Differencing disks need their parent: what they hold is expanded, the rest reads as zeros.
"""

from __future__ import annotations

import struct
import zlib
from typing import Iterator

from ..base import CHUNK, Handler, LimitExceeded, NotThisFormat, read_at
from .partitions import GenReader, budget, file_end

MAX_TABLE_BYTES = 64 << 20  # L1/L2, grain directory/tables and BAT kept in memory
SECTOR = 512


def _zeros(n: int) -> Iterator[bytes]:
    while n > 0:
        k = min(CHUNK, n)
        yield bytes(k)
        n -= k


def _emit(ctx, name: str, size: int, blocks: Iterator[bytes], meta: dict) -> None:
    if size > budget(ctx):
        raise LimitExceeded(f"virtual disk of {size} bytes exceeds the output budget")
    ctx.meta.update(meta)
    ctx.add_file(name, GenReader(blocks))


# ------------------------------------------------------------------------------------------------ QCOW2

QCOW_MAGIC = b"QFI\xfb"
_QCOW_OFFSET = 0x00FFFFFFFFFFFE00
_QCOW_COMPRESSED = 1 << 62
_V1_COMPRESSED = 1 << 63
_V1_OFFSET = (1 << 63) - 1


def _OFF(v1: bool) -> int:  # noqa: N802 - the host-offset mask of an L2 entry
    return _V1_OFFSET if v1 else _QCOW_OFFSET


def qcow2_header(f, offset: int, end: int) -> dict:
    h = read_at(f, offset, 112)
    if len(h) < 48 or h[:4] != QCOW_MAGIC:
        raise NotThisFormat("no QCOW magic")
    if struct.unpack_from(">I", h, 4)[0] == 1:
        return _qcow1_header(h, offset, end)
    if len(h) < 72:
        raise NotThisFormat("short QCOW2 header")
    version, bf_off, bf_size, cbits, size, crypt, l1_size, l1_off = struct.unpack_from(">IQIIQIIQ", h, 4)
    if version not in (2, 3) or not 9 <= cbits <= 21 or size == 0 or size > (1 << 50):
        raise NotThisFormat("implausible QCOW2 header")
    csize = 1 << cbits
    l2_entries = csize // 8
    if l1_size * l2_entries * csize < size or l1_size * 8 > MAX_TABLE_BYTES or offset + l1_off + l1_size * 8 > end:
        raise NotThisFormat("QCOW2 L1 table out of range")
    incompat = struct.unpack_from(">Q", h, 72)[0] if version == 3 and len(h) >= 80 else 0
    hdr_len = struct.unpack_from(">I", h, 100)[0] if version == 3 and len(h) >= 104 else 72
    compression = h[104] if version == 3 and hdr_len > 104 and len(h) > 104 else 0
    return {"version": version, "cluster_bits": cbits, "size": size, "crypt": crypt, "l1_size": l1_size,
            "l1_offset": l1_off, "backing": bf_off != 0 and bf_size != 0, "incompat": incompat,
            "compression": compression}


def _qcow1_header(h: bytes, offset: int, end: int) -> dict:
    """QCOW version 1 (VirtualBox, old QEMU): mtime instead of cluster_bits, then 8-bit cluster and L2
    sizes; compressed L2 entries keep the compressed size in the bits above the offset."""
    bf_off, bf_size, _mtime, size, cbits, l2bits, crypt, l1_off = struct.unpack_from(">QIIQBBxxIQ", h, 8)
    if not 9 <= cbits <= 16 or not 6 <= l2bits <= 16 or size == 0 or size > (1 << 50):
        raise NotThisFormat("implausible QCOW header")
    span = 1 << (cbits + l2bits)
    l1_size = (size + span - 1) // span
    if l1_size * 8 > MAX_TABLE_BYTES or offset + l1_off + l1_size * 8 > end:
        raise NotThisFormat("QCOW L1 table out of range")
    return {"version": 1, "cluster_bits": cbits, "l2_bits": l2bits, "size": size, "crypt": crypt,
            "l1_size": l1_size, "l1_offset": l1_off, "backing": bf_off != 0 and bf_size != 0, "incompat": 0,
            "compression": 0}


class Qcow2(Handler):
    name = "qcow2"
    magics = [(0, QCOW_MAGIC)]
    priority = 60

    def probe(self, f, offset, size):
        try:
            qcow2_header(f, offset, size)
        except (NotThisFormat, struct.error):
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        f = open(src, "rb")
        end = file_end(f, offset, length)
        h = qcow2_header(f, offset, end)
        if h["crypt"]:
            f.close()
            raise NotThisFormat("encrypted QCOW2 image")
        # dirty and corrupt bits are harmless; a compression-type field is fine when it says zlib; an
        # external data file or extended L2 entries are not supported
        allowed = 0x3 | (0x8 if h["compression"] == 0 else 0)
        if h["incompat"] & ~allowed:
            f.close()
            raise NotThisFormat(f"QCOW2 incompatible features {h['incompat']:#x} not supported")
        if h["backing"]:
            ctx.warn("QCOW2 image has a backing file: clusters it does not hold read as zeros")
        cbits = h["cluster_bits"]
        csize = 1 << cbits
        v1 = h["version"] == 1
        l2n = (1 << h["l2_bits"]) if v1 else csize // 8
        l1 = struct.unpack(f">{h['l1_size']}Q", read_at(f, offset + h["l1_offset"], h["l1_size"] * 8))
        size = h["size"]
        x = 62 - (cbits - 8)

        def gen() -> Iterator[bytes]:
            try:
                guest = 0
                for l1e in l1:
                    if guest >= size:
                        return
                    l2_off = l1e & (_V1_OFFSET if v1 else _QCOW_OFFSET)
                    span = min(l2n * csize, size - guest)
                    if not l2_off or offset + l2_off + l2n * 8 > end:
                        yield from _zeros(span)
                        guest += span
                        continue
                    l2 = struct.unpack(f">{l2n}Q", read_at(f, offset + l2_off, l2n * 8))
                    for e in l2:
                        if guest >= size:
                            return
                        ctx.check()
                        n = min(csize, size - guest)
                        if v1 and e & _V1_COMPRESSED:
                            coff = e & ((1 << (63 - cbits)) - 1)
                            clen = (e >> (63 - cbits)) & (csize - 1)
                        elif not v1 and e & _QCOW_COMPRESSED:
                            coff = e & ((1 << x) - 1)
                            nsec = ((e >> x) & ((1 << (cbits - 8)) - 1)) + 1
                            clen = nsec * SECTOR - (coff & (SECTOR - 1))
                        else:
                            coff = None
                        if coff is not None:
                            raw = read_at(f, offset + coff, min(clen, end - offset - coff)) if offset + coff < end else b""
                            try:
                                data = zlib.decompressobj(-15).decompress(raw, csize)
                            except zlib.error:
                                data = b""
                            yield (data + bytes(csize))[:n]
                        elif (not v1 and e & 1) or not (e & _OFF(v1)) or offset + (e & _OFF(v1)) >= end:
                            yield bytes(n)  # zero cluster, unallocated, or out of the file
                        else:
                            data = read_at(f, offset + (e & _OFF(v1)), n)
                            yield data + bytes(n - len(data))
                        guest += n
                if guest < size:
                    yield from _zeros(size - guest)
            finally:
                f.close()

        ctx.consumed = end - offset
        _emit(ctx, "disk.raw", size, gen(), {"qcow2": {"version": h["version"], "cluster_size": csize,
                                                        "virtual_size": size, "backing_file": h["backing"]}})


# ------------------------------------------------------------------------------------------------- VMDK

VMDK_MAGIC = b"KDMV"
_GD_AT_END = 0xFFFFFFFFFFFFFFFF


def vmdk_header(f, offset: int) -> dict:
    h = read_at(f, offset, 512)
    if len(h) < 79 or h[:4] != VMDK_MAGIC:
        raise NotThisFormat("no VMDK sparse magic")
    version, flags, capacity, grain, desc_off, desc_size, gtes, _rgd, gd, _over, _unclean = \
        struct.unpack_from("<IIQQQQIQQQB", h, 4)
    comp = struct.unpack_from("<H", h, 77)[0]
    if version not in (1, 2, 3) or not 1 <= grain <= 2048 or grain & (grain - 1) or capacity == 0 \
            or capacity > (1 << 41) or not 1 <= gtes <= 65536:
        raise NotThisFormat("implausible VMDK header")
    return {"version": version, "flags": flags, "capacity": capacity, "grain": grain, "gtes": gtes, "gd": gd,
            "compression": comp, "descriptor": (desc_off, desc_size)}


class Vmdk(Handler):
    name = "vmdk"
    magics = [(0, VMDK_MAGIC)]
    priority = 60

    def probe(self, f, offset, size):
        try:
            vmdk_header(f, offset)
        except (NotThisFormat, struct.error):
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        f = open(src, "rb")
        end = file_end(f, offset, length)
        h = vmdk_header(f, offset)
        if h["gd"] == _GD_AT_END:  # streamOptimized: the header copy in the footer has the directory
            if end - offset < 1536:
                f.close()
                raise NotThisFormat("VMDK footer missing")
            h = vmdk_header(f, end - 1024)
            if h["gd"] == _GD_AT_END:
                f.close()
                raise NotThisFormat("VMDK footer without grain directory")
        compressed = bool(h["flags"] & (1 << 16)) and h["compression"] == 1
        grain_bytes = h["grain"] * SECTOR
        gt_cover = h["gtes"] * grain_bytes
        size = h["capacity"] * SECTOR
        n_gd = (size + gt_cover - 1) // gt_cover
        if n_gd * 4 > MAX_TABLE_BYTES or offset + h["gd"] * SECTOR + n_gd * 4 > end:
            f.close()
            raise NotThisFormat("VMDK grain directory out of range")
        gd = struct.unpack(f"<{n_gd}I", read_at(f, offset + h["gd"] * SECTOR, n_gd * 4))
        desc = b""
        if h["descriptor"][0] and h["descriptor"][1] <= 2048:
            desc = read_at(f, offset + h["descriptor"][0] * SECTOR, h["descriptor"][1] * SECTOR).split(b"\x00")[0]

        def grain(sec: int) -> bytes:
            pos = offset + sec * SECTOR
            if pos >= end:
                return b""
            if not compressed:
                return read_at(f, pos, grain_bytes)
            hdr = read_at(f, pos, 12)
            if len(hdr) < 12:
                return b""
            clen = struct.unpack_from("<I", hdr, 8)[0]
            if clen > grain_bytes * 2 + 1024:
                return b""
            # decode at most one grain: a whole-buffer zlib.decompress() of a hostile 2 MiB grain inflates to ~2 GiB
            d = zlib.decompressobj()
            try:
                out = d.decompress(read_at(f, pos + 12, clen), grain_bytes)
                if len(out) < grain_bytes:
                    out += d.flush()
                    if not d.eof:  # truncated stream: zlib.decompress() raised here before
                        return b""
            except zlib.error:
                return b""
            return out[:grain_bytes]

        def gen() -> Iterator[bytes]:
            try:
                guest = 0
                for gde in gd:
                    span = min(gt_cover, size - guest)
                    if span <= 0:
                        return
                    if gde == 0 or offset + gde * SECTOR + h["gtes"] * 4 > end:
                        yield from _zeros(span)
                        guest += span
                        continue
                    gt = struct.unpack(f"<{h['gtes']}I", read_at(f, offset + gde * SECTOR, h["gtes"] * 4))
                    for gte in gt:
                        if guest >= size:
                            return
                        ctx.check()
                        n = min(grain_bytes, size - guest)
                        data = grain(gte) if gte > 1 else b""
                        yield (data + bytes(n))[:n] if len(data) != n else data
                        guest += n
            finally:
                f.close()

        ctx.consumed = end - offset
        meta = {"vmdk": {"capacity": size, "grain_size": grain_bytes, "compressed": compressed}}
        if desc:
            meta["vmdk"]["descriptor"] = desc.decode("utf-8", "replace")[:2000]
        _emit(ctx, "disk.raw", size, gen(), meta)


# -------------------------------------------------------------------------------------------------- VHD

VHD_MAGIC = b"conectix"
_VHD_FIXED, _VHD_DYNAMIC, _VHD_DIFF = 2, 3, 4


def vhd_footer(f, pos: int) -> dict:
    b = read_at(f, pos, 512)
    if len(b) < 512 or b[:8] != VHD_MAGIC:
        raise NotThisFormat("no VHD footer")
    data_off = struct.unpack_from(">Q", b, 16)[0]
    cur_size = struct.unpack_from(">Q", b, 48)[0]
    dtype = struct.unpack_from(">I", b, 60)[0]
    csum = struct.unpack_from(">I", b, 64)[0]
    calc = (~sum(b[:64] + b"\x00" * 4 + b[68:]) & 0xFFFFFFFF)
    if csum != calc or dtype not in (_VHD_FIXED, _VHD_DYNAMIC, _VHD_DIFF) or cur_size == 0:
        raise NotThisFormat("bad VHD footer")
    return {"data_offset": data_off, "size": cur_size, "type": dtype}


class Vhd(Handler):
    name = "vhd"
    magics = [(0, VHD_MAGIC)]
    priority = 60

    def probe(self, f, offset, size):
        try:
            ft = vhd_footer(f, offset)
        except (NotThisFormat, struct.error):
            return None
        if ft["type"] == _VHD_FIXED:
            return None  # a fixed disk is the raw disk followed by its footer: carving finds what is inside
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        f = open(src, "rb")
        end = file_end(f, offset, length)
        ft = vhd_footer(f, offset)
        dh = read_at(f, offset + ft["data_offset"], 1024)
        if len(dh) < 1024 or dh[:8] != b"cxsparse":
            f.close()
            raise NotThisFormat("no VHD dynamic header")
        table_off, _hv, max_entries, block_size = struct.unpack_from(">QIII", dh, 16)
        if not block_size or block_size % SECTOR or block_size > (1 << 28) or max_entries * 4 > MAX_TABLE_BYTES \
                or offset + table_off + max_entries * 4 > end:
            f.close()
            raise NotThisFormat("VHD block table out of range")
        if ft["type"] == _VHD_DIFF:
            ctx.warn("VHD differencing disk: blocks held by the parent disk read as zeros")
        bat = struct.unpack(f">{max_entries}I", read_at(f, offset + table_off, max_entries * 4))
        bitmap = ((block_size // SECTOR + 7) // 8 + SECTOR - 1) // SECTOR * SECTOR
        size = ft["size"]

        def gen() -> Iterator[bytes]:
            try:
                guest = 0
                for e in bat:
                    if guest >= size:
                        return
                    ctx.check()
                    n = min(block_size, size - guest)
                    pos = offset + e * SECTOR + bitmap
                    if e == 0xFFFFFFFF or pos >= end:
                        yield from _zeros(n)
                    else:
                        data = read_at(f, pos, n)
                        yield data + bytes(n - len(data))
                    guest += n
                if guest < size:
                    yield from _zeros(size - guest)
            finally:
                f.close()

        ctx.consumed = end - offset
        _emit(ctx, "disk.raw", size, gen(), {"vhd": {"type": "differencing" if ft["type"] == _VHD_DIFF
                                                     else "dynamic", "size": size, "block_size": block_size}})


# -------------------------------------------------------------------------------------------------- VDI

VDI_SIGNATURE = 0xBEDA107F
_VDI_FREE, _VDI_ZERO = 0xFFFFFFFF, 0xFFFFFFFE


def vdi_header(f, offset: int, end: int) -> dict:
    h = read_at(f, offset, 0x190)
    if len(h) < 0x188 or struct.unpack_from("<I", h, 0x40)[0] != VDI_SIGNATURE:
        raise NotThisFormat("no VDI signature")
    version, hsize, itype, _flags = struct.unpack_from("<IIII", h, 0x44)
    off_blocks, off_data = struct.unpack_from("<II", h, 0x154)
    size, block, extra, nblocks, _alloc = struct.unpack_from("<QIIII", h, 0x170)
    if version >> 16 != 1 or hsize < 0x180 or itype not in (1, 2, 3, 4) or not 1 <= block <= (1 << 28) \
            or block % SECTOR or extra > block or size == 0 or size > (1 << 50) or nblocks * 4 > MAX_TABLE_BYTES \
            or nblocks * block < size or offset + off_blocks + nblocks * 4 > end:
        raise NotThisFormat("implausible VDI header")
    return {"type": itype, "size": size, "block": block, "extra": extra, "blocks": nblocks,
            "off_blocks": off_blocks, "off_data": off_data}


class Vdi(Handler):
    """VirtualBox disk image: a pre-header line, the 1.1 header, a block map of u32 block numbers (free and
    zero blocks are flagged) and the blocks, each after ``extra`` bytes. Differencing images need their parent."""
    name = "vdi"
    magics = [(0x40, struct.pack("<I", VDI_SIGNATURE))]
    priority = 60

    def probe(self, f, offset, size):
        try:
            vdi_header(f, offset, offset + size)
        except (NotThisFormat, struct.error):
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        f = open(src, "rb")
        end = file_end(f, offset, length)
        h = vdi_header(f, offset, end)
        if h["type"] == 4:
            ctx.warn("VDI differencing image: blocks held by the parent image read as zeros")
        bmap = struct.unpack(f"<{h['blocks']}I", read_at(f, offset + h["off_blocks"], h["blocks"] * 4))
        size, block, stride = h["size"], h["block"], h["block"] + h["extra"]

        def gen() -> Iterator[bytes]:
            try:
                guest = 0
                for e in bmap:
                    if guest >= size:
                        return
                    ctx.check()
                    n = min(block, size - guest)
                    pos = offset + h["off_data"] + e * stride + h["extra"]
                    if e in (_VDI_FREE, _VDI_ZERO) or pos >= end:
                        yield from _zeros(n)
                    else:
                        data = read_at(f, pos, n)
                        yield data + bytes(n - len(data))
                    guest += n
                if guest < size:
                    yield from _zeros(size - guest)
            finally:
                f.close()

        ctx.consumed = end - offset
        _emit(ctx, "disk.raw", size, gen(), {"vdi": {"type": {1: "dynamic", 2: "fixed", 3: "undo",
                                                              4: "differencing"}[h["type"]],
                                                     "size": size, "block_size": block}})


HANDLERS = [Qcow2, Vmdk, Vhd, Vdi]
