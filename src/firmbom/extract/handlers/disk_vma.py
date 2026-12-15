"""Proxmox VE VMA backup archives (vzdump "vma"): the guest disks and the VM configuration files.

Layout from the VMA source in Proxmox's pve-qemu patches (vma.h, vma-reader.c; GPL, layout read, no code copied):
a 12288-byte header (magic "VMA\\0", version 1, uuid, ctime, MD5 of the header with its own field zeroed, blob buffer
offset / size, header size; 256 config name and data pointers; 256 device records of name pointer and size, device 0
unused; all big endian) followed by a blob table (a zero byte, then u16 little-endian length + bytes per blob). The
data is a series of extents: a 512-byte header ("VMAE", block count, uuid, MD5 of the header, 59 big-endian block infos:
cluster number in bits 0-31, device id in 32-39, 16-bit mask of the 4 KiB blocks present in bits 48-63) and the present
blocks; a cluster (64 KiB) without a block info, or a block missing in its mask, is zeros. Each device becomes
``<name>.raw`` and each configuration ``config/<name>``. The archive can be compressed on the outside (``.vma.zst``,
``.vma.lzo``, ``.vma.gz``); the generic decompressors unpack gz and zstd first. The header and extent MD5s are checked;
an extent that fails ends the scan and is reported. Tests use a writer made from the source, not a real vzdump file:
NOT verified against a real VMA.
"""

from __future__ import annotations

import hashlib
import struct
from typing import Iterator

from ..base import Handler, NotThisFormat, read_at
from .fs_util import emit_raw, zeros
from .partitions import file_end

MAGIC = b"VMA\0"
EMAGIC = b"VMAE"
HEAD = 12288
EHEAD = 512
CLUSTER = 65536
BLOCK = 4096
MAX_CLUSTERS = 1 << 22


def header(f, offset: int, end: int) -> dict:
    h = bytearray(read_at(f, offset, HEAD))
    if len(h) < HEAD or h[:4] != MAGIC:
        raise NotThisFormat("no VMA magic")
    version, = struct.unpack_from(">I", h, 4)
    blob_off, blob_size, hsize = struct.unpack_from(">III", h, 48)
    if version != 1 or hsize <= HEAD or hsize > 1 << 20 or blob_off != HEAD or blob_size > hsize - HEAD \
            or offset + hsize > end:
        raise NotThisFormat("implausible VMA header")
    full = bytearray(read_at(f, offset, hsize))
    if len(full) != hsize:
        raise NotThisFormat("short VMA header")
    md5 = bytes(full[32:48])
    full[32:48] = bytes(16)
    if hashlib.md5(full).digest() != md5:
        raise NotThisFormat("VMA header checksum is wrong")
    return {"uuid": bytes(full[8:24]), "ctime": struct.unpack_from(">q", full, 24)[0], "size": hsize,
            "blob_size": blob_size, "head": bytes(full)}


def blobs(head: bytes, size: int) -> dict[int, bytes]:
    out: dict[int, bytes] = {}
    pos, end = HEAD + 1, HEAD + size
    while pos + 2 <= end:
        ln = head[pos] | head[pos + 1] << 8
        if pos + ln + 2 <= end:
            out[pos - HEAD] = head[pos + 2:pos + 2 + ln]
        pos += ln + 2
    return out


def safe(name: bytes, fallback: str) -> str:
    s = name.split(b"\0", 1)[0].decode("utf-8", "replace").strip()
    s = "".join(c if c.isalnum() or c in "-_.@+" else "_" for c in s).lstrip(".")
    return s[:100] or fallback


class Vma(Handler):
    name = "vma"
    fmt = "vma"
    magics = [(0, MAGIC)]
    priority = 60

    def probe(self, f, offset, size):
        try:
            h = header(f, offset, size)
        except (NotThisFormat, struct.error):
            return None
        return self.match(offset, None, header=h["size"])

    def extract(self, src, offset, length, ctx, m):
        f = open(src, "rb")
        end = file_end(f, offset, length)
        try:
            h = header(f, offset, end)
        except (NotThisFormat, struct.error) as ex:
            f.close()
            raise NotThisFormat(str(ex)) from ex
        head, bl = h["head"], blobs(h["head"], h["blob_size"])
        devs: dict[int, tuple[str, int]] = {}
        for i in range(1, 256):
            ptr, size = struct.unpack_from(">IxxxxQ", head, 4096 + i * 32)
            if size:
                devs[i] = (safe(bl.get(ptr, b""), f"device{i}"), size)
        if not devs:
            f.close()
            raise NotThisFormat("VMA without devices")
        for i in range(256):
            name_p = struct.unpack_from(">I", head, 2044 + i * 4)[0]
            data_p = struct.unpack_from(">I", head, 3068 + i * 4)[0]
            if name_p and data_p and name_p in bl and data_p in bl:
                ctx.add_file("config/" + safe(bl[name_p], f"config{i}"), bl[data_p])
        # index of extents: device -> cluster -> (file position of the first present block, mask)
        index: dict[int, dict[int, int]] = {d: {} for d in devs}
        pos, nclusters, warned = offset + h["size"], 0, False
        while pos + EHEAD <= end:
            eh = bytearray(read_at(f, pos, EHEAD))
            md5 = bytes(eh[24:40])
            eh[24:40] = bytes(16)
            if eh[:4] != EMAGIC or hashlib.md5(eh).digest() != md5 or bytes(eh[8:24]) != h["uuid"]:
                ctx.warn(f"vma: the extent at offset {pos - offset} is damaged; the rest of the archive is not read")
                warned = True
                break
            count = struct.unpack_from(">H", eh, 6)[0]
            if pos + EHEAD + count * BLOCK > end:
                ctx.warn("vma: the last extent is cut off; the rest of the archive is not read")
                warned = True
                break
            at = pos + EHEAD
            for k in range(59):
                info = struct.unpack_from(">Q", eh, 40 + 8 * k)[0]
                cl, dev, mask = info & 0xFFFFFFFF, info >> 32 & 0xFF, info >> 48
                if dev not in index:
                    continue
                nclusters += 1
                if nclusters > MAX_CLUSTERS:
                    ctx.warn("vma: more clusters than are read (256 GiB); the rest is dropped")
                    warned = True
                    break
                index[dev][cl] = at << 16 | mask
                at += bin(mask).count("1") * BLOCK
            if warned:
                break
            pos += EHEAD + count * BLOCK
        if not warned and pos != end:
            ctx.warn(f"vma: {end - pos} trailing bytes after the last extent")
        ctx.consumed = end - offset
        meta = {"uuid": h["uuid"].hex(), "ctime": h["ctime"], "devices": {n: s for n, s in devs.values()}}
        ctx.meta["vma"] = meta
        f.close()

        def disk(dev: int, size: int) -> Iterator[bytes]:
            g = open(src, "rb")
            try:
                clusters = index[dev]
                nxt = 0
                for cl in sorted(c for c in clusters if c * CLUSTER < size):
                    ctx.check()
                    if cl > nxt:
                        yield from zeros((cl - nxt) * CLUSTER)
                    val = clusters[cl]
                    at, mask = val >> 16, val & 0xFFFF
                    out = bytearray()
                    for j in range(16):
                        if mask >> j & 1:
                            out += read_at(g, at, BLOCK)
                            at += BLOCK
                        else:
                            out += bytes(BLOCK)
                    yield bytes(out)
                    nxt = cl + 1
                if nxt * CLUSTER < size:
                    yield from zeros(size - nxt * CLUSTER)
            finally:
                g.close()

        for dev, (name, size) in sorted(devs.items()):
            emit_raw(ctx, f"{name}.raw", size, disk(dev, size), {})


HANDLERS = [Vma]
