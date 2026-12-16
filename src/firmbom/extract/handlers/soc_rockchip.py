"""Rockchip boot images: the ID block (``idbloader.img``, version 1 with an RC4-scrambled header and version 2 "RKNS")
and the USB boot loader file (``BOOT`` / ``LDR `` merge files such as ``rk3399_loader_v1.20.119.bin``).

Sources (public): U-Boot ``tools/rkcommon.c`` / ``rkcommon.h`` / ``rkspi.c`` (https://github.com/u-boot/u-boot, v2025.01:
``struct header0_info``, ``struct header0_info_v2``, ``struct image_entry``, the RC4 key, the SPI padding rule) and
Rockchip's ``rkdeveloptool`` (https://github.com/rockchip-linux/rkdeveloptool: ``RKBoot.h``, ``RKBoot.cpp``,
``crc.cpp``, and the boot merger in ``main.cpp``). Layouts were read here and re-implemented.

ID block v1 (``rockchip-idblock``): 512 bytes at offset 0 scrambled with RC4 and the key that is public in U-Boot, which
turns the first four bytes into the constant ``3b 8c dc fc`` and is the file's magic here. Decrypted: ``0x0FF0AA55``,
``disable_rc4`` u32 at 8, ``init_offset`` u16 at 12 (sectors, normally 4), ``init_size`` u16 at 506 and
``init_boot_size`` u16 at 508 (sectors). The init data (the DDR-init TPL) follows at ``init_offset`` for ``init_size``
sectors and the SPL after it up to ``init_boot_size``; the first four bytes of each payload are the chip tag (``RK32``,
``RK33``, ``RK35``...). With ``disable_rc4`` 0 the payload is RC4-scrambled in 512-byte blocks. SPI flash images store
only the first 2 KiB of every 4 KiB. When ``init_boot_size`` runs past the end of the file (single-file SPL images) the
SPL part is not in this file and is not emitted.

ID block v2 (``rockchip-rkns``): 2 KiB header {``RKNS``, ... number of images (bits 31:16 of the u32 at 8), hash type
(u32 at 12: 1 SHA-256, 2 SHA-512), up to four 88-byte entries from offset 120 {size (31:16) and offset (15:0) in sectors,
address, flag, counter, 8 reserved, 64-byte hash}, a 512-byte header hash/signature at 1536}. Each image's hash and the
header hash are recomputed.

Boot loader file (``rockchip-boot``): 102-byte header {tag ``BOOT`` or ``LDR ``, size 0x66, version u32, merge version
u32, release time (u16 year, five bytes), chip u32, three entry groups (471: DDR init, 472: USB plug, loader: FlashData and
FlashBoot) each {count u8, offset u32, entry size u8}, sign flag, RC4 flag}, 57-byte entries {size, type u32, 20 UTF-16
name characters, data offset, data size, delay}, and a trailing CRC-32 (MSB-first, polynomial 0x04C10DB7, no final xor) of
everything before it. Entry data is stored RC4-scrambled with the same key: one stream for 471 and 472, 512-byte blocks
for loader entries; the file's own CRC is over the scrambled bytes. A decode is accepted only when its first word is a
chip tag (``RK``..., ``110B``) or an ARM/AArch64 branch; otherwise the entry is stored as it is with a warning.
"""

from __future__ import annotations

import hashlib
import struct

from ..base import Handler, NotThisFormat, read_at
from .soc_util import crc32_msb, rc4, rc4_blocks, safe_name

RC4_KEY = bytes([124, 78, 3, 4, 85, 5, 9, 7, 45, 44, 123, 56, 23, 13, 23, 17])
IDB_MAGIC_CIPHER = bytes.fromhex("3b8cdcfc")  # RC4(key) of 55 aa f0 0f
IDB_MAGIC = 0x0FF0AA55
BLK = 512
CHIP_TAGS = (b"RK30", b"RK31", b"RK32", b"RK33", b"RK35", b"RK11", b"110B")
MAX_PAYLOAD = 16 << 20
MAX_V2_IMAGES = 4
RKNS_HEADER = 2048
RKNS_HASH_AT = 1536
BOOT_TAGS = (b"BOOT", b"LDR ")
BOOT_HEAD = 102
BOOT_ENTRY = 57
MAX_BOOT = 64 << 20
MAX_CRC = 16 << 20
ENTRY_GROUPS = ((1, "code471"), (2, "code472"), (4, "loader"))


def tag_meta(data: bytes) -> dict:
    return {"chip_tag": data[:4].decode("ascii")} if data[:4] in CHIP_TAGS else {}


def spi_offset(logical: int) -> int:
    """Where a logical offset lies in an SPI-flash image (2 KiB used of every 4 KiB)."""
    return ((logical & ~0x7FF) << 1) + (logical & 0x7FF)


def read_logical(f, base: int, logical: int, n: int, spi: bool, limit: int) -> bytes:
    """``n`` bytes at a logical offset of an image that starts at file offset ``base`` ending before ``limit``."""
    if not spi:
        return read_at(f, base + logical, max(0, min(n, limit - base - logical)))
    out = bytearray()
    pos = logical
    while len(out) < n:
        chunk = min(n - len(out), 0x800 - (pos & 0x7FF))
        phys = base + spi_offset(pos)
        if phys >= limit:
            break
        out += read_at(f, phys, min(chunk, limit - phys))
        pos += chunk
    return bytes(out)


class IdBlock:
    """The decrypted version-1 header and the layout it describes."""

    def __init__(self, f, offset: int, avail: int):
        raw = read_at(f, offset, BLK)
        if len(raw) < BLK or raw[:4] != IDB_MAGIC_CIPHER:
            raise NotThisFormat("not a Rockchip ID block")
        self.header = rc4(raw, RC4_KEY)
        magic, _r, self.disable_rc4, self.init_offset = struct.unpack_from("<IIIH", self.header)
        self.init_size, self.init_boot_size = struct.unpack_from("<HH", self.header, 506)
        if magic != IDB_MAGIC or self.disable_rc4 > 1 or not 1 <= self.init_offset <= 64 \
                or not 0 < self.init_size <= self.init_boot_size:
            raise NotThisFormat("ID block header")
        self.avail = avail
        # SD/MMC or SPI layout: the one whose first payload word is a chip tag (after the RC4 pass when it is on)
        self.spi = False
        self.tag = b""
        for spi in (False, True):
            first = self.payload(f, offset, 0, 4, spi)
            if first in CHIP_TAGS:
                self.spi, self.tag = spi, first
                break

    def payload(self, f, offset: int, rel: int, n: int, spi: bool | None = None) -> bytes:
        spi = self.spi if spi is None else spi
        raw = read_logical(f, offset, self.init_offset * BLK + rel, n, spi, offset + self.avail)
        return raw if self.disable_rc4 or len(raw) < 4 else rc4_blocks(raw, RC4_KEY)

    def region(self, f, offset: int, first_sector: int, sectors: int) -> bytes:
        n = sectors * BLK
        raw = read_logical(f, offset, (self.init_offset + first_sector) * BLK, n, self.spi, offset + self.avail)
        return raw if self.disable_rc4 else rc4_blocks(raw, RC4_KEY)


class RockchipIdBlock(Handler):
    name = "rockchip-idblock"
    fmt = "rockchip-idblock"
    magics = [(0, IDB_MAGIC_CIPHER)]
    priority = 56

    def probe(self, f, offset, size):
        try:
            blk = IdBlock(f, offset, size - offset)
        except NotThisFormat:
            return None
        if not blk.tag:
            return None  # the header decrypts but no SPL follows it: not an ID block
        return self.match(offset, min(size - offset, self._end(blk)), chip_tag=blk.tag.decode())

    @staticmethod
    def _end(blk: IdBlock) -> int:
        end = (blk.init_offset + blk.init_size) * BLK
        if blk.init_boot_size - blk.init_size < 1024:  # more than 512 KiB beyond init is the "u-boot follows" default
            end = (blk.init_offset + blk.init_boot_size) * BLK
        return spi_offset(end - 1) + 1 if blk.spi else end

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            avail = f.seek(0, 2) - offset
            blk = IdBlock(f, offset, avail)
            ctx.add_file("header0.bin", blk.header, meta={"note": "RC4-decrypted with the key published in U-Boot"})
            init = blk.region(f, offset, 0, blk.init_size)
            have = len(init)
            parts = [("init.bin", 0, blk.init_size, "init (DDR initialisation)")]
            boot_sectors = blk.init_boot_size - blk.init_size
            boot_end = (blk.init_offset + blk.init_boot_size) * BLK
            boot_end = spi_offset(boot_end - 1) + 1 if blk.spi else boot_end
            if boot_sectors < 1024 and boot_end <= avail:
                parts.append(("boot.bin", blk.init_size, boot_sectors, "SPL"))
            elif boot_sectors >= 1024:
                ctx.meta["rockchip_boot_part"] = "not in this file (the SPL fills its SRAM; U-Boot follows on the media)"
            else:
                ctx.warn("rockchip-idblock: the SPL part declared by the header is cut off (truncated image)")
            ctx.meta.update({"rockchip_idblock": "v1", "rockchip_chip_tag": blk.tag.decode(),
                             "rockchip_layout": "SPI flash" if blk.spi else "SD/MMC",
                             "rockchip_payload_rc4": not blk.disable_rc4, "rockchip_init_bytes": have})
            for name, first, sectors, what in parts:
                ctx.check()
                data = blk.region(f, offset, first, sectors)
                ctx.add_file(name, data, meta={"rockchip_part": what, **tag_meta(data)})
            ctx.consumed = min(avail, self._end(blk))


# ---- version 2 ---------------------------------------------------------------------------------------------------

class RockchipRkns(Handler):
    name = "rockchip-rkns"
    fmt = "rockchip-rkns"
    magics = [(0, b"RKNS")]
    priority = 56

    @staticmethod
    def _parse(f, offset: int, avail: int):
        hdr = read_at(f, offset, RKNS_HEADER)
        if len(hdr) < RKNS_HEADER or hdr[:4] != b"RKNS":
            raise NotThisFormat("RKNS header")
        size_and_n, boot_flag = struct.unpack_from("<II", hdr, 8)
        n = size_and_n >> 16
        if not 1 <= n <= MAX_V2_IMAGES or (size_and_n & 0xFFFF) != RKNS_HASH_AT // 4 or boot_flag & 0xF not in (0, 1, 2):
            raise NotThisFormat("RKNS counts")
        images = []
        for i in range(n):
            e = 120 + i * 88
            so, addr, flag, counter = struct.unpack_from("<4I", hdr, e)
            sectors, sector_off = so >> 16, so & 0xFFFF
            if sector_off < RKNS_HEADER // BLK or not sectors:
                raise NotThisFormat("RKNS image entry")
            images.append({"index": i, "sectors": sectors, "offset": sector_off * BLK, "size": sectors * BLK,
                           "address": addr, "counter": counter, "hash": hdr[e + 24:e + 88]})
        return hdr, boot_flag & 0xF, images

    def probe(self, f, offset, size):
        try:
            _hdr, _ht, images = self._parse(f, offset, size - offset)
        except NotThisFormat:
            return None
        if images[0]["offset"] + BLK > size - offset:
            return None  # a header alone (as extracted below) is not an image: that would be read again and again
        end = max(i["offset"] + i["size"] for i in images)
        return self.match(offset, min(size - offset, end), images=len(images))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            avail = f.seek(0, 2) - offset
            hdr, htype, images = self._parse(f, offset, avail)
            algo, dlen = {1: ("sha256", 32), 2: ("sha512", 64)}.get(htype, (None, 0))
            hash_field = hdr[RKNS_HASH_AT:]
            head_ok = "not checked (no hash type)"
            if algo == "sha256":
                head_ok = "verified" if hashlib.sha256(hdr[:RKNS_HASH_AT]).digest() == hash_field[:32] else \
                    "mismatch (or a signature instead of a hash)"
            signed = any(hash_field[32:]) and algo == "sha256"
            ctx.meta.update({"rockchip_idblock": "v2 (RKNS)", "rockchip_hash": algo or "none",
                             "rockchip_header_hash": head_ok, "rockchip_images": len(images)})
            ctx.add_file("header.bin", hdr, meta={"header_hash": head_ok, "has_signature_area": signed})
            bad = 0
            for img in images:
                ctx.check()
                if img["offset"] + img["size"] > avail:
                    ctx.warn(f"rockchip-rkns: image {img['index']} lies outside the file (truncated)")
                    continue
                data = read_at(f, offset + img["offset"], img["size"])
                verdict = "not checked"
                if algo:
                    verdict = "verified" if hashlib.new(algo, data).digest() == img["hash"][:dlen] else "mismatch"
                bad += verdict == "mismatch"
                ctx.add_file(f"image_{img['index']}.bin", data,
                             meta={"rockchip_hash_check": verdict, "counter": img["counter"],
                                   "load_address": f"{img['address']:#x}" if img["address"] != 0xFFFFFFFF else "unset",
                                   **tag_meta(data)})
            if bad:
                ctx.warn(f"rockchip-rkns: {bad} image(s) do not match their hash (kept)")
            ctx.consumed = min(avail, max(i["offset"] + i["size"] for i in images))


# ---- the boot loader file ----------------------------------------------------------------------------------------

def plausible_code(data: bytes) -> bool:
    """A decoded Rockchip boot payload starts with a chip tag or an ARM/AArch64 branch / load-pc."""
    if len(data) < 4:
        return False
    if data[:4] in CHIP_TAGS or (data[:2] == b"RK" and data[2:4].isalnum()):
        return True
    word = struct.unpack_from("<I", data)[0]
    return (word >> 24) in (0xEA, 0xEB, 0x14, 0x17, 0x94) or (word & 0xFFFFF000) == 0xE59FF000


class BootLoader:
    def __init__(self, f, offset: int, avail: int):
        head = read_at(f, offset, BOOT_HEAD)
        if len(head) < BOOT_HEAD or head[:4] not in BOOT_TAGS or struct.unpack_from("<H", head, 4)[0] != BOOT_HEAD:
            raise NotThisFormat("boot loader header")
        self.tag = head[:4]
        self.version, self.merge_version = struct.unpack_from("<II", head, 6)
        self.released = struct.unpack_from("<HBBBBB", head, 14)
        self.chip = head[21:25]
        groups = struct.unpack_from("<BIBBIBBIB", head, 25)
        self.sign_flag, self.rc4_flag = head[43], head[44]
        self.entries: list[dict] = []
        for (kind, label), (count, off, esize) in zip(ENTRY_GROUPS, (groups[0:3], groups[3:6], groups[6:9])):
            if count and (esize != BOOT_ENTRY or off < BOOT_HEAD or off + count * esize > avail):
                raise NotThisFormat("boot loader entry table")
            for i in range(count):
                e = read_at(f, offset + off + i * esize, esize)
                name = e[5:45].decode("utf-16le", "replace").split("\0", 1)[0]
                data_off, data_size, delay = struct.unpack_from("<III", e, 45)
                if e[0] != BOOT_ENTRY or struct.unpack_from("<I", e, 1)[0] != kind or data_off < BOOT_HEAD:
                    raise NotThisFormat("boot loader entry")
                self.entries.append({"kind": kind, "label": label, "index": i, "name": name, "offset": data_off,
                                     "size": data_size, "delay": delay})
        if not self.entries:
            raise NotThisFormat("boot loader without entries")
        self.end = max(e["offset"] + e["size"] for e in self.entries) + 4


class RockchipBoot(Handler):
    name = "rockchip-boot"
    fmt = "rockchip-boot"
    magics = [(0, tag) for tag in BOOT_TAGS]
    priority = 56

    def probe(self, f, offset, size):
        try:
            b = BootLoader(f, offset, size - offset)
        except NotThisFormat:
            return None
        return self.match(offset, min(b.end, size - offset), entries=len(b.entries))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            avail = f.seek(0, 2) - offset
            b = BootLoader(f, offset, avail)
            self._meta(ctx, f, offset, b, avail)
            ctx.add_file("header.bin", read_at(f, offset, BOOT_HEAD))
            for e in b.entries:
                ctx.check()
                if e["offset"] + e["size"] > avail or e["size"] > MAX_BOOT:
                    ctx.warn(f"rockchip-boot: entry {e['name']!r} lies outside the file or is too large")
                    continue
                raw = read_at(f, offset + e["offset"], e["size"])
                data, how = raw, "stored as it is"
                if b.rc4_flag and e["size"] <= MAX_PAYLOAD:
                    dec = rc4_blocks(raw, RC4_KEY) if e["kind"] == 4 else rc4(raw, RC4_KEY)
                    if plausible_code(dec):
                        data, how = dec, "RC4-decoded"
                    else:
                        ctx.warn(f"rockchip-boot: entry {e['name']!r} did not decode to code; stored scrambled")
                        how = "scrambled (decode not accepted)"
                stem = safe_name(e["name"], "entry")
                ctx.add_file(f"{e['label']}/{e['index']:02d}_{stem}.bin", data,
                             meta={"rockchip_entry": e["label"], "name": e["name"], "delay_ms": e["delay"],
                                   "rockchip_data": how, **tag_meta(data)})
            ctx.consumed = min(avail, b.end)

    @staticmethod
    def _meta(ctx, f, offset: int, b: BootLoader, avail: int) -> None:
        crc = "not checked (file too large)"
        if b.end <= avail and b.end - 4 <= MAX_CRC:
            body = read_at(f, offset, b.end - 4)
            want = struct.unpack("<I", read_at(f, offset + b.end - 4, 4))[0]
            crc = "verified" if crc32_msb(body) == want else "mismatch"
            if crc == "mismatch":
                ctx.warn("rockchip-boot: the file's CRC-32 does not match (kept)")
        elif b.end > avail:
            crc = "not checked (file ends before the CRC)"
            ctx.warn("rockchip-boot: file ends before the last entry's data or the CRC (truncated)")
        y, mo, d, h, mi, s = b.released
        ctx.meta.update({"rockchip_boot_tag": b.tag.decode().strip(), "rockchip_loader_version": f"{b.version >> 8}.{b.version & 0xFF:02d}",
                         "rockchip_chip": "RK" + b.chip[::-1].decode("latin-1"),
                         "rockchip_release": f"{y:04d}-{mo:02d}-{d:02d} {h:02d}:{mi:02d}:{s:02d}",
                         "rockchip_signed": b.sign_flag == ord("S"), "rockchip_rc4_flag": b.rc4_flag,
                         "rockchip_crc": crc, "rockchip_entries": len(b.entries)})


HANDLERS = [RockchipIdBlock, RockchipRkns, RockchipBoot]
