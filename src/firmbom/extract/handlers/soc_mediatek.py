"""MediaTek boot images: the BootROM GFH image (preloader, BL2), the device header around it (eMMC, SD, serial NOR and
serial NAND flash), and flash tool scatter files.

Sources (public): U-Boot ``tools/mtk_image.c``, ``mtk_image.h``, ``mtk_nand_headers.c`` and ``mtk_nand_headers.h``
(https://github.com/u-boot/u-boot, v2025.01; written by MediaTek), checked against the preloaders published with OpenWrt
24.10.0 for MT7986 / MT7988 (``openwrt-24.10.0-mediatek-filogic-*-preloader.bin``: eMMC, NOR, SPI-NAND).

GFH image (``mediatek-gfh``): a chain of general file headers {u32 ``MMM`` + version byte, u16 size, u16 type}: FILE_INFO
(type 0, 56 bytes: name ``FILE_INFO``, file type u16, flash type u8, signature type u8, load address, total size, max
size, header size, signature size, jump offset), BL_INFO (1), BROM_CFG (7), BL_SEC_KEY (3), ANTI_CLONE (2), BROM_SEC_CFG (8:
cfg bits with the JTAG and UART enables, a 32-byte customer name). The headers fill ``header size`` bytes, the payload
follows, and the last ``signature size`` bytes of ``total size`` are a signature: with signature type 1 and a 32-byte
signature it is the SHA-256 of everything before it, recomputed here (verified on all four OpenWrt preloaders). Other
signature types are stored and named, not checked.

Device header (``mediatek-device``): ``EMMC_BOOT``, ``SF_BOOT`` or ``SDMMC_BOOT`` name at 0 (12 bytes, version 1, size
0x200), a ``BRLYT`` layout header at 0x200 (header size, total size, magic ``BBBB``, media type), and the GFH image at the
header size (0x600). Serial NAND: ``SPINAND!`` (SPI-NAND controller header, page size at 16, GFH at one page), ``NANDCFG!``
(SNFI/HSM header, page size at 32) and ``BOOTLOADER!`` (SNFI/AP header, ``NFIINFO``, GFH at two pages). The GFH image is
emitted as ``bootloader.bin`` and is opened by the GFH handler. HSM 2.0 and MT7621 NAND headers, and header layouts that
are not in the U-Boot sources, are not read.

Scatter file (``mediatek-scatter``): the text file of SP Flash Tool, new style (``- general: MTK_PLATFORM_CFG`` with
``partition_name`` / ``file_name`` / ``linear_start_addr`` / ``partition_size`` records) or the older block style
(``PRELOADER 0x0 { ... }``); the partitions it lists are recorded as metadata (name, file, start, size). The text itself
is not changed.
"""

from __future__ import annotations

import hashlib
import re
import struct

from ..base import Handler, NotThisFormat, read_at
from .soc_util import safe_name

GFH_MAGIC = b"MMM"
GFH_FILE_INFO = 56
MAX_GFH = 64
GFH_NAMES = {0: "FILE_INFO", 1: "BL_INFO", 2: "ANTI_CLONE", 3: "BL_SEC_KEY", 7: "BROM_CFG", 8: "BROM_SEC_CFG"}
MAX_IMAGE = 1 << 30
GEN_NAMES = {b"EMMC_BOOT\0": "eMMC", b"SF_BOOT\0": "serial NOR", b"SDMMC_BOOT\0": "SD/MMC"}
BRLYT_MAGIC = 0x42424242
BRLYT_TYPES = {0x10002: "NAND", 0x10005: "eMMC", 0x10007: "NOR", 0x10008: "SD/MMC", 0x10009: "serial NAND"}
GEN_HEADER = 0x200


class Gfh:
    """The GFH chain at ``pos`` of an open file."""

    def __init__(self, f, pos: int, avail: int):
        head = read_at(f, pos, GFH_FILE_INFO)
        if len(head) < GFH_FILE_INFO or head[:3] != GFH_MAGIC or head[3] not in (1, 2, 3) or head[8:17] != b"FILE_INFO":
            raise NotThisFormat("GFH FILE_INFO")
        size, typ = struct.unpack_from("<HH", head, 4)
        if size != GFH_FILE_INFO or typ != 0:
            raise NotThisFormat("GFH FILE_INFO size")
        (_unused, self.file_type, self.flash_type, self.sig_type, self.load_addr, self.total, self.max_size, self.hdr,
         self.sig_size, self.jump, self.processed) = struct.unpack_from("<IHBBIIIIIII", head, 20)
        if not GFH_FILE_INFO <= self.hdr <= self.total <= MAX_IMAGE or self.sig_size > self.total - self.hdr \
                or self.flash_type > 15:
            raise NotThisFormat("GFH sizes")
        if avail <= self.hdr:
            raise NotThisFormat("GFH headers without any payload (the headers of an image already opened)")
        self.pos = pos
        self.avail = avail
        self.chain: list[tuple[int, int, int]] = []  # (offset in the image, size, type)
        off = 0
        while off < self.hdr:
            if len(self.chain) >= MAX_GFH:
                raise NotThisFormat("GFH chain too long")
            h = read_at(f, pos + off, 8)
            if len(h) < 8 or h[:3] != GFH_MAGIC:
                raise NotThisFormat("GFH chain")
            sz, tp = struct.unpack_from("<HH", h, 4)
            if sz < 8 or off + sz > self.hdr:
                raise NotThisFormat("GFH header size")
            self.chain.append((off, sz, tp))
            off += sz
        if off != self.hdr:
            raise NotThisFormat("GFH chain does not end at the header size")

    @property
    def length(self) -> int:
        return min(self.total, self.avail)


class MediatekGfh(Handler):
    name = "mediatek-gfh"
    fmt = "mediatek-gfh"
    magics = [(0, GFH_MAGIC + bytes([v]) + b"\x38\x00\x00\x00FILE_INFO") for v in (1, 2, 3)]
    priority = 56

    def probe(self, f, offset, size):
        try:
            g = Gfh(f, offset, size - offset)
        except NotThisFormat:
            return None
        return self.match(offset, g.length, load_address=hex(g.load_addr + g.jump))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            avail = f.seek(0, 2) - offset
            g = Gfh(f, offset, avail)
            self._meta(ctx, f, offset, g)
            heads = read_at(f, offset, g.hdr)
            ctx.add_file("gfh_headers.bin", heads, meta={"headers": ",".join(GFH_NAMES.get(t, f"type{t}") for _o, _s, t in g.chain)})
            body_end = g.total - g.sig_size
            have_end = min(body_end, avail)
            if have_end > g.hdr:
                f.seek(offset + g.hdr)
                ctx.add_file("payload.bin", f, length=have_end - g.hdr,
                             meta={"load_address": f"{(g.load_addr + g.jump) & 0xFFFFFFFF:#x}"})
            if g.sig_size and g.total <= avail:
                ctx.add_file("signature.bin", read_at(f, offset + body_end, g.sig_size),
                             meta={"signature_type": g.sig_type})
            if g.total > avail:
                ctx.warn(f"mediatek-gfh: the headers say {g.total} bytes, the file has {avail} (truncated)")
            ctx.consumed = g.length

    @staticmethod
    def _meta(ctx, f, offset: int, g: Gfh) -> None:
        check = "not checked"
        if g.sig_type == 0:
            check = "no signature"
        elif g.sig_type == 1 and g.sig_size == 32:
            if g.total > g.avail:
                check = "not checked (file truncated)"
            else:
                h = hashlib.sha256()
                f.seek(offset)
                left = g.total - g.sig_size
                while left > 0:
                    ctx.check()
                    buf = f.read(min(1 << 20, left))
                    if not buf:
                        break
                    h.update(buf)
                    left -= len(buf)
                check = "verified" if h.digest() == read_at(f, offset + g.total - g.sig_size, 32) else "mismatch"
                if check == "mismatch":
                    ctx.warn("mediatek-gfh: the SHA-256 at the end does not match the image (kept)")
        else:
            check = f"signature type {g.sig_type} ({g.sig_size} bytes) not checked"
        meta = {"mtk_file_type": g.file_type, "mtk_flash_type": g.flash_type, "mtk_sig_type": g.sig_type,
                "mtk_load_address": f"{g.load_addr:#x}", "mtk_jump_offset": g.jump, "mtk_total_size": g.total,
                "mtk_header_size": g.hdr, "mtk_signature_check": check}
        for off, sz, tp in g.chain:
            body = read_at(f, offset + off, sz)
            if tp == 8 and sz >= 48:
                bits = struct.unpack_from("<I", body, 8)[0]
                meta.update({"mtk_jtag_enabled": bool(bits & 1), "mtk_uart_enabled": bool(bits & 2),
                             "mtk_customer": body[12:44].split(b"\0", 1)[0].decode("latin-1")})
            elif tp == 7 and sz >= 100:
                meta["mtk_jump_arm64"] = body[8 + 4 + 4 + 0x45] == 0x64
        ctx.meta.update(meta)


# ---- device header -----------------------------------------------------------------------------------------------

def device_layout(f, offset: int, avail: int) -> tuple[str, int, dict]:
    """(media, offset of the GFH image, facts) of a device header at ``offset``."""
    head = read_at(f, offset, 0x40).ljust(0x40, b"\0")  # a short file reads as zeros and fails the checks below
    facts: dict = {}
    for name, media in GEN_NAMES.items():
        if head.startswith(name):
            ver, size = struct.unpack_from("<II", head, 12)
            brl = read_at(f, offset + GEN_HEADER, 32).ljust(32, b"\0")
            if ver != 1 or size != GEN_HEADER or len(brl) < 32 or brl[:5] != b"BRLYT":
                raise NotThisFormat("generic device header")
            _v, hsize, total, magic, typ = struct.unpack_from("<IIIII", brl, 8)
            if magic != BRLYT_MAGIC or typ not in (0x10005, 0x10007, 0x10008):
                raise NotThisFormat("BRLYT")
            facts = {"mtk_layout_total": total, "mtk_layout_type": BRLYT_TYPES[typ]}
            gfh = hsize if hsize + GFH_FILE_INFO <= avail and hsize >= GEN_HEADER + 0x400 else GEN_HEADER + 0x400
            return media, gfh, facts
    if head.startswith(b"SPINAND!"):
        page = struct.unpack_from("<I", head, 16)[0]
        facts = {"mtk_page_size": page, "mtk_spare_size": struct.unpack_from("<I", head, 20)[0]}
        return "serial NAND (SPI-NAND controller)", page, facts
    if head.startswith(b"NANDCFG!"):
        page = struct.unpack_from("<I", read_at(f, offset + 32, 4).ljust(4, b"\0"))[0] & 0xFFFF
        return "serial NAND (SNFI/HSM)", page, {"mtk_page_size": page}
    if head.startswith(b"BOOTLOADER!\0") and read_at(f, offset + 12, 4) == b"V006" and read_at(f, offset + 16, 7) == b"NFIINFO":
        page = struct.unpack_from("<H", read_at(f, offset + 26, 2).ljust(2, b"\0"))[0]
        return "serial NAND (SNFI/AP)", 2 * page, {"mtk_page_size": page}
    raise NotThisFormat("MediaTek device header")


class MediatekDevice(Handler):
    name = "mediatek-device"
    fmt = "mediatek-device"
    magics = [(0, n) for n in list(GEN_NAMES) + [b"SPINAND!", b"NANDCFG!", b"BOOTLOADER!\0"]]
    priority = 57

    @staticmethod
    def _open(f, offset: int, size: int):
        avail = size - offset
        media, gfh_at, facts = device_layout(f, offset, avail)
        if not 0x80 <= gfh_at <= 1 << 20 or gfh_at % 0x80:
            raise NotThisFormat("GFH offset")
        g = Gfh(f, offset + gfh_at, avail - gfh_at)
        return media, gfh_at, facts, g

    def probe(self, f, offset, size):
        try:
            media, gfh_at, _facts, g = self._open(f, offset, size)
        except NotThisFormat:
            return None
        return self.match(offset, gfh_at + g.length, media=media)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            media, gfh_at, facts, g = self._open(f, offset, f.seek(0, 2))
            ctx.meta.update({"mtk_boot_media": media, "mtk_gfh_offset": gfh_at, **facts})
            ctx.add_file("device_header.bin", read_at(f, offset, gfh_at), meta={"boot_media": media})
            f.seek(offset + gfh_at)
            ctx.add_file("bootloader.bin", f, length=g.length, meta={"boot_media": media})
            if g.total > g.avail:
                ctx.warn(f"mediatek-device: the bootloader says {g.total} bytes, the file has {g.avail} (truncated)")
            ctx.consumed = gfh_at + g.length


# ---- scatter file ------------------------------------------------------------------------------------------------

MAX_SCATTER = 1 << 20
_KV = re.compile(r"^\s*-?\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.*?)\s*$")
_OLD = re.compile(r"^\s*([A-Za-z0-9_]+)\s+(0x[0-9A-Fa-f]+)\s*\{", re.M)


def parse_scatter(text: str) -> list[dict]:
    parts: list[dict] = []
    cur: dict | None = None
    for line in text.splitlines():
        m = _KV.match(line)
        if not m:
            continue
        key, val = m.group(1), m.group(2)
        if key == "partition_index":
            cur = {}
            parts.append(cur)
        if cur is not None and key in ("partition_name", "file_name", "linear_start_addr", "physical_start_addr",
                                       "partition_size", "type", "region", "storage", "is_download"):
            cur[key] = val
    if parts:
        return parts
    for m in _OLD.finditer(text):  # older block style
        body = text[m.end():text.find("}", m.end())]
        fields = dict(re.findall(r"^\s*(\w+)\s*:\s*(.+?)\s*$", body, re.M))
        parts.append({"partition_name": m.group(1), "linear_start_addr": m.group(2),
                      "file_name": fields.get("file_name", ""), "partition_size": fields.get("partition_size", "")})
    return parts


class MediatekScatter(Handler):
    name = "mediatek-scatter"
    fmt = "mediatek-scatter"
    magics = [(0, b"#"), (0, b"- general"), (0, b"\xef\xbb\xbf")]
    carvable = False
    priority = 30

    @staticmethod
    def _read(f, offset: int, size: int) -> str:
        head = read_at(f, offset, min(size - offset, 16384))
        if b"\0" in head[:4096]:
            raise NotThisFormat("binary")
        text = head.decode("utf-8-sig", "replace")
        if "MTK_PLATFORM_CFG" not in text and "partition_name:" not in text \
                and not re.search(r"^\s*PRELOADER\s+0x", text, re.M):
            raise NotThisFormat("not a scatter file")
        if size - offset > len(head):
            text = read_at(f, offset, min(size - offset, MAX_SCATTER)).decode("utf-8-sig", "replace")
        return text

    def probe(self, f, offset, size):
        try:
            text = self._read(f, offset, size)
        except NotThisFormat:
            return None
        if not parse_scatter(text):
            return None
        return self.match(offset, size - offset)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            text = self._read(f, offset, f.seek(0, 2))
        parts = parse_scatter(text)
        if not parts:
            raise NotThisFormat("scatter without partitions")
        ctx.meta.update({"mtk_scatter_partitions": len(parts),
                         "mtk_scatter_files": [safe_name(p.get("file_name", ""), "-", 80) for p in parts if p.get("file_name")
                                               and p.get("file_name") != "NONE"],
                         "mtk_scatter_table": [{k: v for k, v in p.items()} for p in parts[:256]]})
        keys = ("partition_name", "file_name", "linear_start_addr", "partition_size", "region", "type")
        rows = ["\t".join(keys)] + ["\t".join(p.get(k, "") for k in keys) for p in parts[:256]]
        ctx.add_file("partitions.tsv", ("\n".join(rows) + "\n").encode("utf-8"), meta={"partitions": len(parts)})


HANDLERS = [MediatekGfh, MediatekDevice, MediatekScatter]
