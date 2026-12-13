"""Zigbee over-the-air upgrade files and the Silicon Labs EBL images they usually carry.

- Zigbee OTA file (Zigbee Cluster Library, OTA Upgrade cluster): little-endian header {file identifier 0x0BEEF11E,
  header version 0x0100, header length, field control, manufacturer code, image type, file version, zigbee stack
  version, header string[32], total image size, optional fields per the field control}, then sub-elements {u16 tag,
  u32 length, data}. Tag 0 is the upgrade image (``image.bin``); 1 an ECDSA signature, 2 a signing certificate, 3 an
  image integrity code; 0xf000-0xffff are manufacturer specific. Each sub-element is emitted as
  ``element-<tag>.bin`` except the upgrade image.
- EBL (Ember bootloader image, Silicon Labs EM3xx/EFR32): big-endian tags {u16 tag, u16 length, data}: header 0x0000
  {version, signature 0xE350, flash address, AAT CRC, application address table[128] ...}, program data 0xFE01 /
  0x02FE / 0xFD03 {flash address, bytes}, end 0xFC04 {CRC}. The program data is laid out at its flash addresses
  (from the header's address, the AAT first, gaps 0xFF) and emitted as ``flash.bin``. An encrypted EBL (0xFB05 ...
  tags) cannot be read and is left as it is.
"""

from __future__ import annotations

import struct

from ..base import Handler, NotThisFormat, read_at

OTA_MAGIC = struct.pack("<I", 0x0BEEF11E)
OTA_MIN_HEADER = 56
OTA_MAX_ELEMENTS = 64


def _ota_header(f, offset: int, size: int) -> tuple[int, int, dict] | None:
    """(header length, total size, info) of the OTA file at ``offset``, or None."""
    hdr = read_at(f, offset, 64)
    if len(hdr) < OTA_MIN_HEADER or hdr[:4] != OTA_MAGIC:
        return None
    ver, hlen, fc, mfr, itype, fver, stack = struct.unpack_from("<HHHHHIH", hdr, 4)
    total = struct.unpack_from("<I", hdr, 52)[0]
    if ver != 0x0100 or not OTA_MIN_HEADER <= hlen <= 69 or fc & ~0x7 or not hlen + 6 <= total <= size - offset:
        return None
    label = hdr[20:52].split(b"\0", 1)[0].decode("latin-1", "replace").strip()
    return hlen, total, {"manufacturer_code": f"{mfr:#06x}", "image_type": f"{itype:#06x}",
                         "file_version": f"{fver:#010x}", "stack_version": stack, "header_string": label}


def _elements(f, offset: int, hlen: int, total: int) -> list[tuple[int, int, int]]:
    """[(tag, data offset, length)] of the sub-elements; [] when they do not tile the file."""
    out, pos = [], hlen
    while pos + 6 <= total and len(out) < OTA_MAX_ELEMENTS:
        tag, ln = struct.unpack("<HI", read_at(f, offset + pos, 6))
        if pos + 6 + ln > total:
            return []
        out.append((tag, pos + 6, ln))
        pos += 6 + ln
    return out if pos == total else []


class ZigbeeOta(Handler):
    name = "zigbee-ota"
    magics = [(0, OTA_MAGIC)]
    is_filesystem = False
    priority = 60

    def probe(self, f, offset, size):
        h = _ota_header(f, offset, size)
        if h is None:
            return None
        hlen, total, info = h
        if not _elements(f, offset, hlen, total):
            return None
        return self.match(offset, total, **info)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            size = f.seek(0, 2)
            h = _ota_header(f, offset, size)
            if h is None:
                raise NotThisFormat("OTA header")
            hlen, total, info = h
            ctx.meta.update(info)
            for tag, pos, ln in _elements(f, offset, hlen, total):
                f.seek(offset + pos)
                ctx.add_file("image.bin" if tag == 0 else f"element-{tag:04x}.bin", f, length=ln,
                             meta={"ota_tag": tag})
            ctx.consumed = total


EBL_HDR, EBL_END = 0x0000, 0xFC04
EBL_PROG_TAGS = (0xFE01, 0x02FE, 0xFD03)
EBL_ENC_TAGS = (0xFB05, 0xFA06, 0xF907, 0xF709)
EBL_SIGNATURE = 0xE350
EBL_AAT = 128
EBL_MAX_FLASH = 16 << 20


def _ebl_tags(f, offset: int, size: int) -> tuple[list[tuple[int, int, int]], int] | None:
    """([(tag, data offset, length)], length through the end tag) of the EBL at ``offset``, or None."""
    hdr = read_at(f, offset, 12)
    if len(hdr) < 12:
        return None
    tag, ln, ver, sig = struct.unpack_from(">HHHH", hdr)
    if tag != EBL_HDR or sig != EBL_SIGNATURE or ln < 8 + EBL_AAT or ver >> 8 not in (1, 2, 3):
        return None
    tags, pos = [], 0
    while offset + pos + 4 <= size and len(tags) < 1 << 16:
        t, ln = struct.unpack(">HH", read_at(f, offset + pos, 4))
        if offset + pos + 4 + ln > size:
            return None
        tags.append((t, pos + 4, ln))
        pos += 4 + ln
        if t == EBL_END:
            return tags, pos
    return None


class Ebl(Handler):
    name = "ebl"
    magics = [(0, b"\x00\x00")]  # (identified at offset 0 only: the tag alone is two zero bytes)
    is_filesystem = False
    carvable = False
    priority = 5

    def probe(self, f, offset, size):
        t = _ebl_tags(f, offset, size)
        if t is None:
            return None
        return self.match(offset, t[1], encrypted=any(tag in EBL_ENC_TAGS for tag, _, _ in t[0]))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            size = f.seek(0, 2)
            t = _ebl_tags(f, offset, size)
            if t is None:
                raise NotThisFormat("EBL tags")
            tags, end = t
            if any(tag in EBL_ENC_TAGS for tag, _, _ in tags):
                raise NotThisFormat("encrypted EBL")
            hdr = read_at(f, offset + 4, tags[0][2])
            base = struct.unpack_from(">I", hdr, 4)[0]
            pieces = [(base, hdr[12:12 + EBL_AAT])]
            for tag, pos, ln in tags[1:]:
                if tag in EBL_PROG_TAGS and ln > 4:
                    data = read_at(f, offset + pos, ln)
                    pieces.append((struct.unpack_from(">I", data)[0], data[4:]))
            lo = min(a for a, _ in pieces)
            hi = max(a + len(d) for a, d in pieces)
            if hi - lo > EBL_MAX_FLASH:
                raise NotThisFormat("EBL program data spans more than 16 MiB")
            img = bytearray(b"\xff" * (hi - lo))
            for a, d in pieces:
                img[a - lo:a - lo + len(d)] = d
            ctx.meta["flash_address"] = f"{lo:#x}"
            ctx.add_file("flash.bin", bytes(img), meta={"flash_address": lo})
            ctx.consumed = end


HANDLERS = [ZigbeeOta, Ebl]
