"""Named leaves of round 10: raw kernel images (arm64, RISC-V), the wireless regulatory database, and an empty
U-Boot image. None of them is opened (``Handler.named_leaf``): the engine records the name and the header facts in
``meta["named_leaf"]`` and the file stays a ``data`` leaf, so detectors that scan raw leaves still read it.

* ``arm64-image`` - the Linux arm64 ``Image`` (an uncompressed kernel, ``kernel8.img`` of a Raspberry Pi). Layout:
  Linux ``Documentation/arch/arm64/booting.rst`` ("Call the kernel image"): a 64-byte header of little-endian fields,
  ``code0``/``code1`` (two instructions), ``text_offset`` (u64), ``image_size`` (u64), ``flags`` (u64: bit 0
  endianness, bits 1-2 page size, bit 3 physical placement; the rest zero), three reserved u64 (zero), the magic
  ``0x644d5241`` (``ARM\\x64``) at byte 56 and a u32 at 60 that is zero or the offset of a PE header (EFI stub).
* ``riscv-image`` - the Linux RISC-V ``Image``. Layout: ``Documentation/arch/riscv/boot-image-header.rst``: ``code0``,
  ``code1``, ``text_offset`` (u64), ``image_size`` (u64), ``flags`` (u64, bit 0 big-endian kernel), ``version`` (u32,
  major << 16 | minor), a reserved u32, a reserved u64, the old magic ``RISCV\\0\\0\\0`` at 48, the magic ``RSC\\x05`` at
  56 and a u32 at 60 that is zero or the offset of a PE header.
* ``wireless-regdb`` - the regulatory database ``regulatory.db`` (wireless-regdb ``db2fw.py``; the kernel reader is
  ``net/wireless/reg.c``, ``struct fwdb_header``): magic ``RGDB`` (big-endian ``0x52474442``), ``version`` 20, then
  ``country`` entries of four bytes (two ASCII letters, a big-endian u16 pointer to the country's rule collection in
  units of four bytes). The list is the run of entries before the first collection. Every pointer must lie inside the
  file, on a four-byte boundary and after the list, and every collection must fit.
* ``uimage-empty`` - a U-Boot legacy image (``include/image.h``) that is only its 64-byte header: data size 0 and a
  data CRC of 0, as OpenWrt writes for the "fake ramdisk" of a Buffalo router. The header CRC-32 (computed with the
  CRC field zeroed) must agree. The normal ``uimage`` handler does not open an image with no payload; the name here
  says it is an empty one on purpose."""

from __future__ import annotations

import struct
import zlib

from ..base import Handler, Match, NotThisFormat, read_at

ARM64_MAGIC = 0x644D5241
RISCV_MAGIC2 = b"RSC\x05"
RISCV_MAGIC1 = b"RISCV\x00\x00\x00"
PE_SIGNATURE = b"PE\x00\x00"
MIN_KERNEL = 4096  # a kernel image is far larger; the header alone is 64 bytes
MAX_TEXT_OFFSET = 1 << 32


def _pe_ok(f, pe_offset: int, size: int) -> bool:
    """The 32-bit word at byte 60 is zero or points at a PE header that starts with ``PE\\0\\0``."""
    if pe_offset == 0:
        return True
    if pe_offset < 64 or pe_offset + 4 > size:
        return False
    return read_at(f, pe_offset, 4) == PE_SIGNATURE


def arm64_header(f, size: int) -> dict | None:
    """The facts of an arm64 ``Image`` header at the start of ``f``, or None."""
    head = read_at(f, 0, 64)
    if len(head) < 64 or size < MIN_KERNEL:
        return None
    text_offset, image_size, flags, r2, r3, r4, magic, pe = struct.unpack_from("<QQQQQQII", head, 8)
    if magic != ARM64_MAGIC or r2 or r3 or r4 or flags >> 4:
        return None
    if text_offset >= MAX_TEXT_OFFSET or text_offset & 0xFFF:
        return None
    if image_size and image_size < 64:
        return None
    if not _pe_ok(f, pe, size):
        return None
    page = {0: "unspecified", 1: "4k", 2: "16k", 3: "64k"}[(flags >> 1) & 3]
    return {"text_offset": f"{text_offset:#x}", "image_size": image_size, "big_endian": bool(flags & 1),
            "page_size": page, "placement_anywhere": bool(flags & 8), "efi_stub": bool(pe)}


def riscv_header(f, size: int) -> dict | None:
    """The facts of a RISC-V ``Image`` header, or None."""
    head = read_at(f, 0, 64)
    if len(head) < 64 or size < MIN_KERNEL:
        return None
    text_offset, image_size, flags, version, res1, res2, magic1, magic2, pe = struct.unpack_from(
        "<QQQIIQ8s4sI", head, 8)
    if magic2 != RISCV_MAGIC2 or magic1 != RISCV_MAGIC1 or res1 or res2 or flags >> 1:
        return None
    if text_offset >= MAX_TEXT_OFFSET or text_offset & 0xFFF or (image_size and image_size < 64):
        return None
    if not _pe_ok(f, pe, size):
        return None
    return {"text_offset": f"{text_offset:#x}", "image_size": image_size, "big_endian": bool(flags & 1),
            "header_version": f"{version >> 16}.{version & 0xFFFF}", "efi_stub": bool(pe)}


REGDB_VERSION = 20
MAX_REGDB = 1 << 20


def regdb_header(f, size: int) -> dict | None:
    """The facts of a wireless regulatory database, or None."""
    if not 16 <= size <= MAX_REGDB:
        return None
    head = read_at(f, 0, 8)
    if head != b"RGDB" + struct.pack(">I", REGDB_VERSION):
        return None
    # the country list is the run of 4-byte entries before the lowest collection pointer
    countries = []
    first_coll = size
    pos = 8
    while pos + 4 <= first_coll:
        entry = read_at(f, pos, 4)
        a2, ptr = entry[:2], struct.unpack(">H", entry[2:])[0] << 2
        if not (a2.isalnum() and a2.isascii() and a2 == a2.upper()):
            break  # the first collection starts here
        if ptr < pos + 4 or ptr % 4 or ptr + 3 > size:
            return None
        countries.append(a2.decode("ascii"))
        first_coll = min(first_coll, ptr)
        pos += 4
        if len(countries) > 4096:
            return None
    if pos > first_coll or len(countries) < 2:
        return None
    return {"version": REGDB_VERSION, "countries": len(countries), "first_countries": countries[:6]}


def empty_uimage(f, size: int) -> dict | None:
    """The facts of a U-Boot legacy header with no payload, or None."""
    if size != 64:
        return None
    head = read_at(f, 0, 64)
    if len(head) != 64 or head[:4] != b"\x27\x05\x19\x56":
        return None
    magic, hcrc, stamp, dsize, load, entry, dcrc, os_, arch, typ, comp = struct.unpack_from(">7I4B", head, 0)
    if dsize or dcrc or zlib.crc32(head[:4] + b"\0\0\0\0" + head[8:]) != hcrc:
        return None
    name = head[32:].split(b"\0", 1)[0].decode("latin-1")
    return {"os": os_, "arch": arch, "image_type": typ, "compression": comp, "load": f"{load:#x}",
            "entry": f"{entry:#x}", "image_name": name}


class _Named(Handler):
    """A named leaf: tried at offset 0 of a file nothing else identified; never opened."""

    magics: list = []
    named_leaf = True
    carvable = False
    isolate = False
    priority = 10
    header = staticmethod(lambda f, size: None)

    def probe(self, f, offset, size):
        if offset != 0:
            return None
        info = self.header(f, size)
        if info is None:
            return None
        return Match(self.name, 0, size, self.fmt, info)

    def extract(self, src, offset, length, ctx, match):
        raise NotThisFormat("a named leaf is never opened")


class Arm64Image(_Named):
    name = fmt = "arm64-image"
    header = staticmethod(arm64_header)


class RiscvImage(_Named):
    name = fmt = "riscv-image"
    header = staticmethod(riscv_header)


class WirelessRegdb(_Named):
    name = fmt = "wireless-regdb"
    header = staticmethod(regdb_header)


class UimageEmpty(_Named):
    name = fmt = "uimage-empty"
    header = staticmethod(empty_uimage)


HANDLERS = [Arm64Image, RiscvImage, WirelessRegdb, UimageEmpty]
