"""Android boot, recovery and init_boot images (header versions 0 to 4, magic "ANDROID!").

Supersedes the older android-boot reader: same parts (``kernel``, ``ramdisk``, ``second``, ``recovery_dtbo``, ``dtb``)
and metadata keys, plus

  * ``init_boot`` images (Android 13+: a header with no kernel, only a generic ramdisk) open; the older reader
    required a kernel,
  * the v4 boot signature (the GKI certificate after the ramdisk) is emitted as ``boot_signature``,
  * the header's ``id`` (SHA-1 over the parts and their sizes, headers v0 to v2) is recomputed and compared,
  * ``extra_cmdline``, the load addresses and the header size are recorded.

Layout: AOSP ``system/tools/mkbootimg`` (``include/bootimg/bootimg.h``, ``mkbootimg.py``,
https://android.googlesource.com/platform/system/tools/mkbootimg/). Checked against ``unpack_bootimg.py`` on images
built by ``mkbootimg.py`` and on real LineageOS boot and recovery images (v1: ``id`` recomputed and equal; a v2
boot image of a Pixel 3a build carries an ``id`` that is not that SHA-1, so ``id_verified: false`` is recorded as
information, never as a warning).
"""

from __future__ import annotations

import hashlib
import struct
from typing import Any, BinaryIO

from ..base import Handler, NotThisFormat, read_at
from .partitions import copy_region, file_end, region_pieces

MAGIC = b"ANDROID!"
PAGES = (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536)


def _align(x: int, a: int) -> int:
    return (x + a - 1) // a * a


def _cstr(b: bytes) -> str:
    return b.split(b"\x00", 1)[0].decode("utf-8", "replace")


def _os_version(v: int) -> str:
    return "" if v == 0 else f"{(v >> 25) & 0x7F}.{(v >> 18) & 0x7F}.{(v >> 11) & 0x7F}"


def _patch_level(v: int) -> str:
    month, year = v & 0xF, ((v >> 4) & 0x7F) + 2000
    return "" if v == 0 or not 1 <= month <= 12 else f"{year:04d}-{month:02d}"


def parse(hdr: bytes) -> dict[str, Any] | None:
    """The parts and fields of a boot image header, or None when it is not plausible."""
    if len(hdr) < 48 or hdr[:8] != MAGIC:
        return None
    hv = struct.unpack_from("<I", hdr, 40)[0]
    if hv > 4:
        return None
    out: dict[str, Any] = {"header_version": hv}
    if hv >= 3:
        need = 1584 if hv >= 4 else 1580
        if len(hdr) < need:
            return None
        ks, rs, osv, hsize = struct.unpack_from("<IIII", hdr, 8)
        if hsize not in (1580, 1584):
            return None
        page = 4096
        sig = struct.unpack_from("<I", hdr, 1580)[0] if hv >= 4 else 0
        k_off = page
        r_off = k_off + _align(ks, page)
        parts = [("kernel", k_off, ks), ("ramdisk", r_off, rs)]
        if hv >= 4:
            parts.append(("boot_signature", r_off + _align(rs, page), sig))
        out.update(name="", cmdline=_cstr(hdr[44:1580]), extra_cmdline="", header_size=hsize, id="")
    else:
        if len(hdr) < (1632, 1648, 1660)[hv]:
            return None
        ks, ka, rs, ra, ss, sa, tags, page, _hv, osv = struct.unpack_from("<10I", hdr, 8)
        if page not in PAGES:
            return None
        k_off = page
        r_off = k_off + _align(ks, page)
        s_off = r_off + _align(rs, page)
        parts = [("kernel", k_off, ks), ("ramdisk", r_off, rs), ("second", s_off, ss)]
        hsize = 0
        if hv >= 1:
            rec_size = struct.unpack_from("<I", hdr, 1632)[0]
            rec_off = struct.unpack_from("<Q", hdr, 1636)[0]
            hsize = struct.unpack_from("<I", hdr, 1644)[0]
            parts.append(("recovery_dtbo", rec_off, rec_size))
        if hv >= 2:
            dtb_size = struct.unpack_from("<I", hdr, 1648)[0]
            parts.append(("dtb", s_off + _align(ss, page), dtb_size))
            out["dtb_addr"] = f"{struct.unpack_from('<Q', hdr, 1652)[0]:#x}"
        out.update(name=_cstr(hdr[48:64]), cmdline=_cstr(hdr[64:576]), extra_cmdline=_cstr(hdr[608:1632]),
                   header_size=hsize, id=hdr[576:608], load={"kernel": f"{ka:#x}", "ramdisk": f"{ra:#x}",
                                                             "second": f"{sa:#x}", "tags": f"{tags:#x}"})
    out.update(page_size=page, kernel_size=ks, ramdisk_size=rs, parts=parts, os_version=_os_version(osv),
               os_patch_level=_patch_level(osv))
    return out


def _fits(info: dict[str, Any], offset: int, end: int) -> bool:
    """A kernel or a ramdisk must be there, and the first part must start inside the image."""
    if info["kernel_size"] == 0 and info["ramdisk_size"] == 0:
        return False
    first = next((s for _n, s, n in info["parts"] if n), None)
    return first is not None and offset + first < end and offset + info["page_size"] + info["kernel_size"] <= end


def _check_id(f: BinaryIO, offset: int, info: dict[str, Any]) -> bool | None:
    """Recompute the header id (SHA-1 over each part followed by its size, headers 0-2); None when it does not apply."""
    if info["header_version"] > 2 or not any(info["id"]):
        return None
    h = hashlib.sha1()
    for _name, start, size in info["parts"]:  # an absent part still contributes its size, zero
        for piece in region_pieces(f, offset + start, size):
            h.update(piece)
        h.update(struct.pack("<I", size))
    return h.digest() == info["id"][:20]


class AndroidBoot2(Handler):
    name = "android-boot-image"
    fmt = "android-boot"
    magics = [(0, MAGIC)]
    priority = 70  # above the older android-boot reader, which this one supersedes

    def probe(self, f, offset, size):
        end = file_end(f, offset, None)
        info = parse(read_at(f, offset, 1664))
        if info is None or not _fits(info, offset, end):
            return None
        return self.match(offset, None, header_version=info["header_version"])

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = file_end(f, offset, length)
            info = parse(read_at(f, offset, 1664))
            if info is None or not _fits(info, offset, end):
                raise NotThisFormat("not a complete Android boot image")
            for key in ("header_version", "page_size", "name", "cmdline", "os_version", "os_patch_level"):
                ctx.meta[key] = info[key]
            if info["extra_cmdline"]:
                ctx.meta["extra_cmdline"] = info["extra_cmdline"]
            if info.get("load"):
                ctx.meta["load_addresses"] = info["load"]
            kind = "init_boot" if info["kernel_size"] == 0 else "boot"
            ctx.meta["image_kind"] = kind
            for part, start, size in info["parts"]:
                if size > 0:
                    copy_region(ctx, f, offset + start, size, part, end)
            ok = _check_id(f, offset, info)
            if ok is not None:
                # a note, not a warning: some build pipelines (the A/B boot image of a Pixel 3a build, read in
                # testing) write an id that does not match and are intact (their AVB hash descriptor verifies)
                ctx.meta["id_verified"] = ok


HANDLERS = [AndroidBoot2]
