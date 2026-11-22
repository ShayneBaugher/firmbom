"""Vendor firmware update packages.

- Rockchip ``update.img``: an RKFW header (boot loader + image locations, little endian: loader offset
  0x19, loader length 0x1d, image offset 0x21, image length 0x25) wrapping an RKAF package.
- RKAF (afptool): "RKAF", total length, model[34], id[30], manufacturer[56], unknown, version, part
  count, then up to 16 part entries {name[32], filename[60], nand_size, pos, nand_addr, padded_size,
  size}. Each part (boot.img, system.img, parameter ...) is emitted under its file name.
"""

from __future__ import annotations

import struct

from ..base import Handler, NotThisFormat, read_at

PART = 112
MAX_PARTS = 16


def _cstr(b: bytes) -> str:
    return b.split(b"\0", 1)[0].decode("ascii", "replace").strip()


class Rkfw(Handler):
    name = "rockchip-rkfw"
    magics = [(0, b"RKFW")]
    is_filesystem = False
    priority = 60

    def probe(self, f, offset, size):
        hdr = read_at(f, offset, 0x29)
        if len(hdr) < 0x29:
            return None
        lo, ll, io_, il = struct.unpack_from("<4I", hdr, 0x19)
        end = size - offset
        if not (0 < io_ and il and io_ + il <= end and lo + ll <= end):
            return None
        if read_at(f, offset + io_, 4) != b"RKAF":
            return None
        return self.match(offset, max(io_ + il, lo + ll))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            lo, ll, io_, il = struct.unpack_from("<4I", read_at(f, offset, 0x29), 0x19)
            if ll:
                f.seek(offset + lo)
                ctx.add_file("loader.bin", f, length=ll)
            f.seek(offset + io_)
            ctx.add_file("update.img", f, length=il)


class Rkaf(Handler):
    name = "rockchip-rkaf"
    magics = [(0, b"RKAF")]
    is_filesystem = False
    priority = 60

    def probe(self, f, offset, size):
        hdr = read_at(f, offset, 140 + PART * MAX_PARTS)
        if len(hdr) < 140:
            return None
        total = struct.unpack_from("<I", hdr, 4)[0]
        nparts = struct.unpack_from("<I", hdr, 136)[0]
        if not (0 < nparts <= MAX_PARTS) or len(hdr) < 140 + PART * nparts:
            return None
        end = size - offset
        length = min(total, end) if total > 0 else end
        return self.match(offset, length, model=_cstr(hdr[8:42]), manufacturer=_cstr(hdr[72:128]))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            hdr = read_at(f, offset, 140 + PART * MAX_PARTS)
            model, ident, maker = _cstr(hdr[8:42]), _cstr(hdr[42:72]), _cstr(hdr[72:128])
            ver = struct.unpack_from("<I", hdr, 132)[0]
            ctx.meta.update({"model": model, "id": ident, "manufacturer": maker,
                             "firmware_version": f"{ver >> 24 & 0xFF}.{ver >> 16 & 0xFF}.{ver & 0xFFFF}"})
            nparts = struct.unpack_from("<I", hdr, 136)[0]
            if not 0 < nparts <= MAX_PARTS:
                raise NotThisFormat("RKAF part count")
            limit = length if length is not None else None
            for i in range(nparts):
                e = 140 + i * PART
                name, fname = _cstr(hdr[e:e + 32]), _cstr(hdr[e + 32:e + 92])
                _nand_size, pos, _addr, _padded, sz = struct.unpack_from("<5I", hdr, e + 92)
                if fname in ("", "SELF", "RESERVED") or not sz:
                    continue
                if limit is not None and pos + sz > limit:
                    ctx.warn(f"RKAF part {name or fname} outside the package")
                    continue
                f.seek(offset + pos)
                ctx.add_file(fname.lstrip("/") or name, f, length=sz, meta={"partition": name})


class Amlogic(Handler):
    """Amlogic USB Burning Tool package (aml_upgrade_package.img): 64-byte header {crc, version (1 or 2),
    magic 0x27B51956, u64 image size, item align size, item count, reserved}, then item entries {id, file
    type, u64 offset-in-item, u64 offset in image, u64 size, main type, sub type, verify, backup flags} with
    32-byte (v1) or 256-byte (v2) type strings. Items are named <sub>.<main> (boot.PARTITION, DDR.USB)."""
    name = "amlogic-upgrade"
    magics = [(8, struct.pack("<I", 0x27B51956))]
    is_filesystem = False
    priority = 60
    MAX_ITEMS = 128

    @staticmethod
    def _layout(version: int) -> tuple[int, int] | None:
        return {1: (32, 128), 2: (256, 576)}.get(version)

    def probe(self, f, offset, size):
        hdr = read_at(f, offset, 64)
        if len(hdr) < 64:
            return None
        _crc, ver, magic = struct.unpack_from("<3I", hdr)
        img_size, _align, items = struct.unpack_from("<QII", hdr, 12)
        if magic != 0x27B51956 or self._layout(ver) is None or not 0 < items <= self.MAX_ITEMS:
            return None
        end = size - offset
        if not 64 < img_size <= end:
            return None
        return self.match(offset, img_size)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            hdr = read_at(f, offset, 64)
            ver = struct.unpack_from("<I", hdr, 4)[0]
            img_size, _align, items = struct.unpack_from("<QII", hdr, 12)
            layout = self._layout(ver)
            if layout is None:
                raise NotThisFormat("amlogic version")
            tlen, isize = layout
            table = read_at(f, offset + 64, isize * items)
            seen: set[str] = set()
            for i in range(items):
                e = table[i * isize:(i + 1) * isize]
                if len(e) < isize:
                    break
                _id, _ftype, _cur, pos, sz = struct.unpack_from("<IIQQQ", e)
                main, sub = _cstr(e[32:32 + tlen]), _cstr(e[32 + tlen:32 + 2 * tlen])
                name = f"{sub or 'item'}.{main or 'bin'}"
                if name in seen or not sz:
                    continue
                if pos + sz > img_size:
                    ctx.warn(f"amlogic item {name} outside the package")
                    continue
                seen.add(name)
                f.seek(offset + pos)
                ctx.add_file(name, f, length=sz, meta={"partition": sub})


HANDLERS = [Rkfw, Rkaf, Amlogic]
