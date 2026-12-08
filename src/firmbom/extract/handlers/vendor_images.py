"""Vendor firmware update packages.

- Rockchip ``update.img``: an RKFW header (boot loader + image locations, little endian: loader offset
  0x19, loader length 0x1d, image offset 0x21, image length 0x25) wrapping an RKAF package.
- RKAF (afptool): "RKAF", total length, model[34], id[30], manufacturer[56], unknown, version, part
  count, then up to 16 part entries {name[32], filename[60], nand_size, pos, nand_addr, padded_size,
  size}. Each part (boot.img, system.img, parameter ...) is emitted under its file name.
- EVA kernel image (``lzma2eva`` layout, AVM routers): magic 0xFEED1281 and a raw LZMA1 kernel; see EvaKernel.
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


EVA_MAGIC = struct.pack("<I", 0xFEED1281)
EVA_HEAD = 36  # header (12) + block header (16) + LZMA properties and dictionary (5) + 3 bytes of padding
EVA_MAX_OUT = 256 << 20


class EvaKernel(Handler):
    """EVA boot-loader kernel image (the ``lzma2eva`` layout used by AVM routers): magic 0xFEED1281, the length of
    what follows the load address, the load address; one block {flags, compressed size, uncompressed size,
    checksum, LZMA properties byte, dictionary size (u32), 3 padding bytes} followed by a raw LZMA1 stream with
    no end marker (it is decoded to exactly the uncompressed size); then the trailer {checksum, 0 (no further
    block), entry address}. All fields little endian. The kernel is emitted as ``kernel.bin``."""

    name = "eva-kernel"
    magics = [(0, EVA_MAGIC)]
    is_filesystem = False
    priority = 60

    @staticmethod
    def _fields(hdr: bytes, avail: int) -> tuple[int, int, int, int] | None:
        if len(hdr) < EVA_HEAD or hdr[:4] != EVA_MAGIC:
            return None
        ln, _load, _flags, csize, usize = struct.unpack_from("<5I", hdr, 4)
        props, dic = hdr[28], struct.unpack_from("<I", hdr, 29)[0]
        if props >= 9 * 5 * 5 or not (1 << 12) <= dic <= (1 << 27) or hdr[33:36] != b"\0\0\0":
            return None
        if not (0 < csize and 12 + ln == EVA_HEAD + csize and 0 < usize <= EVA_MAX_OUT):
            return None
        total = EVA_HEAD + csize + 12  # the trailer: checksum, terminating zero, entry address
        if total > avail:
            return None
        return props, dic, csize, usize

    def probe(self, f, offset, size):
        fields = self._fields(read_at(f, offset, EVA_HEAD), size - offset)
        if fields is None:
            return None
        _props, _dic, csize, _usize = fields
        if read_at(f, offset + EVA_HEAD + csize + 4, 4) != b"\0\0\0\0":
            return None
        return self.match(offset, EVA_HEAD + csize + 12)

    def extract(self, src, offset, length, ctx, m):
        import lzma

        from .compression import _Stream
        from ..base import Window

        with open(src, "rb") as f:
            fields = self._fields(read_at(f, offset, EVA_HEAD), (length or 0) or (1 << 62))
            if fields is None:
                raise NotThisFormat("bad EVA header")
            props, dic, csize, usize = fields
            lc, rest = props % 9, props // 9
            filt = [{"id": lzma.FILTER_LZMA1, "lc": lc, "lp": rest % 5, "pb": rest // 5, "dict_size": dic}]
            stream = _Stream(Window(f, offset + EVA_HEAD, csize),
                             lambda: lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=filt))  # dict_size capped above
            ctx.add_file("kernel.bin", stream, length=usize)
            ctx.consumed = EVA_HEAD + csize + 12


HANDLERS = [Rkfw, Rkaf, Amlogic, EvaKernel]
