"""Boot-chain and router firmware wrappers.

- Arm Trusted Firmware FIP (fiptool): ToC header {u32 name 0xAA640001, u32 serial, u64 flags}, then 40-byte
  entries {uuid[16], u64 offset, u64 size, u64 flags} up to an all-zero UUID. Images (BL2, BL31, BL32, BL33 =
  usually U-Boot or UEFI) are named by their fiptool option; other UUIDs keep the UUID as their name.
- MediaTek image header: 512 bytes {u32 0x58881688, u32 payload size, char name[32], ...} before LK, the
  kernel, the ramdisk, logo ... The payload is emitted under the header's name.
- D-Link SEAMA: {u32 0x5EA3A417, u16 reserved, u16 meta size, u32 image size} (big endian), the image MD5
  when the size is non-zero, NUL-separated "key=value" metadata, then the image. A zero size is a "seal"
  holding further SEAMA images, which the carver finds on its own.
- Netgear CHK: {"*#$^", u32 header length, 8 reserved, 4 checksums, u32 kernel length, u32 rootfs length,
  ...} (big endian) and a board id up to the header length; kernel then rootfs follow.
- Huawei UPDATE.APP: 92 zero bytes, then entries {u32 0xA55AAA55, u32 header length, u32, hardware id[8],
  u32 sequence, u32 size, date[16], time[16], type[16], ...}, data at header length, entries 4-aligned.
"""

from __future__ import annotations

import struct

from ..base import Handler, NotThisFormat, read_at

FIP_MAGIC = 0xAA640001
FIP_ENTRY = 40
FIP_MAX = 64
# fiptool names (TF-A tools/fiptool/tbbr_config.c) of the images that carry code
FIP_NAMES = {
    "5ff9ec0b-4d22-3e4d-a544-c39d81c73f0a": "tb-fw.bl2",
    "9766fd3d-89be-e849-ae5d-78a140608213": "scp-fw.scp_bl2",
    "47d4086d-4cfe-9846-9b95-2950cbbd5a00": "soc-fw.bl31",
    "05d0e189-53dc-1347-8d2b-500a4b7a3e38": "tos-fw.bl32",
    "d6d0eea7-fcea-d54b-9782-9934f234b6e4": "nt-fw.bl33",
}


def _uuid(b: bytes) -> str:
    h = b.hex()
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def _cstr(b: bytes) -> str:
    return b.split(b"\0", 1)[0].decode("ascii", "replace").strip()


def _safe(name: str, fallback: str) -> str:
    out = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in name).strip("._")
    return out or fallback


class Fip(Handler):
    name = "arm-fip"
    magics = [(0, struct.pack("<I", FIP_MAGIC))]
    priority = 60

    @staticmethod
    def _entries(f, offset: int, end: int) -> list[tuple[str, int, int]] | None:
        raw = read_at(f, offset + 16, FIP_ENTRY * (FIP_MAX + 1))
        out: list[tuple[str, int, int]] = []
        for i in range(FIP_MAX + 1):
            e = raw[i * FIP_ENTRY:(i + 1) * FIP_ENTRY]
            if len(e) < FIP_ENTRY:
                return None
            uuid, off, size = e[:16], *struct.unpack_from("<QQ", e, 16)
            if uuid == bytes(16):
                return out if out else None
            if not (16 + FIP_ENTRY <= off and size and off + size <= end):
                return None
            out.append((_uuid(uuid), off, size))
        return None  # no terminator

    def probe(self, f, offset, size):
        ents = self._entries(f, offset, size - offset)
        if not ents:
            return None
        return self.match(offset, max(o + s for _, o, s in ents), images=len(ents))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            ents = self._entries(f, offset, length if length is not None else 1 << 62)
            if not ents:
                raise NotThisFormat("FIP table")
            seen: dict[str, int] = {}
            for uuid, off, size in ents:
                name = FIP_NAMES.get(uuid, uuid)
                n = seen[name] = seen.get(name, 0) + 1
                f.seek(offset + off)
                ctx.add_file(name if n == 1 else f"{name}.{n}", f, length=size, meta={"fip_uuid": uuid})


class MtkHeader(Handler):
    name = "mtk-image"
    magics = [(0, struct.pack("<I", 0x58881688))]
    priority = 60
    HDR = 512

    def probe(self, f, offset, size):
        hdr = read_at(f, offset, 40)
        if len(hdr) < 40:
            return None
        dsize = struct.unpack_from("<I", hdr, 4)[0]
        name = _cstr(hdr[8:40])
        if not dsize or self.HDR + dsize > size - offset or not name or not name.isprintable():
            return None
        return self.match(offset, self.HDR + dsize, image_name=name)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            hdr = read_at(f, offset, 40)
            dsize = struct.unpack_from("<I", hdr, 4)[0]
            name = _safe(_cstr(hdr[8:40]), "payload")
            ctx.meta["image_name"] = _cstr(hdr[8:40])
            f.seek(offset + self.HDR)
            ctx.add_file(name.lower() + ".bin", f, length=dsize)


class Seama(Handler):
    name = "seama"
    magics = [(0, struct.pack(">I", 0x5EA3A417))]
    priority = 60
    MAX_META = 4096

    @staticmethod
    def _layout(hdr: bytes) -> tuple[int, int, int]:
        _r, meta, size = struct.unpack_from(">HHI", hdr, 4)
        start = 12 + (16 if size else 0)
        return start, meta, size

    def probe(self, f, offset, size):
        hdr = read_at(f, offset, 12)
        if len(hdr) < 12:
            return None
        start, meta, isize = self._layout(hdr)
        if not isize or meta > self.MAX_META or start + meta + isize > size - offset:
            return None  # a zero-size seal: its inner images are carved one by one
        return self.match(offset, start + meta + isize)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            start, meta, isize = self._layout(read_at(f, offset, 12))
            if not isize:
                raise NotThisFormat("SEAMA seal")
            kv = {}
            for item in read_at(f, offset + start, meta).split(b"\0"):
                k, sep, v = item.decode("ascii", "replace").partition("=")
                if sep and k.strip():
                    kv[k.strip()] = v.strip()
            ctx.meta.update({f"seama_{k}": v for k, v in sorted(kv.items())[:16]})
            f.seek(offset + start + meta)
            ctx.add_file(_safe(kv.get("type", ""), "image") + ".bin", f, length=isize)


class NetgearChk(Handler):
    name = "netgear-chk"
    magics = [(0, b"*#$^")]
    priority = 60
    MAX_HDR = 512

    def probe(self, f, offset, size):
        hdr = read_at(f, offset, 40)
        if len(hdr) < 40:
            return None
        hlen = struct.unpack_from(">I", hdr, 4)[0]
        klen, rlen = struct.unpack_from(">II", hdr, 24)
        if not 40 <= hlen <= self.MAX_HDR or not klen or hlen + klen + rlen > size - offset:
            return None
        return self.match(offset, hlen + klen + rlen,
                          board_id=_cstr(read_at(f, offset + 40, hlen - 40)))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            hdr = read_at(f, offset, 40)
            hlen = struct.unpack_from(">I", hdr, 4)[0]
            klen, rlen = struct.unpack_from(">II", hdr, 24)
            board = _cstr(read_at(f, offset + 40, hlen - 40))
            if board:
                ctx.meta["board_id"] = board
            f.seek(offset + hlen)
            ctx.add_file("kernel.bin", f, length=klen)
            if rlen:
                f.seek(offset + hlen + klen)
                ctx.add_file("rootfs.bin", f, length=rlen)


class HuaweiUpdateApp(Handler):
    name = "huawei-update-app"
    magics = [(92, struct.pack("<I", 0xA55AAA55))]
    priority = 60
    HDR_MIN = 98
    MAX_ENTRIES = 256

    def _entries(self, f, offset: int, end: int) -> list[tuple[str, int, int]]:
        out: list[tuple[str, int, int]] = []
        pos = 92
        while pos + self.HDR_MIN <= end and len(out) < self.MAX_ENTRIES:
            hdr = read_at(f, offset + pos, self.HDR_MIN)
            if len(hdr) < self.HDR_MIN or struct.unpack_from("<I", hdr)[0] != 0xA55AAA55:
                break
            hlen, = struct.unpack_from("<I", hdr, 4)
            fsize, = struct.unpack_from("<I", hdr, 24)
            if hlen < self.HDR_MIN or pos + hlen + fsize > end:
                break
            out.append((_cstr(hdr[60:76]), pos + hlen, fsize))
            pos = (pos + hlen + fsize + 3) & ~3
        return out

    def probe(self, f, offset, size):
        if read_at(f, offset, 92) != bytes(92):
            return None
        ents = self._entries(f, offset, size - offset)
        if not ents:
            return None
        return self.match(offset, ents[-1][1] + ents[-1][2], entries=len(ents))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            ents = self._entries(f, offset, length if length is not None else 1 << 62)
            if not ents:
                raise NotThisFormat("UPDATE.APP entries")
            seen: dict[str, int] = {}
            for typ, pos, fsize in ents:
                name = _safe(typ, "entry").lower()
                n = seen[name] = seen.get(name, 0) + 1
                f.seek(offset + pos)
                ctx.add_file(f"{name}.img" if n == 1 else f"{name}.{n}.img", f, length=fsize,
                             meta={"partition": typ})


HANDLERS = [Fip, MtkHeader, Seama, NetgearChk, HuaweiUpdateApp]
