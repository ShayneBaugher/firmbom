"""Ubiquiti firmware image (airOS, UniFi AP, EdgeSwitch, ``mkfwimage`` layout), big endian.

Layout, worked out from the public OpenWrt ``mkfwimage.c`` and checked against a real airOS 6.3.2 (XW) image:

- header, 0x10c bytes: magic ``UBNT`` (older builds ``OPEN``), a 256-byte version string
  (``XW.ar934x.v6.3.2.33267.200715.1627``: board, SoC, version, build), u32 CRC32 of the first 0x104 bytes, u32 pad;
- sections back to back, each a 56-byte header {magic ``PART`` (flash partition) or ``EXEC`` (install script),
  name[16], pad[12], u32 memaddr, u32 index, u32 baseaddr, u32 entryaddr, u32 data size, u32 partition size},
  the data, then u32 CRC32 of header + data and a u32 pad;
- trailer: ``END.``, u32 CRC32 of every byte before the trailer, u32 pad.

Each section is emitted by name (``u-boot``, ``kernel``, ``rootfs`` ...; the next stage finds the uImage and the
SquashFS inside). Header fields and CRC results are recorded as metadata; a CRC mismatch is a warning, not a
failure. Newer UniFi images that add an RSA signature after the trailer keep their signature bytes outside the
returned length.
"""

from __future__ import annotations

import re
import struct
import zlib

from ..base import Handler, NotThisFormat, read_at

HDR = 0x10C
PART_HDR = 56
MAX_SECTIONS = 64
_SAFE = re.compile(r"[^A-Za-z0-9._-]")


def _cstr(b: bytes) -> str:
    return b.split(b"\0", 1)[0].decode("ascii", "replace").strip()


def _crc_stream(f, offset: int, n: int, crc: int = 0) -> int:
    f.seek(offset)
    while n > 0:
        buf = f.read(min(n, 1 << 20))
        if not buf:
            break
        crc = zlib.crc32(buf, crc)
        n -= len(buf)
    return crc & 0xFFFFFFFF


def walk(f, offset: int, end: int):
    """Return (sections, trailer_pos or None, version). Sections: (kind, name, hdr_pos, data_pos, size, fields)."""
    hdr = read_at(f, offset, HDR)
    if len(hdr) < HDR or hdr[:4] not in (b"UBNT", b"OPEN"):
        raise NotThisFormat("ubnt header")
    ver = hdr[4:260].split(b"\0", 1)[0]
    if not ver or not all(32 <= c < 127 for c in ver):
        raise NotThisFormat("ubnt version string")
    pos = HDR
    out = []
    trailer = None
    for _ in range(MAX_SECTIONS):
        tag = read_at(f, offset + pos, 4)
        if tag == b"END.":
            if pos + 12 <= end:
                trailer = pos
            break
        if tag not in (b"PART", b"EXEC") or pos + PART_HDR > end:
            break
        h = read_at(f, offset + pos, PART_HDR)
        fields = struct.unpack(">6I", h[32:56])
        size = fields[4]
        nxt = pos + PART_HDR + size + 8
        if nxt > end:
            raise NotThisFormat("ubnt section runs past the image")
        out.append((tag.decode(), _cstr(h[4:20]), pos, pos + PART_HDR, size, fields))
        pos = nxt
    if not out:
        raise NotThisFormat("ubnt without sections")
    return out, trailer, ver.decode("ascii")


class UbntFirmware(Handler):
    name = "ubnt-firmware"
    magics = [(0, b"UBNT"), (0, b"OPEN")]
    is_filesystem = False
    priority = 60

    def probe(self, f, offset, size):
        try:
            secs, trailer, ver = walk(f, offset, size - offset)
        except NotThisFormat:
            return None
        length = trailer + 12 if trailer is not None else secs[-1][3] + secs[-1][4] + 8
        return self.match(offset, length, version=ver)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = length if length is not None else src.stat().st_size - offset
            secs, trailer, ver = walk(f, offset, end)
            parts = ver.split(".")
            ctx.meta.update({"vendor": "Ubiquiti", "firmware_version_string": ver,
                             "board": parts[0], "format": "ubnt-mkfwimage"})
            if len(parts) > 1 and not parts[1].startswith("v"):
                ctx.meta["soc"] = parts[1]
            ok = struct.unpack(">I", read_at(f, offset + 0x104, 4))[0] == _crc_stream(f, offset, 0x104)
            ctx.meta["header_crc_ok"] = ok
            if not ok:
                ctx.warn("ubnt header CRC mismatch")
            if trailer is not None:
                want = struct.unpack(">I", read_at(f, offset + trailer + 4, 4))[0]
                ctx.meta["image_crc_ok"] = want == _crc_stream(f, offset, trailer)
                if not ctx.meta["image_crc_ok"]:
                    ctx.warn("ubnt image CRC mismatch")
            else:
                ctx.warn("ubnt image has no END. trailer (truncated)")
            seen: set[str] = set()
            for i, (kind, name, hpos, dpos, size, fl) in enumerate(secs):
                crc_ok = (struct.unpack(">I", read_at(f, offset + dpos + size, 4))[0]
                          == _crc_stream(f, offset + hpos, PART_HDR + size))
                if not crc_ok:
                    ctx.warn(f"ubnt section {name} CRC mismatch")
                base = _SAFE.sub("_", name) or f"section{i}"
                if base in seen:
                    base = f"{base}.{i}"
                seen.add(base)
                f.seek(offset + dpos)
                ctx.add_file(f"{base}.bin", f, length=size,
                             meta={"partition": name, "section": kind, "index": fl[1], "flash_base": hex(fl[2]),
                                   "load_addr": hex(fl[0]), "crc_ok": crc_ok})


HANDLERS = [UbntFirmware]
