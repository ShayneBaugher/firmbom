"""Archive formats recognised and named but not opened: ACE, StuffIt, ALZ, EGG, ZPAQ.

Each reports its identity and the reason it stays closed; nothing is decoded and no content is added (one ``other``
entry names the container and a warning says why, the ``unread_fs.py`` pattern).

* **ACE** (WinACE): main header ``{u16 crc, u16 size, u8 type 0, u16 flags, "**ACE**", ...}``, the CRC being the low 16 bits
  of the CRC-32 of the ``size`` bytes after the size field (layout as documented by the ``acefile`` project and the
  ``unace`` sources). The header CRC is checked. ACE 1.x/2.0 compression (LZ77 + Huffman, optional SFX) is not decoded: no
  verifiable open implementation could be tested here.
* **StuffIt** (classic ``SIT!``/``ST46``... with ``rLau`` at offset 10; StuffIt 5 text header): compression methods 13/15
  and the encryption are proprietary-documented only; named.
* **ALZ** (ALZip, ``ALZ\\x01`` then ``BLZ\\x01`` file headers) and **EGG** (ESTsoft, ``EGGA`` + version): Korean archive
  formats; named with their version. Not verified on a real sample (none could be built or found).
* **ZPAQ** (journaling archive, Mahoney's ZPAQ spec level 1/2: the 13-byte block locator tag, then ``zPQ``): named with the
  level; the context-mixing model is a bytecode (ZPAQL) program in each block, not decoded here.
"""

from __future__ import annotations

import struct
import zlib

from ..base import Handler, read_at

ACE_FLAGS = {0x0001: "extra-size", 0x0002: "comment", 0x0200: "sfx", 0x0400: "limited-dictionary", 0x0800: "multi-volume",
             0x1000: "advert", 0x2000: "recovery-record", 0x4000: "locked", 0x8000: "solid"}


def _closed(ctx, name: str, kind: str, reason: str, **meta) -> None:
    ctx.add_other(name, kind)
    for k, v in meta.items():
        ctx.meta[f"{kind}_{k}"] = v
    ctx.warn(reason)


class Ace(Handler):
    name = "ace_named"
    fmt = "ace"
    magics = [(7, b"**ACE**")]
    carvable = False
    priority = 50

    def probe(self, f, offset, size):
        h = read_at(f, offset, 512)
        if len(h) < 40 or h[7:14] != b"**ACE**" or h[4] != 0:
            return None
        crc16, hsize = struct.unpack_from("<HH", h)
        if not 16 <= hsize <= len(h) - 4 or zlib.crc32(h[4:4 + hsize]) & 0xFFFF != crc16:
            return None
        flags = struct.unpack_from("<H", h, 5)[0]
        ver_extract, ver_create, host, volume = h[14], h[15], h[16], h[17]
        return self.match(offset, None, flags=sorted(n for b, n in ACE_FLAGS.items() if flags & b),
                          ver_extract=f"{ver_extract // 10}.{ver_extract % 10}",
                          ver_create=f"{ver_create // 10}.{ver_create % 10}", volume=volume, host=host)

    def extract(self, src, offset, length, ctx, m):
        i = m.info
        _closed(ctx, "ace-archive", "ace", f"ACE archive (needs ACE {i['ver_extract']}, made by {i['ver_create']}, "
                f"flags: {', '.join(i['flags']) or 'none'}): header CRC checked; ACE compression is not decoded",
                ver_extract=i["ver_extract"], flags=i["flags"], solid="solid" in i["flags"])


class StuffIt(Handler):
    name = "stuffit_named"
    fmt = "stuffit"
    magics = [(0, b"SIT!"), (0, b"ST46"), (0, b"ST50"), (0, b"ST60"), (0, b"ST65"), (0, b"STin"), (0, b"STi2"),
              (0, b"STi3"), (0, b"STi4"), (0, b"StuffIt (c)1997-")]
    carvable = False
    priority = 50

    def probe(self, f, offset, size):
        h = read_at(f, offset, 128)
        if h.startswith(b"StuffIt (c)1997-"):
            end = h.find(b"\r\n")
            if end < 0 or b"Aladdin" not in h[:end]:
                return None
            return self.match(offset, None, version="5", files=None)
        if len(h) < 22 or h[10:14] != b"rLau":
            return None
        nfiles, arclen = struct.unpack_from(">HI", h, 4)
        if arclen < 22 or arclen > size - offset or nfiles == 0:
            return None
        return self.match(offset, arclen, version="1.5.1+" if h[14] else "1", files=nfiles)

    def extract(self, src, offset, length, ctx, m):
        files = m.info.get("files")
        _closed(ctx, "stuffit-archive", "stuffit", "StuffIt archive "
                f"(version {m.info['version']}{', ' + str(files) + ' entries' if files else ''}): the compression methods "
                "and resource forks are not read; not opened (not verified on a real sample)", version=m.info["version"])
        if length:
            ctx.consumed = length


class Alz(Handler):
    name = "alz_named"
    fmt = "alz"
    magics = [(0, b"ALZ\x01")]
    carvable = False
    priority = 50

    def probe(self, f, offset, size):
        h = read_at(f, offset, 16)
        if len(h) < 12 or h[4:8] != b"\x0a\x00\x00\x00" or h[8:12] not in (b"BLZ\x01", b"CLZ\x01"):
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        _closed(ctx, "alz-archive", "alz", "ALZip archive: named, not opened (not verified on a real sample)")


class Egg(Handler):
    name = "egg_named"
    fmt = "egg"
    magics = [(0, b"EGGA")]
    carvable = False
    priority = 50

    def probe(self, f, offset, size):
        h = read_at(f, offset, 14)
        if len(h) < 14:
            return None
        ver, hid, res = struct.unpack_from("<HII", h, 4)
        if ver != 0x0100 or hid == 0 or res != 0:
            return None
        return self.match(offset, None, version=f"{ver >> 8}.{ver & 0xFF}")

    def extract(self, src, offset, length, ctx, m):
        _closed(ctx, "egg-archive", "egg", f"ESTsoft EGG archive v{m.info['version']}: named, not opened (not verified "
                "on a real sample)")


ZPAQ_TAG = bytes.fromhex("376b5374a03183d38cb228b0d3")


class Zpaq(Handler):
    name = "zpaq_named"
    fmt = "zpaq"
    magics = [(0, ZPAQ_TAG + b"zPQ"), (0, b"zPQ\x01"), (0, b"zPQ\x02")]
    carvable = False
    priority = 50

    def probe(self, f, offset, size):
        h = read_at(f, offset, 24)
        at = 13 if h.startswith(ZPAQ_TAG) else 0
        if h[at:at + 3] != b"zPQ" or h[at + 3] not in (1, 2):
            return None
        data = read_at(f, offset, min(size - offset, 1 << 20))
        return self.match(offset, None, level=h[at + 3], blocks=data.count(ZPAQ_TAG + b"zPQ") or 1,
                          journaling=at == 13)

    def extract(self, src, offset, length, ctx, m):
        i = m.info
        _closed(ctx, "zpaq-archive", "zpaq", f"ZPAQ level {i['level']} archive ({i['blocks']}+ block(s)): the compression "
                "model is a ZPAQL program per block, not decoded here; named", level=i["level"])


HANDLERS = [Ace, StuffIt, Alz, Egg, Zpaq]
