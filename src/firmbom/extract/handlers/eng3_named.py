"""Vendor firmware containers that are recognised and named, and whose payload stays closed (round 3, engine lane).

Nothing is decoded and no content is added: one "other" entry names the container, the header fields that are plain text are
kept in node metadata, and a warning gives the reason, so the scan reports an incomplete result instead of an unknown blob
(the ``unread_fs.py`` pattern). Each probe checks every field it relies on.

* **QNAP** (``icpnas`` footer): a 74-byte footer at the end of the image (``icpnas``, u32 length of the encrypted part,
  four 16-byte text fields: device id, file version, firmware date, revision). The payload is encrypted with a
  stream cipher keyed from those text fields; there is no vendor specification, only community reverse engineering of the
  cipher (the neodyme Pwn2Own write-up, https://neodyme.io/en/blog/pwn2own-2024_qhora/), and a pure-Python decoder would
  cost minutes per megabyte, so it is not decrypted here.
* **Alpha Networks / D-Link WRGG03 images** (``mkwrggimg.c`` of OpenWrt firmware-utils,
  https://github.com/openwrt/firmware-utils/blob/master/src/mkwrggimg.c): a plain 160-byte header (32-byte signature
  string, two equal words ``0x20080321`` or ``0x21030820``, version, model, build number, u32 payload size, u32 offset, device
  name, MD5), then an AES-encrypted payload under a key held by the vendor tools. Not decrypted.
* **Autel ECC** (``ECC0101``): 32-byte header (magic, u32 payload size, u32 header size 0x20, ``Copyright Autel``) and a payload
  obfuscated byte by byte with a fixed 256-entry (add, xor) key table that only a community script publishes. No
  specification; not decoded here.
"""

from __future__ import annotations

import struct

from ..base import Handler, NotThisFormat, read_at

FOOTER = 74


def _text(raw: bytes) -> str | None:
    """A NUL-padded printable ASCII field, or None when it holds anything else."""
    body = raw.rstrip(b"\x00")
    if any(b < 0x20 or b > 0x7E for b in body) or b"\x00" in body:
        return None
    return body.decode("ascii")


def _named(ctx, what: str, why: str, meta: dict) -> None:
    ctx.add_other(what, what)
    ctx.warn(why)
    ctx.meta[what.replace("-", "_")] = meta


class QnapEncrypted(Handler):
    name = "qnap-encrypted"
    fmt = "qnap-encrypted"
    magics: list = []
    tail_magics = [(FOOTER, b"icpnas")]
    carvable = False
    priority = 40

    @staticmethod
    def _footer(f, offset: int, size: int):
        if size - offset < FOOTER + 1:
            return None
        h = read_at(f, size - FOOTER, FOOTER)
        if h[:6] != b"icpnas":
            return None
        enc = struct.unpack_from("<I", h, 6)[0]
        fields = [_text(h[10 + 16 * i:26 + 16 * i]) for i in range(4)]
        if not 0 < enc <= size - offset - FOOTER or any(x is None for x in fields) or not fields[0]:
            return None
        return enc, fields

    def probe(self, f, offset, size):
        got = self._footer(f, offset, size)
        return None if got is None else self.match(offset, size - offset, encrypted=got[0])

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            got = self._footer(f, offset, offset + (length or 0))
        if got is None:
            raise NotThisFormat("QNAP footer vanished")
        enc, (dev, ver, date, rev) = got
        _named(ctx, "qnap-encrypted-firmware",
               "QNAP firmware image encrypted with the vendor's stream cipher; not decrypted (no specification, key derived "
               "from the footer text fields)",
               {"device_id": dev, "file_version": ver, "firmware_date": date, "revision": rev, "encrypted_bytes": enc})
        ctx.consumed = length


class AlphaWrgg(Handler):
    name = "alpha-wrgg03"
    fmt = "alpha-wrgg03"
    magics = [(32, struct.pack("<II", 0x20080321, 0x20080321)), (32, struct.pack(">II", 0x20080321, 0x20080321)),
              (32, struct.pack("<II", 0x21030820, 0x21030820)), (32, struct.pack(">II", 0x21030820, 0x21030820))]
    carvable = False
    priority = 40
    HDR = 160

    def _header(self, f, offset: int, size: int):
        h = read_at(f, offset, self.HDR)
        if len(h) < self.HDR:
            return None
        sig = _text(h[:32])
        if not sig or "_" not in sig:
            return None
        # the images seen store the sizes in either byte order; the one that makes a size fitting the file is taken
        sizes = [struct.unpack_from(f"{end}II", h, 104) for end in "<>"]
        fsize, poff = min((s for s in sizes if s[0]), default=(0, 0))
        if not fsize or fsize % 16 or offset + self.HDR + fsize > size or poff > fsize + self.HDR:
            return None
        return sig, _text(h[40:56]), _text(h[56:72]), _text(h[88:104]), fsize

    def probe(self, f, offset, size):
        got = self._header(f, offset, size)
        return None if got is None else self.match(offset, self.HDR + got[4], payload=got[4])

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            got = self._header(f, offset, offset + (length or 0))
        if got is None:
            raise NotThisFormat("bad WRGG03 header")
        sig, version, model, build, fsize = got
        _named(ctx, "alpha-wrgg03-payload",
               "WRGG03 image with an AES-encrypted payload; not decrypted (the key is held by the vendor's tools)",
               {"signature": sig, "version": version, "model": model, "build": build, "payload_bytes": fsize})
        ctx.consumed = self.HDR + fsize


class AutelEcc(Handler):
    name = "autel-ecc"
    fmt = "autel-ecc"
    magics = [(0, b"ECC0101\x00")]
    carvable = False
    priority = 40

    @staticmethod
    def _header(f, offset: int, size: int):
        h = read_at(f, offset, 32)
        if len(h) < 32 or h[:8] != b"ECC0101\x00":
            return None
        fsize, hsize = struct.unpack_from("<II", h, 8)
        if hsize != 0x20 or not fsize or offset + 32 + fsize > size or _text(h[16:32]) is None:
            return None
        return fsize

    def probe(self, f, offset, size):
        got = self._header(f, offset, size)
        return None if got is None else self.match(offset, 32 + got, payload=got)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            got = self._header(f, offset, offset + (length or 0))
        if got is None:
            raise NotThisFormat("bad ECC header")
        _named(ctx, "autel-ecc-payload",
               "Autel ECC image: payload obfuscated with a fixed vendor key table, no public specification; not decoded",
               {"payload_bytes": got})
        ctx.consumed = 32 + got


HANDLERS = [QnapEncrypted, AlphaWrgg, AutelEcc]
