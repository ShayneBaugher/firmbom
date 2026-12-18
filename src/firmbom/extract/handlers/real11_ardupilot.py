"""ArduPilot firmware packages: ``.apj`` (JSON, compressed image) and ``.abin`` (text header, raw image).

Layouts, from the project's own build tools (read for the layout, nothing copied):

* ``Tools/scripts/uploader.py`` (the PX4/ArduPilot bootloader uploader) and ``Tools/scripts/make_intel_hex.py`` /
  ``apj_tool.py``: an ``.apj`` file is a JSON object with ``magic`` ``"APJFWv1"``, ``board_id``, ``image`` (base64 of
  a zlib stream of the firmware), ``image_size`` (the length of the inflated image), optionally ``extf_image`` /
  ``extf_image_size`` (the part for external flash) and descriptive keys (``description``, ``git_identity``,
  ``USBID``, ``flash_total`` ...).
* ``Tools/scripts/make_abin.sh``: an ``.abin`` is the text ``git version: <hash>\\nMD5: <32 hex>\\n--\\n`` followed
  by the raw firmware image; the MD5 is that of the image.
  Source: https://github.com/ArduPilot/ardupilot

A package is opened only when its own check agrees: the inflated ``.apj`` image has exactly ``image_size`` bytes and
the zlib stream ends there; the ``.abin`` payload has the declared MD5. Otherwise nothing is emitted and a warning
says why. The member is the raw Cortex-M image (``image.bin``), which the named-leaf annotation then recognises.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import zlib

from ..base import Handler, NotThisFormat, read_at

APJ_MAGIC = b'"APJFWv1"'
MAX_APJ = 64 << 20  # a package is a few MiB; the JSON text is read whole
MAX_IMAGE = 256 << 20
ABIN_HEAD = re.compile(rb"git version: ([^\r\n]{0,128})\nMD5: ([0-9a-fA-F]{32})\n--\n")
META_KEYS = ("board_id", "board_revision", "description", "git_identity", "USBID", "version", "flash_total",
             "image_maxsize", "flash_free", "extflash_total", "extflash_free")


def _apj_load(f, offset: int, size: int) -> dict:
    """The JSON object of an ``.apj`` at offset 0, checked structurally; NotThisFormat otherwise."""
    if offset != 0 or size > MAX_APJ or size < 64:
        raise NotThisFormat("not an apj size")
    head = read_at(f, 0, 1024)
    if head.lstrip()[:1] != b"{" or APJ_MAGIC not in head:
        raise NotThisFormat("no APJFWv1 magic")
    f.seek(0)
    try:
        obj = json.loads(f.read(size).decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as e:
        raise NotThisFormat("apj JSON") from e
    if not isinstance(obj, dict) or obj.get("magic") != "APJFWv1":
        raise NotThisFormat("apj magic")
    n = obj.get("image_size")
    if not isinstance(obj.get("image"), str) or not isinstance(n, int) or isinstance(n, bool) or not 0 < n <= MAX_IMAGE:
        raise NotThisFormat("apj image fields")
    if not isinstance(obj.get("board_id"), int):
        raise NotThisFormat("apj board_id")
    return obj


def _inflate(b64: object, want: object, what: str, ctx) -> bytes | None:
    """The zlib payload of a base64 string with exactly ``want`` bytes, or None (warned)."""
    if not isinstance(b64, str) or not isinstance(want, int) or isinstance(want, bool) or not 0 <= want <= MAX_IMAGE:
        ctx.warn(f"apj {what}: missing or unusable size")
        return None
    try:
        packed = base64.b64decode(b64, validate=True)
        d = zlib.decompressobj()
        out = d.decompress(packed, want + 1)
    except (binascii.Error, ValueError, zlib.error) as e:
        ctx.warn(f"apj {what}: cannot decode ({e})")
        return None
    if len(out) != want or not d.eof or d.unconsumed_tail or d.unused_data:
        ctx.warn(f"apj {what}: inflated size {len(out)} does not match image_size {want}; nothing emitted")
        return None
    return out


class ApjPackage(Handler):
    name = fmt = "ardupilot-apj"
    magics: list = []
    zero_probe = True
    carvable = False
    priority = 30
    fuzz_seeds = (json.dumps({"board_id": 9, "magic": "APJFWv1", "image": base64.b64encode(zlib.compress(
        bytes(range(256)) * 8)).decode(), "image_size": 2048}, indent=4).encode(),)

    def probe(self, f, offset, size):
        _apj_load(f, offset, size)
        return self.match(offset, size)

    def extract(self, src, offset, length, ctx, match):
        with open(src, "rb") as f:
            size = f.seek(0, 2)
            obj = _apj_load(f, offset, size)
        ctx.meta.update({k: obj[k] for k in META_KEYS if isinstance(obj.get(k), (int, str)) and obj.get(k) != ""})
        main = _inflate(obj["image"], obj["image_size"], "image", ctx)
        ctx.check()
        if main is not None:
            ctx.add_file("image.bin", main)
            ctx.meta["image_check"] = "inflated length equals image_size"
        if obj.get("extf_image"):
            ext = _inflate(obj["extf_image"], obj.get("extf_image_size"), "extf_image", ctx)
            if ext is not None:
                ctx.add_file("extf_image.bin", ext)
        ctx.consumed = size


class AbinPackage(Handler):
    name = fmt = "ardupilot-abin"
    magics = [(0, b"git version: ")]
    carvable = False
    priority = 40
    fuzz_seeds = (b"git version: 1a2b3c4d\nMD5: " + hashlib.md5(b"\x00\x06\x00\x30" * 64).hexdigest().encode()
                  + b"\n--\n" + b"\x00\x06\x00\x30" * 64,)

    @staticmethod
    def _head(f, offset, size):
        m = ABIN_HEAD.match(read_at(f, offset, 256))
        if not m or offset + m.end() >= offset + size:
            raise NotThisFormat("no abin header or no payload")
        return m

    def probe(self, f, offset, size):
        self._head(f, offset, size - offset)
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, match):
        with open(src, "rb") as f:
            end = f.seek(0, 2)
            m = self._head(f, offset, end - offset)
            h, left = hashlib.md5(), end - offset - m.end()
            f.seek(offset + m.end())
            while left > 0:
                ctx.check()
                b = f.read(min(left, 1 << 20))
                if not b:
                    raise NotThisFormat("abin cut")
                h.update(b)
                left -= len(b)
        ctx.meta.update(git_version=m.group(1).decode("latin-1"), md5=m.group(2).decode().lower())
        if h.hexdigest() != m.group(2).decode().lower():
            ctx.meta["image_check"] = "mismatch"
            ctx.warn("abin: the payload MD5 does not match the header; nothing emitted")
            ctx.consumed = end - offset
            return
        ctx.meta["image_check"] = "md5 verified"
        with open(src, "rb") as f:
            f.seek(offset + m.end())
            ctx.add_file("image.bin", f, length=end - offset - m.end())
        ctx.consumed = end - offset


HANDLERS = [ApjPackage, AbinPackage]
