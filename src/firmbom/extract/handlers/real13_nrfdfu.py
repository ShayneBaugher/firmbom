"""Nordic legacy DFU packages (``.zip`` made by ``nrfutil pkg generate`` / ``adafruit-nrfutil dfu genpkg``).

The package is an ordinary zip with a ``manifest.json`` and, for each image (``application``, ``bootloader``,
``softdevice``, ``softdevice_bootloader``), a firmware ``.bin`` and an *init packet* ``.dat``. The init packet is 10 + 2n
bytes, little endian (``dfu_init_packet.py`` of https://github.com/adafruit/Adafruit_nRF52_nrfutil and the Nordic
nRF5 SDK "DFU" documentation, read for the layout): device type (u16), device revision (u16), application version
(u32), the number of SoftDevice ids n (u16), the n ids (u16 each) and, last, the CRC-16 (CRC-CCITT, polynomial
0x1021, initial value 0xFFFF, no reflection) of the ``.bin``. The CRC belongs to the sibling firmware file, which a
reader of the ``.dat`` alone cannot see; this handler is the zip with both in view: it opens the archive exactly as
``zip`` does and then joins every ``.dat`` to its ``.bin`` named by the manifest.

* the CRC agrees: the ``.dat`` member carries ``meta["named_leaf"]`` (format ``nordic-dfu-init``) with the facts, and the
  ``.bin`` member carries ``meta["nordic_dfu"]`` naming its init packet;
* the CRC disagrees or the packet is not of this layout: a warning, and the facts are given with ``crc16_verified``
  false.

The newer "secure DFU" packages (protobuf init packets signed with a key, SDK 12 and later) have no ``init_packet_data``
in the manifest and stay plain zips here.
"""

from __future__ import annotations

import binascii
import json
import struct
import zipfile
import zlib

from ..base import ExtractContext, Match, NotThisFormat, read_at
from .archives import Zip, _open_zip, _zip_name

IMAGE_KEYS = ("application", "bootloader", "softdevice", "softdevice_bootloader")
MAX_MANIFEST = 1 << 16
MAX_PACKAGE = 256 << 20
MAX_INIT = 256


def init_packet(raw: bytes) -> dict | None:
    """The facts of a legacy init packet, or None when the bytes are not of this layout."""
    if not 12 <= len(raw) <= MAX_INIT or len(raw) % 2:
        return None
    device_type, revision, version, count = struct.unpack_from("<HHIH", raw)
    if len(raw) != 10 + 2 * count + 2:
        return None
    softdevices = list(struct.unpack_from(f"<{count}H", raw, 10))
    return {"device_type": device_type, "device_revision": revision, "application_version": version,
            "softdevice_req": softdevices, "crc16": struct.unpack_from("<H", raw, len(raw) - 2)[0]}


def _images(zf: zipfile.ZipFile) -> list[tuple[str, str, str, dict]] | None:
    """(image kind, bin name, dat name, init_packet_data) for each image of the manifest, or None when the archive has
    no legacy manifest."""
    names = {_zip_name(zi): zi for zi in zf.infolist() if not zi.is_dir()}
    zi = names.get("manifest.json")
    if zi is None or zi.file_size > MAX_MANIFEST or zi.flag_bits & 1:
        return None
    try:
        manifest = json.loads(zf.read(zi).decode("utf-8"))["manifest"]
    except (ValueError, KeyError, OSError, zipfile.BadZipFile, UnicodeError, TypeError, RuntimeError, NotImplementedError, EOFError,
            zlib.error):
        return None
    if not isinstance(manifest, dict):
        return None
    found = []
    for kind in IMAGE_KEYS:
        entry = manifest.get(kind)
        if not isinstance(entry, dict):
            continue
        b, d, init = entry.get("bin_file"), entry.get("dat_file"), entry.get("init_packet_data")
        if isinstance(b, str) and isinstance(d, str) and isinstance(init, dict) and b in names and d in names:
            found.append((kind, b, d, init))
    return found or None


class NordicDfuZip(Zip):
    name = "nordic-dfu"
    fmt = "zip"
    priority = 61  # a zip that is a legacy DFU package; any other zip is left to ``zip``
    carvable = False

    def probe(self, f, offset, size):
        if offset != 0 or not 64 <= size <= MAX_PACKAGE or read_at(f, 0, 4) != b"PK\x03\x04":
            return None
        try:
            zf = _open_zip(f, 0, size)
            if _images(zf) is None:
                return None
        except (NotThisFormat, zipfile.BadZipFile, OSError, ValueError, NotImplementedError):
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        super().extract(src, offset, length, ctx, m)
        with open(src, "rb") as f:
            zf = _open_zip(f, offset, length)
            images = _images(zf) or []
            infos = {_zip_name(zi): zi for zi in zf.infolist() if not zi.is_dir()}
            joined = []
            for kind, bin_name, dat_name, init in images:
                ctx.check()
                dat_zi = infos[dat_name]
                if dat_zi.file_size > MAX_INIT or dat_name not in ctx.entries or bin_name not in ctx.entries:
                    continue
                try:
                    facts = init_packet(zf.read(dat_zi))
                    crc, left = 0xFFFF, infos[bin_name].file_size
                    with zf.open(infos[bin_name]) as member:
                        while left > 0:
                            ctx.check()
                            chunk = member.read(min(left, 1 << 20))
                            if not chunk:
                                break
                            crc = binascii.crc_hqx(chunk, crc)
                            left -= len(chunk)
                except (zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError, OSError, ValueError, zlib.error) as e:
                    ctx.warn(f"{dat_name}: the package members could not be read again ({type(e).__name__})")
                    continue
                if facts is None:
                    ctx.warn(f"{dat_name}: not a legacy DFU init packet")
                    continue
                ok = left == 0 and crc == facts["crc16"]
                if not ok:
                    ctx.warn(f"{dat_name}: CRC-16 {facts['crc16']:#06x} does not match {bin_name} ({crc:#06x})")
                if init.get("firmware_crc16") not in (None, facts["crc16"]):
                    ctx.warn(f"{dat_name}: manifest firmware_crc16 differs from the init packet")
                facts = {**facts, "image": kind, "crc16_of": bin_name, "crc16_verified": ok}
                ctx.entries[dat_name].meta["named_leaf"] = {"handler": self.name, "format": "nordic-dfu-init", **facts}
                ctx.entries[bin_name].meta["nordic_dfu"] = {"image": kind, "init_packet": dat_name,
                                                            "crc16_verified": ok}
                joined.append({"image": kind, "bin": bin_name, "dat": dat_name, "crc16_verified": ok})
            if joined:
                ctx.meta["nordic_dfu"] = joined


HANDLERS = [NordicDfuZip]
