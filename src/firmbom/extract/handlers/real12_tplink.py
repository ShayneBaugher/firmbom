"""TP-Link firmware image with the version 1 / 2 header (``tplink-fw``).

Layout, from the public header definition ``struct fw_header`` and the ``inspect`` routine of ``mktplinkfw.c`` in
OpenWrt's firmware-utils (https://github.com/openwrt/firmware-utils; read for the layout, nothing copied). A 512-byte
big-endian header:

====== ===== =============================================================
offset size  field
====== ===== =============================================================
0      4     header version, ``0x01000000`` (v1) or ``0x02000000`` (v2)
4      24    vendor name (NUL padded)
28     36    firmware version string (NUL padded)
64     4     hardware id; 68: hardware revision; 72: region code
76     16    ``md5sum1``
92     4     unknown; 96: ``md5sum2`` (16 bytes); 112: unknown
116    4     kernel load address; 120: kernel entry point
124    4     total firmware length
128    8     kernel offset, kernel length
136    8     root file system offset, length
144    8     boot loader offset, length (both zero when absent)
152    360   version numbers, region strings, padding
====== ===== =============================================================

``md5sum1`` is the MD5 of the whole file with that field replaced by a fixed 16-byte salt (one salt when the image has no
boot loader part, another when it has). Both salts are published constants of the format. A member is emitted for the
kernel, root file system and boot loader ranges; the header MD5 is checked and the result recorded
(``header_md5``: ``verified``, ``mismatch`` or ``unset``); a mismatch is a warning, the ranges are still emitted because
they are bounds-checked slices, not decoded data.
"""

from __future__ import annotations

import hashlib
import struct

from ..base import Handler, NotThisFormat, Window, iter_chunks, read_at

HEADER = 512
VERSIONS = (0x01000000, 0x02000000)
SALT_NORMAL = bytes.fromhex("dcd73aa5c39598fbddf9e7f40eae4738")
SALT_BOOT = bytes.fromhex("8cef335bd5c5cefaa79c28dab2e90f42")
FIELDS = struct.Struct(">I24s36sIII16sI16sIIIIIIIIII")  # up to and including boot_len (152 bytes)


def _text(b: bytes) -> str:
    """A NUL padded printable field, or NotThisFormat."""
    s = b.split(b"\0", 1)[0]
    if any(not 0x20 <= c < 0x7F for c in s) or any(b[len(s):]):
        raise NotThisFormat("tplink: bad text field")
    return s.decode("ascii")


def _parse(head: bytes, size: int) -> dict:
    if len(head) < HEADER:
        raise NotThisFormat("tplink: short")
    v = FIELDS.unpack_from(head)
    (ver, vendor, fw_ver, hw_id, hw_rev, region, md5_1, _u2, md5_2, _u3, kernel_la, kernel_ep, fw_len, k_ofs, k_len,
     r_ofs, r_len, b_ofs, b_len) = v
    if ver not in VERSIONS:
        raise NotThisFormat("tplink: header version")
    vendor_s, version_s = _text(vendor), _text(fw_ver)
    if not vendor_s or fw_len < HEADER or fw_len > size or k_ofs != HEADER:
        raise NotThisFormat("tplink: lengths")
    parts = []
    for name, ofs, ln in (("kernel", k_ofs, k_len), ("rootfs", r_ofs, r_len), ("boot", b_ofs, b_len)):
        if ln == 0:
            if name == "boot" and ofs == 0:
                continue
            raise NotThisFormat("tplink: empty " + name)
        if ofs < HEADER or ofs + ln > fw_len:
            raise NotThisFormat("tplink: range outside the image")
        parts.append((name, ofs, ln))
    parts.sort(key=lambda p: p[1])
    for a, b in zip(parts, parts[1:]):
        if a[1] + a[2] > b[1]:
            raise NotThisFormat("tplink: ranges overlap")
    if len(parts) < 2:
        raise NotThisFormat("tplink: parts")
    return {"version": ver >> 24, "vendor": vendor_s, "fw_version": version_s, "hw_id": hw_id, "hw_rev": hw_rev,
            "region_code": region, "kernel_load_address": kernel_la, "kernel_entry": kernel_ep, "fw_length": fw_len,
            "md5sum1": md5_1, "md5sum2": md5_2, "has_boot": b_len > 0, "parts": parts}


def _seed() -> bytes:
    h = bytearray(HEADER)
    FIELDS.pack_into(h, 0, VERSIONS[0], b"Acme", b"r1", 1, 1, 0, bytes(16), 0, bytes(16), 0, 0, 0xC0000000,
                     HEADER + 192, HEADER, 64, HEADER + 64, 128, 0, 0)
    h[76:92] = SALT_NORMAL
    body = bytes(range(64)) + bytes(range(128))
    h[76:92] = hashlib.md5(bytes(h) + body).digest()
    return bytes(h) + body


class TplinkFirmware(Handler):
    name = fmt = "tplink-fw"
    magics: list = []
    zero_probe = True
    carvable = False
    priority = 35
    fuzz_seeds = (_seed(),)

    def probe(self, f, offset, size):
        if offset != 0 or size < HEADER + 64:
            raise NotThisFormat("tplink: position")
        _parse(read_at(f, 0, HEADER), size)
        return self.match(0, None)

    def extract(self, src, offset, length, ctx, match):
        with open(src, "rb") as f:
            size = f.seek(0, 2)
            info = _parse(read_at(f, 0, HEADER), size)
            md5 = info["md5sum1"]
            if any(md5):
                salt = SALT_BOOT if info["has_boot"] else SALT_NORMAL
                h = hashlib.md5(read_at(f, 0, 76) + salt + read_at(f, 92, HEADER - 92))
                f.seek(HEADER)
                for chunk in iter_chunks(f):
                    ctx.check()
                    h.update(chunk)
                check = "verified" if h.digest() == md5 else "mismatch"
            else:
                check = "unset"
            ctx.meta.update({k: info[k] for k in ("version", "vendor", "fw_version", "hw_id", "hw_rev", "region_code",
                                                  "kernel_load_address", "kernel_entry", "fw_length")})
            ctx.meta["header_md5"] = check
            if check == "mismatch":
                ctx.warn("tplink-fw: header MD5 does not match the file; ranges emitted as declared")
            for name, ofs, ln in info["parts"]:
                ctx.check()
                ctx.add_file(f"{name}.bin", Window(f, ofs, ln), length=ln)
        ctx.consumed = info["fw_length"]


HANDLERS = [TplinkFirmware]
