"""Realtek firmware containers with public layouts: ``rtlwifi`` WLAN firmware and Bluetooth ``epatch`` firmware.

Sources: the Linux kernel, GPL-2.0 (layouts only): ``drivers/net/wireless/realtek/rtlwifi/wifi.h`` (``struct
rtlwifi_firmware_header``) and ``drivers/bluetooth/btrtl.c`` (``struct rtl_epatch_header`` / ``rtl_epatch_header_v2``,
the extension signature ``51 04 fd 77``).

* **rtlwifi firmware** (RTL8188/8192/8723/8812/8821 families, 32-byte header, little endian): u16 signature, category,
  function, u16 version, subversion, reserved byte, BCD month, date, hour, minute, u16 ``ramcodesize``, u16 (zero or a small
  flag, not interpreted), u32 SVN index, three reserved words. The image is the header plus ``ramcodesize`` bytes of 8051 / MIPS RAM code; the
  probe wants that length to equal the file size, the BCD fields to be valid and the reserved bytes to be zero.
* **Bluetooth patch v1** (``Realtech``): u32 firmware version, u16 patch count, then per patch a u16 chip id, a u16 length and
  a u32 offset (three parallel arrays); every patch must lie inside the file and the file ends with the four extension
  signature bytes behind the optional extension section.
* **Bluetooth patch v2** (``RTBTCore``): u32 date, u32 firmware version, u32 section count, then ``{u32 opcode, u32 length,
  data}`` sections; they must fit and leave the extension signature at the end.

Verified on the real files of Debian ``firmware-realtek`` 20250410-2: 34 ``rtlwifi/*`` and 5 ``rtw88/*`` WLAN files (the
older ``rtw88`` files use the same header) and 23 ``rtl_bt/*`` patch files open; the ones that do not (RTL8192SE, RTL8712,
RTL8822BE and later headers, headerless Bluetooth blobs) are listed in ``docs/lanes/soc3.md``. The firmware code itself (8051, MIPS, the
proprietary Bluetooth controller core) is not decoded. Newer WLAN firmware (``rtw88`` 8822, ``rtw89``) uses other headers and is not read.
"""

from __future__ import annotations

import struct

from ..base import Handler, NotThisFormat, read_at

WIFI_HDR = 32
EXT_SIG = bytes.fromhex("5104fd77")
MAX_PATCHES = 64
MAX_FILE = 16 << 20


def _bcd(b: int, lo: int, hi: int) -> int:
    v = (b >> 4) * 10 + (b & 15)
    if b >> 4 > 9 or b & 15 > 9 or not lo <= v <= hi:
        raise NotThisFormat("bcd")
    return v


def parse_wifi(h: bytes, size: int) -> dict:
    if len(h) < WIFI_HDR or size < WIFI_HDR + 1024:
        raise NotThisFormat("short")
    sig, cat, func, ver, sub, rsvd1, month, date, hour, minute, ram, _flag, svn = struct.unpack_from("<HBBHBBBBBBHHI", h, 0)
    if rsvd1 or any(h[20:32]) or WIFI_HDR + ram != size or sig in (0, 0xFFFF):
        raise NotThisFormat("fields")
    return {"signature": sig, "category": cat, "function": func, "version": ver, "subversion": sub, "svn": svn,
            "date": f"{_bcd(month, 1, 12):02d}-{_bcd(date, 1, 31):02d} {_bcd(hour, 0, 23):02d}:{_bcd(minute, 0, 59):02d}",
            "ramcode_size": ram}


class RtlwifiFirmware(Handler):
    name = "soc3-rtlwifi-fw"
    fmt = "realtek-wlan-firmware"
    carvable = False
    priority = 20
    magics = []
    zero_probe = True  # no magic: the length equation, the zero fields and the BCD date are the identification

    def probe(self, f, offset, size):
        if offset != 0 or size > MAX_FILE:
            return None
        try:
            info = parse_wifi(read_at(f, 0, WIFI_HDR), size)
        except NotThisFormat:
            return None
        return self.match(0, size, signature=hex(info["signature"]))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            size = f.seek(0, 2)
            info = parse_wifi(read_at(f, 0, WIFI_HDR), size)
            ctx.meta.update({"rtlwifi_signature": f"{info['signature']:#06x}", "rtlwifi_version": info["version"],
                             "rtlwifi_subversion": info["subversion"], "rtlwifi_build_date": info["date"],
                             "rtlwifi_svn_index": info["svn"], "rtlwifi_category": info["category"],
                             "rtlwifi_function": info["function"], "rtlwifi_ramcode_size": info["ramcode_size"]})
            ctx.add_file("header.bin", read_at(f, 0, WIFI_HDR))
            f.seek(WIFI_HDR)
            ctx.add_file("ramcode.bin", f, length=info["ramcode_size"])
        ctx.consumed = size


def _bt_v1(d: bytes) -> dict:
    fw, n = struct.unpack_from("<IH", d, 8)
    if not 1 <= n <= MAX_PATCHES or 14 + 8 * n > len(d):
        raise NotThisFormat("patch count")
    ids = struct.unpack_from(f"<{n}H", d, 14)
    lens = struct.unpack_from(f"<{n}H", d, 14 + 2 * n)
    offs = struct.unpack_from(f"<{n}I", d, 14 + 4 * n)
    body_start, body_end = 14 + 8 * n, len(d) - 4
    parts = []
    for i in range(n):
        if not lens[i] or offs[i] < body_start or offs[i] + lens[i] > body_end:
            raise NotThisFormat("patch bounds")
        parts.append((f"patch_{i}_chip{ids[i]}.bin", offs[i], lens[i]))
    return {"version": 1, "fw_version": fw, "parts": parts, "ext_start": max(o + ln for _n, o, ln in parts),
            "header_size": body_start}


def _bt_v2(d: bytes) -> dict:
    date, fw, n = struct.unpack_from("<III", d, 8)
    if not 1 <= n <= MAX_PATCHES or len(d) < 24:
        raise NotThisFormat("section count")
    pos, parts = 20, []
    for i in range(n):
        if pos + 8 > len(d) - 4:
            raise NotThisFormat("section header")
        op, ln = struct.unpack_from("<II", d, pos)
        if pos + 8 + ln > len(d) - 4:
            raise NotThisFormat("section bounds")
        parts.append((f"section_{i}_op{op}.bin", pos + 8, ln))
        pos += 8 + ln
    return {"version": 2, "fw_version": fw, "date": date, "parts": parts, "ext_start": pos, "header_size": 20}


def parse_bt(d: bytes) -> dict:
    if len(d) < 24 or len(d) > MAX_FILE or d[-4:] != EXT_SIG:
        raise NotThisFormat("signature")
    if d[:8] == b"Realtech":
        return _bt_v1(d)
    if d[:8] == b"RTBTCore":
        return _bt_v2(d)
    raise NotThisFormat("magic")


class RealtekBtPatch(Handler):
    name = "soc3-realtek-bt-patch"
    fmt = "realtek-bluetooth-epatch"
    magics = [(0, b"Realtech"), (0, b"RTBTCore")]
    carvable = False
    priority = 40

    def probe(self, f, offset, size):
        if offset != 0 or size > MAX_FILE:
            return None
        try:
            info = parse_bt(read_at(f, 0, size))
        except NotThisFormat:
            return None
        return self.match(0, size, epatch=info["version"], parts=len(info["parts"]))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            d = read_at(f, 0, f.seek(0, 2))
        info = parse_bt(d)
        ctx.meta.update({"rtl_bt_epatch_version": info["version"], "rtl_bt_firmware_version": f"{info['fw_version']:#010x}",
                         "rtl_bt_parts": len(info["parts"])})
        ctx.add_file("header.bin", d[:info["header_size"]])
        for name, off, ln in info["parts"]:
            ctx.check()
            ctx.add_file(name, d[off:off + ln])
        ctx.add_file("extension.bin", d[info["ext_start"]:])  # extension sections and the closing signature
        ctx.consumed = len(d)


HANDLERS = [RtlwifiFirmware, RealtekBtPatch]
