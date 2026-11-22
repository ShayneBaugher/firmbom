"""SoC boot-ROM headers and their secure-boot facts."""

from __future__ import annotations

import struct
from pathlib import Path

from firmbom.analyze.detectors.soc_boot import _RK_RC4_KEY, _rc4, find_boot_headers
from firmbom.scan import scan


def _ivt(csf: bool) -> bytes:
    self_ = 0x877FF400
    ivt = b"\xd1\x00\x20\x41" + struct.pack("<7I", 0x87800000, 0, 0, self_ + 0x20, self_,
                                            self_ + 0x2000 if csf else 0, 0)
    boot_data = struct.pack("<3I", self_ - 0x400, 0x60000, 0)
    img = bytearray(ivt + boot_data + b"\0" * (0x3000 - 44))
    if csf:
        img[0x2000:0x2004] = b"\xd4\x00\x50\x43"
    return bytes(img)


def _zynq(key: int) -> bytes:
    h = bytearray(0x100)
    words = [0xAA995566, 0x584C4E58, key, 0x01010000, 0x1700, 0x10000, 0, 0, 0x10000, 1]
    struct.pack_into("<10I", h, 0x20, *words)
    struct.pack_into("<I", h, 0x48, ~sum(words) & 0xFFFFFFFF)
    return bytes(h)


def _stm32(option: int) -> bytes:
    h = bytearray(0x100)
    h[:4] = b"STM2"
    h[4:0x44] = b"\x5a" * 64
    struct.pack_into("<IIIIIIIII", h, 0x48, 0x00010000, 0x20000, 0x2FFC2400, 0, 0x2FFC2400, 0, 3, option, 1)
    return bytes(h)


def _ahab(signed: bool) -> bytes:
    n = 1
    sig_off = 16 + 128 * n
    h = bytearray(0x400)
    h[0:4] = bytes([0x00]) + struct.pack("<H", sig_off + 16) + bytes([0x87])
    struct.pack_into("<IHBBH", h, 4, 0, 5, 0, n, sig_off if signed else 0)
    if signed:
        h[sig_off:sig_off + 4] = b"\x00\x10\x00\x90"
    return bytes(h)


def test_header_parsers():
    (off, info), = find_boot_headers(_ivt(csf=True))
    assert off == 0 and info["format"] == "nxp-imx-ivt" and info["signed"] == "true"
    assert find_boot_headers(_ivt(csf=False))[0][1]["signed"] == "false"
    assert find_boot_headers(b"\0" * 0x400 + _ivt(csf=True))[0][0] == 0x400  # SD/eMMC boot offset
    z = find_boot_headers(_zynq(0xA5C3C5A3))[0][1]
    assert z["format"] == "xilinx-boot-image" and z["encrypted"] == "true" and z["key_source"] == "eFuse"
    bad = bytearray(_zynq(0))
    bad[0x48] ^= 1  # checksum must hold
    assert find_boot_headers(bytes(bad)) == []
    assert find_boot_headers(_stm32(0))[0][1]["signed"] == "true"
    assert find_boot_headers(_stm32(1))[0][1]["signed"] == "false"
    a = find_boot_headers(_ahab(True))[0][1]
    assert a["format"] == "nxp-ahab-container" and a["signed"] == "true" and a["sw_version"] == "5"
    assert find_boot_headers(_ahab(False))[0][1]["signed"] == "false"
    egon = b"\x00\x00\x00\xea" + b"eGON.BT0" + struct.pack("<II", 0x12345678, 0x6000) + b"\0" * 0x6000
    assert find_boot_headers(egon)[0][1]["format"] == "allwinner-egon"
    assert find_boot_headers(b"\xd1\x00\x20\x41" + b"\0" * 64) == []  # zero pointers: not an IVT
    legacy = _rc4(_RK_RC4_KEY, struct.pack("<I", 0x0FF0AA55) + b"\0" * 508)
    r = find_boot_headers(b"\0" * 0x8000 + legacy)[0]  # sector 64 of an SD/eMMC image
    assert r[0] == 0x8000 and r[1]["format"] == "rockchip-idb"
    rkns = b"RKNS" + struct.pack("<II", (2 << 16) | 0x80, 1) + b"\0" * 500
    assert find_boot_headers(rkns)[0][1]["hash"] == "SHA-256"
    cert = b"\x30\x82\x03\x00" + b"\0" * 40 + bytes.fromhex("06092b0601040182260101") + b"\0" * 64
    assert find_boot_headers(cert)[0][1]["format"] == "ti-k3-x509"
    assert find_boot_headers(b"\x30\x82\x03\x00" + b"\0" * 200) == []  # any other DER certificate


def test_signed_imx_boot_image_component(tmp_path: Path):
    p = tmp_path / "flash.bin"
    p.write_bytes(_ivt(csf=True))
    c = next(c for c in scan(p, tmp_path / "w", isolate=False).components if c.name == "imx-boot-image")
    assert c.properties["firmbom:secure_boot"].startswith("NXP HAB")
    assert c.properties["firmbom:boot_signed"] == "true"
