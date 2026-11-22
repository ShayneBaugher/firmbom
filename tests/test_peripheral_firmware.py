"""Wi-Fi/Bluetooth firmware blobs are identified, with versions, from their loader headers."""

from __future__ import annotations

import struct
from pathlib import Path

from firmbom.analyze.detectors.peripheral_firmware import (identify, parse_ath, parse_iwlwifi, parse_mediatek,
                                                            parse_realtek_bt)
from firmbom.scan import scan

from test_build_paths import _tar


def _ie(ie_id: int, body: bytes) -> bytes:
    return struct.pack("<II", ie_id, len(body)) + body + b"\x00" * (-len(body) % 4)


def ath10k(version: bytes = b"10.4-3.9.0.2-00131") -> bytes:
    return b"QCA-ATH10K\x00\x00" + _ie(0, version) + _ie(1, struct.pack("<I", 1_600_000_000)) + _ie(7, b"\x01" * 9)


def iwl(major=46, minor=0x2a0b0c0d, local=0, with_tlv=True) -> bytes:
    hdr = struct.pack("<II", 0, 0x0A4C5749) + b"release/core43::6f9f215c".ljust(64, b"\x00")
    hdr += struct.pack("<IIQ", (46 << 24) | (1 << 16) | (46 << 8) | 7, 0, 0)
    tlvs = struct.pack("<II", 1, 3) + b"abc\x00"
    if with_tlv:
        tlvs += struct.pack("<II", 36, 12) + struct.pack("<III", major, minor, local)
    return hdr + tlvs


def mtk_ram() -> bytes:
    trailer = bytes([0x61, 0x8a, 2, 1, 0, 0, 0]) + b"____010000" + b"20230508141412a" + b"\x00\x00\x00\x00"
    assert len(trailer) == 36
    return b"\xaa" * 1000 + trailer


def test_parsers():
    a = parse_ath(ath10k())
    assert a == {"family": "ath10k", "version": "10.4-3.9.0.2-00131", "build_time": "2020-09-13T12:26:40Z"}
    assert parse_ath(b"QCOM-ATH11K\x00" + _ie(0, struct.pack("<I", 1_600_000_000)))["build_time"].startswith("2020")
    assert parse_ath(b"not firmware") is None
    i = parse_iwlwifi(iwl())
    assert i["version"] == "46.2a0b0c0d.0" and i["build"] == "release/core43::6f9f215c" and i["api"] == "46"
    assert parse_iwlwifi(iwl(with_tlv=False))["version"] == "46.1.46.7"
    assert parse_iwlwifi(iwl(major=17, minor=3, local=1))["version"] == "17.3.1"
    assert parse_realtek_bt(b"Realtech" + struct.pack("<IH", 0x0DD6A1B2, 2) + b"\x00" * 32)["version"] == "0x0dd6a1b2"
    assert parse_realtek_bt(b"Realtech" + struct.pack("<IH", 1, 0)) is None
    m = parse_mediatek(mtk_ram(), "WIFI_RAM_CODE_MT7961_1.bin")
    assert (m["version"], m["build_date"]) == ("____010000", "20230508141412a")
    assert parse_mediatek(b"\xaa" * 2000, "WIFI_RAM_CODE_MT7961_1.bin") is None
    p = parse_mediatek(b"20230508141412a\x00MT79" + b"\x00" * 64, "WIFI_MT7961_patch_mcu_1_2_hdr.bin")
    assert p["build_date"] == "20230508141412a"
    assert identify(ath10k(), "lib/firmware/ath10k/QCA988X/hw2.0/firmware-5.bin")["target"] == "qca988x-hw2.0"
    assert identify(iwl(), "lib/firmware/iwlwifi-9000-pu-b0-jf-b0-46.ucode")["target"] == "9000-pu-b0-jf-b0"


def test_scan(tmp_path: Path):
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/lib/firmware/ath10k/QCA988X/hw2.0/firmware-5.bin": ath10k(),
               "/lib/firmware/iwlwifi-9000-pu-b0-jf-b0-46.ucode": iwl(),
               "/lib/firmware/mediatek/WIFI_RAM_CODE_MT7961_1.bin": mtk_ram(),
               "/lib/firmware/other.bin": b"\x00" * 100})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {(c.name, c.version, c.supplier) for c in r.components if c.type == "firmware"}
    assert ("ath10k-qca988x-hw2.0-firmware", "10.4-3.9.0.2-00131", "Qualcomm") in got, got
    assert ("iwlwifi-9000-pu-b0-jf-b0-firmware", "46.2a0b0c0d.0", "Intel Corporation") in got
    assert ("mediatek-wifi_ram_code_mt7961_1-firmware", "____010000", "MediaTek Inc.") in got
    a = next(c for c in r.components if c.name.startswith("ath10k"))
    assert a.files and a.files[0].endswith("firmware-5.bin") and a.properties["firmbom:firmware_build_time"]


def test_blob_owned_by_a_package_is_nested(tmp_path: Path):
    status = b"Package: ath10k-firmware-qca988x\nVersion: 2023-03-31-1\nStatus: install ok installed\n\n"
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/var/lib/opkg/status": status,
               "/usr/lib/opkg/info/ath10k-firmware-qca988x.list":
                   b"/lib/firmware/ath10k/QCA988X/hw2.0/firmware-5.bin\n",
               "/lib/firmware/ath10k/QCA988X/hw2.0/firmware-5.bin": ath10k(b"10.2.4-1.0-00047")})
    r = scan(img, tmp_path / "w", isolate=False)
    pkg = next(c for c in r.components if c.name == "ath10k-firmware-qca988x")
    assert pkg.version == "2023-03-31-1"
    blob = next(c for c in r.components if c.name == "ath10k-qca988x-hw2.0-firmware")
    assert blob.version == "10.2.4-1.0-00047"
    assert blob.properties["firmbom:firmware_family"] == "ath10k" and "firmbom:nested_if_owned" not in blob.properties
    assert blob.supplier == "Qualcomm"


def test_candela_ct_firmware(tmp_path: Path):
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/lib/firmware/ath10k/QCA988X/hw2.0/firmware-2.bin": ath10k(b"10.1-ct-8x-__fW-022-ecad3248")})
    r = scan(img, tmp_path / "w", isolate=False)
    c = next(c for c in r.components if c.name.startswith("ath10k"))
    assert c.supplier == "Candela Technologies" and c.properties["firmbom:firmware_based_on"] == "Qualcomm"

def css(sw=(70, 1, 1), date=0x20230512) -> bytes:
    h = struct.pack("<6I", 6, 0xA1, 0x10000, 0, 0x8086, date) + struct.pack("<5I", 0x1000, 64, 64, 1, 0x123456)
    h += b"gfxbuild" + b"ci-1234\x00\x00\x00\x00\x00" + struct.pack("<I", (sw[0] << 16) | (sw[1] << 8) | sw[2])
    return h + bytes(512)


def test_intel_css():
    i = identify(css(), "lib/firmware/i915/tgl_guc_70.1.1.bin")
    assert (i["family"], i["version"], i["build_date"], i["target"]) == ("intel-guc", "70.1.1", "2023-05-12", "tgl_guc")
    assert identify(css(), "lib/firmware/i915/adlp_huc.bin")["family"] == "intel-huc"
    bad = bytearray(css())
    bad[16:20] = struct.pack("<I", 0x1022)  # not Intel
    assert identify(bytes(bad), "lib/firmware/i915/tgl_guc_70.bin") is None