"""Driver firmware in /lib/firmware: supplier from the linux-firmware layout, Broadcom/Cypress versions."""

from __future__ import annotations

from pathlib import Path

from firmbom.compose.compose import firmware_vendor
from firmbom.scan import scan

from test_build_paths import _tar


def test_firmware_vendor_table():
    assert firmware_vendor("brcm")[0].startswith("Broadcom")
    assert firmware_vendor("iwlwifi-8265-36")[0] == "Intel Corporation"
    assert firmware_vendor("rtl_bt")[0] == "Realtek Semiconductor"
    assert firmware_vendor("armada") is None


def test_brcm_firmware_versions(tmp_path: Path):
    blob = (b"\0" * 5000 + b"43455c0-roml/7_45_96_s1 xvega Version: 7.45.241 (1a2f2fa CY) CRC: 3dbb3e09 "
            b"Date: Tue 2021-03-02 FWID 01-703fd60\0" + b"\x11" * 5000)
    img = tmp_path / "fw.tar"
    _tar(img, {
        "/etc/os-release": b"ID=buildroot\n",
        "/lib/firmware/brcm/brcmfmac43455-sdio.bin": blob,
        "/lib/firmware/brcm/brcmfmac43455-sdio.clm_blob": b"CLM DATA" + b"\x22" * 5000,
    })
    c = next(c for c in scan(img, tmp_path / "w", isolate=False).components if c.name == "brcm")
    assert c.type == "firmware" and c.supplier.startswith("Broadcom")
    assert c.origin == "proprietary"
    assert c.version == "7.45.241"
    assert c.properties["firmbom:firmware_versions"] == "brcmfmac43455-sdio.bin 7.45.241"
