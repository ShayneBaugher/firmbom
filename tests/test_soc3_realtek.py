"""Realtek rtlwifi WLAN and Bluetooth epatch firmware (handlers/soc3_realtek.py): real files of Debian firmware-realtek."""

from __future__ import annotations

import random
import struct

import pytest

from firmbom.extract.base import NotThisFormat
from firmbom.extract.handlers.soc3_realtek import EXT_SIG, RealtekBtPatch, RtlwifiFirmware, parse_bt, parse_wifi
from test_soc3_util import FIX, scan


@pytest.mark.parametrize("name,sig,date,ram", [("rtl8188eufw.bin", "0x88e1", "05-05 14:27", 15230),
                                               ("rtl8723befw.bin", "0x5301", "08-27 21:06", 30714),
                                               ("rtl8192cufw_A.bin", "0x88c1", "12-05 17:11", 16094)])
def test_wlan_firmware(tmp_path, name, sig, date, ram):
    data = (FIX / name).read_bytes()
    _t, info, out, warns = scan(tmp_path, data, name)
    assert (info["rtlwifi_signature"], info["rtlwifi_build_date"], info["rtlwifi_ramcode_size"]) == (sig, date, ram)
    assert out["header.bin"][0] == data[:32] and out["ramcode.bin"][0] == data[32:] and not warns


def test_bt_patch_v1(tmp_path):
    data = (FIX / "rtl8723b_fw.bin").read_bytes()
    _t, info, out, warns = scan(tmp_path, data, "rtl8723b_fw.bin")
    assert info["rtl_bt_epatch_version"] == 1 and info["rtl_bt_firmware_version"] == "0x0e2f9f73" and not warns
    assert out["patch_0_chip1.bin"][0] == data[0x30:0x30 + 22368] and out["patch_1_chip2.bin"][0] == data[0x5800:0x5800 + 22496]
    assert out["extension.bin"][0] == data[0x5800 + 22496:] and out["extension.bin"][0].endswith(EXT_SIG)


def test_bt_patch_v1_second_file_and_v2(tmp_path):
    data = (FIX / "rtl8723cs_xx_fw.bin").read_bytes()
    _t, info, out, _w = scan(tmp_path / "a", data, "a.bin")
    assert info["rtl_bt_parts"] == 2 and out["patch_0_chip1.bin"][0] == data[0x30:0x30 + 5420]
    data = (FIX / "rtl8851bu_fw.bin").read_bytes()
    _t, info, out, warns = scan(tmp_path / "b", data, "b.bin")
    assert info["rtl_bt_epatch_version"] == 2 and info["rtl_bt_parts"] == 2 and not warns
    assert out["section_0_op1.bin"][0] == data[28:28 + 49713] and out["section_1_op8.bin"][0] == b""


def test_damaged_files_do_not_match():
    wifi = bytearray((FIX / "rtl8188eufw.bin").read_bytes())
    parse_wifi(bytes(wifi[:32]), len(wifi))
    with pytest.raises(NotThisFormat):  # the file is longer than the header says
        parse_wifi(bytes(wifi[:32]), len(wifi) + 1)
    bad = bytearray(wifi[:32])
    bad[8] = 0x13  # month 13
    with pytest.raises(NotThisFormat):
        parse_wifi(bytes(bad), len(wifi))
    bt = (FIX / "rtl8723b_fw.bin").read_bytes()
    for blob in (bt[:-1], bt[:-4] + b"\0\0\0\0", bt[:14 + 8] + bt[14 + 8:-4] + EXT_SIG):
        if blob == bt[:14 + 8] + bt[14 + 8:-4] + EXT_SIG:
            blob = bytearray(blob)
            struct.pack_into("<I", blob, 14 + 4 * 2 + 4, 0x7FFFFFFF)  # a patch offset far outside the file
            blob = bytes(blob)
        with pytest.raises(NotThisFormat):
            parse_bt(blob)


def test_random_data_does_not_match(tmp_path):
    rnd = random.Random(8).randbytes(20000)
    p = tmp_path / "r.bin"
    p.write_bytes(rnd)
    with open(p, "rb") as f:
        assert RtlwifiFirmware().probe(f, 0, len(rnd)) is None and RealtekBtPatch().probe(f, 0, len(rnd)) is None