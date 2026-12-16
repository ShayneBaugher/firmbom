"""Renesas R-Car SA0 / SA6 tables (handlers/soc3_renesas.py), built with the TF-A rcar_layout_create recipe."""

from __future__ import annotations

import random

import pytest

from firmbom.extract.base import NotThisFormat
from firmbom.extract.handlers.soc3_renesas import RcarSa0, RcarSa6, parse_sa0, parse_sa6
from test_soc3_util import FIX, scan


def test_sa0_normal_size(tmp_path):
    data = (FIX / "bootparam_sa0_size1.bin").read_bytes()
    _t, info, out, warns = scan(tmp_path, data)
    assert info["rcar_sa0_bl2_address"] == "0xe6304000" and info["rcar_sa0_bl2_size"] == 170 * 1024
    assert out["bootparam_sa0.bin"][0] == data and not warns


def test_sa0_small_size(tmp_path):
    _t, info, out, _w = scan(tmp_path, (FIX / "bootparam_sa0_size0.bin").read_bytes())
    assert info["rcar_sa0_bl2_size"] == 80 * 1024


@pytest.mark.parametrize("name,emmc", [("cert_header_sa6_type0.bin", False), ("cert_header_sa6_type1.bin", True)])
def test_sa6_hyperflash_and_emmc(tmp_path, name, emmc):
    data = (FIX / name).read_bytes()
    _t, info, out, warns = scan(tmp_path, data)
    assert info["rcar_sa6_content_certs"] == 1
    assert "0x44000000 (0xf800 bytes)" in info["rcar_sa6_bl31"]
    assert ("flash 0x40000 partition 1" if emmc else "flash 0x1c0000 partition 0") in info["rcar_sa6_bl31"]
    assert out["cert_header_sa6.bin"][0] == data and not warns


def test_changed_field_or_stray_byte_is_rejected():
    sa0 = bytearray((FIX / "bootparam_sa0_size1.bin").read_bytes())
    sa0[0x1D4] ^= 4  # the two copies of the address differ
    with pytest.raises(NotThisFormat):
        parse_sa0(bytes(sa0))
    sa6 = bytearray((FIX / "cert_header_sa6_type0.bin").read_bytes())
    sa6[0x300] = 1  # data outside the table's fields
    with pytest.raises(NotThisFormat):
        parse_sa6(bytes(sa6))


def test_truncated_and_random_do_not_match(tmp_path):
    data = (FIX / "cert_header_sa6_type0.bin").read_bytes()
    rnd = random.Random(3).randbytes(0x5000)
    for blob in (data[:-1], rnd, b"\x00\x01\x00\x00" + rnd, b"\x01" + b"\x00" * 7 + rnd):
        p = tmp_path / "x.bin"
        p.write_bytes(blob)
        with open(p, "rb") as f:
            assert RcarSa0().probe(f, 0, len(blob)) is None and RcarSa6().probe(f, 0, len(blob)) is None
