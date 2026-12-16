"""Broadcom BCM63xx image tag (handlers/soc3_broadcom.py): files written by OpenWrt's ``imagetag`` tool."""

from __future__ import annotations

import random
import struct
import zlib

import pytest

from firmbom.extract.base import NotThisFormat
from firmbom.extract.handlers.soc3_broadcom import Bcm63xxTag, layout, parse_tag
from test_soc3_util import FIX, scan


def _rnd(seed: int, n: int) -> bytes:
    r = random.Random(seed)
    return bytes(r.randrange(256) for _ in range(n))


ROOT = _rnd(11, 12284)  # after the 4-byte "hsqs"; see README
KERNEL = _rnd(12, 8192)
CFE = _rnd(13, 4096)


def _ok(info):
    return all(info[f"bcm63xx_{k}"] == "verified" for k in ("header_crc", "image_crc", "kernel_crc", "rootfs_crc"))


def test_kernel_first_image(tmp_path):
    data = (FIX / "tag_kernel_first.bin").read_bytes()
    _t, info, out, warns = scan(tmp_path, data)
    assert _ok(info) and not warns
    assert (info["bcm63xx_chip"], info["bcm63xx_board"], info["bcm63xx_version"]) == ("6358", "96358VW", "6")
    assert out["tag.bin"][0] == data[:256]
    assert out["kernel.bin"][0][12:] == KERNEL  # the tool prepends a 12-byte load/entry header
    assert out["rootfs.bin"][0].startswith(b"hsqs" + ROOT[:20])
    assert len(out["kernel.bin"][0]) == info["bcm63xx_kernel_length"] == 8204


def test_root_first_image(tmp_path):
    data = (FIX / "tag_root_first.bin").read_bytes()
    _t, info, out, warns = scan(tmp_path, data)
    assert _ok(info) and not warns
    assert out["rootfs.bin"][0].startswith(b"hsqs") and len(out["rootfs.bin"][0]) == 65536
    assert KERNEL in out["kernel.bin"][0]


def test_image_with_cfe(tmp_path):
    _t, info, out, warns = scan(tmp_path, (FIX / "tag_cfe.bin").read_bytes())
    assert _ok(info) and not warns and out["cfe.bin"][0] == CFE
    assert info["bcm63xx_cfe_length"] == 4096


def test_damage_is_reported_and_parts_are_kept(tmp_path):
    data = bytearray((FIX / "tag_kernel_first.bin").read_bytes())
    data[256 + 100] ^= 1  # inside the kernel
    _t, info, out, warns = scan(tmp_path, bytes(data))
    assert info["bcm63xx_kernel_crc"] == "mismatch" and info["bcm63xx_image_crc"] == "mismatch"
    assert "kernel.bin" in out and any("kernel crc" in w for w in warns)


def test_truncated_image(tmp_path):
    data = (FIX / "tag_kernel_first.bin").read_bytes()[:20000]
    _t, info, out, warns = scan(tmp_path, data)
    assert info["bcm63xx_image_crc"].startswith("not checked") and any("truncated" in w for w in warns)
    assert "tag.bin" in out and "rootfs.bin" not in out


def test_bad_header_crc_and_fields_do_not_match(tmp_path):
    tag = bytearray((FIX / "tag_kernel_first.bin").read_bytes()[:256])
    for pos in (5, 70, 100):  # signature, total length digits, address digits
        bad = bytearray(tag)
        bad[pos] ^= 0x01
        with pytest.raises(NotThisFormat):
            parse_tag(bytes(bad))
    # a tag whose digits are not terminated is rejected even when its CRC is re-computed
    bad = bytearray(tag)
    bad[71] = ord("7")
    bad[236:240] = struct.pack(">I", ~zlib.crc32(bytes(bad[:236])) & 0xFFFFFFFF)
    with pytest.raises(NotThisFormat):
        parse_tag(bytes(bad))
    p = tmp_path / "x.bin"
    p.write_bytes(bytes(tag))  # a bare tag has nothing behind it
    with open(p, "rb") as f:
        assert Bcm63xxTag().probe(f, 0, 256) is None


def test_random_blob_does_not_match(tmp_path):
    blob = random.Random(5).randbytes(4096)
    p = tmp_path / "r.bin"
    p.write_bytes(blob)
    with open(p, "rb") as f:
        assert Bcm63xxTag().probe(f, 0, len(blob)) is None


def test_layout_rules():
    tag = {"cfe_length": 0, "root_length": 10, "kernel_length": 4, "kernel_address": 5, "image_start": 5}
    assert layout(tag) == [("kernel", 0, 4), ("rootfs", 4, 10)]
    tag["kernel_address"] = 99
    assert layout(tag) == [("rootfs", 0, 10), ("kernel", 10, 4)]
