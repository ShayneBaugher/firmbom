"""Rockchip ID blocks and boot loader files (handlers/soc_rockchip.py): Debian's own ``idbloader.img``, a published USB
loader, and files written by U-Boot's mkimage (rksd, rkspi, RK3568 "RKNS")."""

from __future__ import annotations

import hashlib
import io
import random
import struct
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.soc_rockchip import RockchipBoot, RockchipIdBlock, RockchipRkns
from firmbom.extract.handlers.soc_util import crc32_msb, rc4, rc4_blocks

FIX = Path(__file__).parent / "fixtures" / "soc" / "rockchip"
KEY = bytes([124, 78, 3, 4, 85, 5, 9, 7, 45, 44, 123, 56, 23, 13, 23, 17])
# sha256 of the inputs after their first four bytes (the chip tag overwrites them): see fixtures/soc/README.md
TPL_FIREFLY = "b3393409b589864e2f6ad86574007234b87e44bac2c1e52a03867909fde51802"  # u-boot-tpl.bin of the package
# (the package's u-boot-spl.bin, 108,208 bytes, has sha256-without-first-four-bytes 007d767e...b003a8; the whole idbloader.img
# was compared with it offline, see the README)
TPL = "2f3bc4d9ca3f762385066303b9b7b8da8335d84dace00f8bdf20bf364e9b4e71"  # tpl.bin given to mkimage
SPL = "c3c1a31954ba52fef2ef50c2241da2bc683fcbef2b35b42ba741785790897f2a"


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def scan(tmp_path: Path, data: bytes, name: str = "boot.img"):
    img = tmp_path / name
    img.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(img)
    prefix = img.name + "/"
    out = {}
    for n in tree.nodes:
        if n.parent is None or not n.path.startswith(prefix):
            continue
        out[n.path[len(prefix):]] = (tree.blob_path(n).read_bytes() if n.kind == "file" else None, n.meta)
    info = next(n for n in tree.nodes if n.parent is None).meta.get("format_info", {})
    return tree, info, out


def warns(tree):
    return [w for n in tree.nodes for w in n.meta.get("warnings", [])]


def test_debian_idbloader_init_equals_the_tpl_it_was_built_from(tmp_path):
    """The fixture is the first 53,248 bytes of Debian's firefly-rk3399 idbloader.img: header plus the init (TPL) part.
    (The whole file, SPL included, was checked offline against u-boot-spl.bin the same way: README.)"""
    tree, info, out = scan(tmp_path, (FIX / "firefly_idbloader_init_only.img").read_bytes())
    assert info["rockchip_chip_tag"] == "RK33" and info["rockchip_layout"] == "SD/MMC"
    assert info["rockchip_payload_rc4"] is False
    init = out["init.bin"][0]
    assert init[:4] == b"RK33"  # the tag the writer puts over the first word of the init data
    assert sha(init[4:49949]) == TPL_FIREFLY
    assert out["header0.bin"][0][:4] == struct.pack("<I", 0x0FF0AA55)
    assert "boot.bin" not in out
    assert any("SPL part" in w and "cut off" in w for w in warns(tree))  # the SPL it declares is not in the fixture

def test_mkimage_sd_and_spi_images_give_the_same_parts(tmp_path):
    for name in ("rk3399_sd.img", "rk3399_spi.img"):
        (tmp_path / name).mkdir()
        _t, info, out = scan(tmp_path / name, (FIX / name).read_bytes(), name)
        assert info["rockchip_layout"] == ("SPI flash" if "spi" in name else "SD/MMC")
        assert sha(out["init.bin"][0][4:8004]) == TPL, name
        assert sha(out["boot.bin"][0][4:30004]) == SPL, name
        assert set(out["init.bin"][0][8004:]) <= {0}


def test_rc4_scrambled_payload_is_decoded(tmp_path):
    _t, info, out = scan(tmp_path, (FIX / "rk3188_rc4_sd.img").read_bytes())
    assert info["rockchip_payload_rc4"] is True and info["rockchip_chip_tag"] == "RK31"
    assert sha(out["init.bin"][0][4:30004]) == SPL


def test_single_file_spl_has_no_boot_part_and_says_so(tmp_path):
    tree, info, out = scan(tmp_path, (FIX / "rk3288_sd.img").read_bytes())
    assert "boot.bin" not in out and info["rockchip_chip_tag"] == "RK32"
    assert "not in this file" in info["rockchip_boot_part"]
    assert sha(out["init.bin"][0][4:30004]) == SPL
    assert not warns(tree)


def test_rkns_image_hashes_verify(tmp_path):
    tree, info, out = scan(tmp_path, (FIX / "rk3568_rkns.img").read_bytes())
    assert info["rockchip_idblock"] == "v2 (RKNS)" and info["rockchip_header_hash"] == "verified"
    assert out["image_0.bin"][1]["rockchip_hash_check"] == "verified" == out["image_1.bin"][1]["rockchip_hash_check"]
    assert sha(out["image_0.bin"][0][4:8004]) == TPL and sha(out["image_1.bin"][0][4:30004]) == SPL
    assert "chip_tag" not in out["image_0.bin"][1]  # this writer leaves the first word of the data alone
    assert not warns(tree)
    assert len([k for k in out if k.startswith("header.bin/")]) == 0  # the header is not read again as an image


def test_rkns_tampered_image_is_reported_and_kept(tmp_path):
    img = bytearray((FIX / "rk3568_rkns.img").read_bytes())
    img[0x800 + 100] ^= 1
    tree, _i, out = scan(tmp_path, bytes(img))
    assert out["image_0.bin"][1]["rockchip_hash_check"] == "mismatch"
    assert out["image_1.bin"][1]["rockchip_hash_check"] == "verified"
    assert any("do not match" in w for w in warns(tree))


def test_boot_loader_file_from_a_published_release(tmp_path):
    data = (FIX / "rk3399_loader_v1.20.119.bin").read_bytes()
    tree, info, out = scan(tmp_path, data, "loader.bin")
    assert info["rockchip_crc"] == "verified" and info["rockchip_chip"] == "RK330C"
    assert info["rockchip_loader_version"] == "1.25" and info["rockchip_release"] == "2020-08-13 11:59:13"
    ddr = out["code471/00_rk3399_ddr_800MHz_v.bin"]
    plug = out["code472/00_rk3399_usbplug_v1.1.bin"]
    boot = out["loader/01_FlashBoot.bin"]
    assert ddr[0][:4] == b"RK33" and ddr[1]["rockchip_data"] == "RC4-decoded"
    assert plug[0][:4] == bytes.fromhex("82000014") and boot[0][:4] == bytes.fromhex("82000014")
    assert out["loader/00_FlashData.bin"][0] == ddr[0]  # the DDR code is listed twice (471 and FlashData)
    assert set(ddr[0][-512:]) == {0}  # the decode ends in the zero padding it was made with
    assert not warns(tree)


def test_boot_loader_with_a_flipped_byte_reports_the_crc(tmp_path):
    data = bytearray((FIX / "rk3399_loader_v1.20.119.bin").read_bytes())
    data[200000] ^= 0x10
    tree, info, _o = scan(tmp_path, bytes(data), "loader.bin")
    assert info["rockchip_crc"] == "mismatch"
    assert any("CRC-32" in w for w in warns(tree))


def test_boot_loader_truncated_inside_an_entry(tmp_path):
    data = (FIX / "rk3399_loader_v1.20.119.bin").read_bytes()
    tree, info, out = scan(tmp_path, data[:150000], "loader.bin")
    assert info["rockchip_crc"].startswith("not checked")
    assert "code471/00_rk3399_ddr_800MHz_v.bin" in out and "loader/01_FlashBoot.bin" not in out
    assert any("truncated" in w or "outside the file" in w for w in warns(tree))


def test_entry_that_does_not_decode_is_kept_scrambled(tmp_path):
    data = bytearray((FIX / "rk3399_loader_v1.20.119.bin").read_bytes())
    data[330:334] = b"\x01\x02\x03\x04"  # the first word of the DDR entry no longer decodes to a tag
    body = bytes(data[:-4])
    data[-4:] = struct.pack("<I", crc32_msb(body))
    tree, info, out = scan(tmp_path, bytes(data), "loader.bin")
    assert info["rockchip_crc"] == "verified"
    assert out["code471/00_rk3399_ddr_800MHz_v.bin"][1]["rockchip_data"].startswith("scrambled")
    assert any("did not decode" in w for w in warns(tree))


def test_helpers_match_the_reference_values():
    assert rc4(bytes.fromhex("55aaf00f"), KEY) == bytes.fromhex("3b8cdcfc")
    data = random.Random(1).randbytes(1500)
    assert rc4(rc4(data, KEY), KEY) == data
    assert rc4_blocks(rc4_blocks(data, KEY), KEY) == data
    assert crc32_msb(b"\x01") == 0x04C10DB7 and crc32_msb(b"\x02") == 0x09821B6E  # first table entries of rkdeveloptool


def test_hostile_inputs():
    good = (FIX / "firefly_idbloader_init_only.img").read_bytes()
    idb, rkns, boot = RockchipIdBlock().probe, RockchipRkns().probe, RockchipBoot().probe
    assert idb(io.BytesIO(good), 0, len(good)) is not None
    for cut in (4, 100, 511, 512, 0x800):
        assert idb(io.BytesIO(good[:cut]), 0, cut) is None
    rnd = random.Random(2).randbytes(50000)
    for p in (idb, rkns, boot):
        assert p(io.BytesIO(rnd), 0, len(rnd)) is None
    assert idb(io.BytesIO(bytes.fromhex("3b8cdcfc") + rnd), 0, len(rnd) + 4) is None  # right start, header does not decrypt
    r = (FIX / "rk3568_rkns.img").read_bytes()
    assert rkns(io.BytesIO(r), 0, len(r)) is not None
    assert rkns(io.BytesIO(r[:2048]), 0, 2048) is None
    bad = bytearray(r)
    struct.pack_into("<I", bad, 8, (9 << 16) + 384)  # nine images
    assert rkns(io.BytesIO(bytes(bad)), 0, len(bad)) is None
    ldr = (FIX / "rk3399_loader_v1.20.119.bin").read_bytes()
    bad = bytearray(ldr)
    struct.pack_into("<I", bad, 26, 0x7FFFFFF0)  # entry table offset
    assert boot(io.BytesIO(bytes(bad)), 0, len(bad)) is None
