"""Texas Instruments boot images (handlers/soc_ti.py): K3 boot certificates built from U-Boot's openssl templates, and an
AIS stream written by U-Boot's mkimage."""

from __future__ import annotations

import hashlib
import random
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.soc_ti import TiAis, TiK3

FIX = Path(__file__).parent / "fixtures" / "soc" / "ti"
SBL = "b93c816b5e3c51448fee8ab132860472eec2c2466ffff2ea83a48ae7dcae43c8"  # the image the K3 certificates describe
SYSFW = "07383f51449e924ace43caa80c1f281150000cbabbb445fa61fbff610d8b839c"
AIS_DATA = "c42060d113675173f9a8becbef7ab20c3a86eb678c35edeb465cd129d72c6b35"


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def scan(tmp_path: Path, data: bytes, name: str = "boot.bin"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    img = tmp_path / name
    img.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(img)
    prefix = img.name + "/"
    out, info = {}, {}
    for n in tree.nodes:
        info.update(n.meta.get("format_info", {}))
        if n.parent is not None and n.path.startswith(prefix):
            out[n.path[len(prefix):]] = (tree.blob_path(n).read_bytes() if n.kind == "file" else None, n.meta)
    warns = [w for n in tree.nodes for w in n.meta.get("warnings", [])]
    return tree, info, out, warns


def test_rom_certificate_names_the_image_and_checks_hash_and_signature(tmp_path):
    data = (FIX / "tiboot3_rom.bin").read_bytes()
    _t, info, out, warns = scan(tmp_path, data)
    assert info["ti_image_hash"] == "sha512 verified"
    assert info["ti_signature"].startswith("RSA sha512 verified")
    assert (info["ti_cert_type"], info["ti_boot_core"], info["ti_boot_core_opts"]) == (1, 16, 0)
    assert info["ti_dest_address"] == "0x41c00000" and info["ti_sw_revision"] == 3
    assert info["ti_self_signed"] is True and info["ti_subject"] == "Demo boot certificate"
    assert info["ti_extensions"] == "boot sequence, image integrity, software revision, debug"
    assert sha(out["image.bin"][0]) == SBL
    assert out["certificate.der"][0] == data[:len(data) - 4000]
    assert not warns


def test_sha256_certificate_and_system_firmware_certificate(tmp_path):
    _t, info, out, warns = scan(tmp_path / "a", (FIX / "tiboot3_rom_sha256.bin").read_bytes())
    assert info["ti_image_hash"] == "sha256 verified" and info["ti_signature"].startswith("RSA sha256 verified")
    assert sha(out["image.bin"][0]) == SBL and not warns
    _t, info, out, warns = scan(tmp_path / "b", (FIX / "sysfw_cert.bin").read_bytes())
    assert info["ti_image_hash"] == "sha512 verified"
    assert info["ti_auth_in_place"] == 2 and info["ti_firewall_regions"] == 0
    assert "system firmware integrity" in info["ti_extensions"]
    assert sha(out["image.bin"][0]) == SYSFW and not warns
    assert info["ti_pubkey_sha256"] == "8e5ad31b581eb6914a434ffcfd59af3215c3c114d5c29c9a4861fcf898c83c6f"


def test_a_changed_image_is_a_hash_mismatch_and_kept(tmp_path):
    data = bytearray((FIX / "tiboot3_rom.bin").read_bytes())
    data[-100] ^= 1
    _t, info, out, warns = scan(tmp_path, bytes(data))
    assert info["ti_image_hash"] == "sha512 mismatch" and info["ti_signature"].startswith("RSA")
    assert "image.bin" in out and any("does not match" in w for w in warns)


def test_a_changed_certificate_breaks_the_signature(tmp_path):
    data = bytearray((FIX / "tiboot3_rom.bin").read_bytes())
    data[data.index(b"Demo boot") + 1] ^= 0x20  # one letter of the subject name, inside the signed part
    _t, info, _o, _w = scan(tmp_path, bytes(data))
    assert info["ti_signature"] == "mismatch"


def test_truncated_image_is_named_with_a_warning(tmp_path):
    data = (FIX / "tiboot3_rom.bin").read_bytes()[:-1500]
    _t, info, out, warns = scan(tmp_path, data)
    assert "truncated" in info["ti_image_hash"] and len(out["image.bin"][0]) == 2500
    assert any("truncated" in w for w in warns)


def test_probe_rejects_other_der_files(tmp_path):
    img = tmp_path / "x"
    bare = (FIX / "tiboot3_rom.bin").read_bytes()[:1214]
    for data in (bare, b"\x30\x82\x01\x00" + bytes(300), b"\x30\x82\xff\xff" + bytes(300), b"\x30\x82", b""):
        img.write_bytes(data)
        with open(img, "rb") as f:
            assert TiK3().probe(f, 0, len(data)) is None


AIS_CASES = (b"TIPA", b"TIPA" + bytes(40), b"TIPA\x06\x59\x53\x58", b"")


def test_ais_stream_sections_commands_and_entry_point(tmp_path):
    data = (FIX / "demo.ais").read_bytes()
    _t, info, out, warns = scan(tmp_path, data, "u-boot.ais")
    assert info["ti_ais_commands"] == "FNLOAD,FNLOAD,FILL,ENCRC,JMPCLOSE"
    assert info["ti_ais_sections"] == 1 and info["ti_ais_entry"] == "0xc1080000"
    section = next(v for k, v in out.items() if k.endswith(".bin") and "section_00_c1080000" in k)
    assert sha(section[0]) == AIS_DATA and section[1]["load_address"] == "0xc1080000"
    assert not warns


def test_ais_truncated_is_named_with_a_warning(tmp_path):
    data = (FIX / "demo.ais").read_bytes()[:1000]
    _t, info, _o, warns = scan(tmp_path, data, "u-boot.ais")
    assert info["ti_ais_entry"] == "none" and any("not closed" in w for w in warns)


def test_ais_probe_rejects_look_alikes(tmp_path):
    img = tmp_path / "x"
    for data in AIS_CASES:
        img.write_bytes(data)
        with open(img, "rb") as f:
            assert TiAis().probe(f, 0, len(data)) is None


def test_mutation_fuzz_never_raises(tmp_path):
    rnd = random.Random(2)
    for name in ("tiboot3_rom.bin", "demo.ais"):
        data = (FIX / name).read_bytes()
        for i in range(25):
            mut = bytearray(data[:rnd.randrange(8, len(data) + 1)])
            for _ in range(4):
                mut[rnd.randrange(len(mut))] = rnd.randrange(256)
            scan(tmp_path / f"{name}{i}", bytes(mut), name)


def test_real_debian_omap3_mlo_opens_with_load_address_and_spl(tmp_path):
    data = (FIX / "debian_omap3_MLO.bin").read_bytes()
    assert len(data) == 61437
    _tree, info, out, warns = scan(tmp_path, data, "MLO")
    assert info["ti_omap_load_address"] == "0x40200000" and info["ti_omap_toc"] == "CHSETTINGS"
    assert out["ch_header.bin"][0] == data[:0x208]
    assert out["payload.bin"][0] == data[0x208:] and out["payload.bin"][1]["load_address"] == "0x40200000"
    assert not warns


def test_real_debian_dra7_mlo_head_is_named_as_truncated(tmp_path):
    """The first 100,000 bytes of a DRA7 (Jacinto 6) MLO; the GP header says 186,327 bytes."""
    data = (FIX / "debian_dra7xx_MLO_head.bin").read_bytes()
    _t, info, out, warns = scan(tmp_path, data, "MLO")
    assert info["ti_omap_load_address"] == "0x40300000"
    assert len(out["payload.bin"][0]) == 100000 - 0x208 and any("186327" in w and "truncated" in w for w in warns)

def test_omap_mlo_truncated_is_named_with_a_warning(tmp_path):
    data = (FIX / "debian_omap3_MLO.bin").read_bytes()[:30000]
    _t, info, out, warns = scan(tmp_path, data, "MLO")
    assert len(out["payload.bin"][0]) == 30000 - 0x208 and any("truncated" in w for w in warns)


def test_omap_probe_rejects_look_alikes(tmp_path):
    from firmbom.extract.handlers.soc_ti import TiOmapCh
    good = (FIX / "debian_omap3_MLO.bin").read_bytes()
    bad_key = bytearray(good)
    bad_key[0x40] ^= 1
    bad_name = bytearray(good)
    bad_name[20] = ord("c")
    img = tmp_path / "x"
    for data in (bytes(bad_key), bytes(bad_name), good[:0x208], good[:100], b"\x40\x00\x00\x00\x0c\x00\x00\x00" + bytes(600)):
        img.write_bytes(data)
        with open(img, "rb") as f:
            assert TiOmapCh().probe(f, 0, len(data)) is None
