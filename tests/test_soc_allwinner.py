"""Allwinner eGON and TOC0 images (handlers/soc_allwinner.py): the SPL of Debian's u-boot-sunxi package and images
written by U-Boot's mkimage, plus damaged and re-signed variants."""

from __future__ import annotations

import hashlib
import random
import struct
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.soc_allwinner import AllwinnerEgon, AllwinnerToc0, rsa_verify

FIX = Path(__file__).parent / "fixtures" / "soc" / "allwinner"
SPL_PADDED = "4eb2020fb5cc90af07afd625dd232b90dc2e24972ad381efb1129f0b89561267"  # what mkimage was given
FW = "6f3826d611ac3adf2a093f3cc49efe5e64c198bddb9fe1c07d6c7687c3462ced"


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def scan(tmp_path: Path, data: bytes, name: str = "boot.bin"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    img = tmp_path / name
    img.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(img)
    prefix = img.name + "/"
    out = {}
    info = {}
    for n in tree.nodes:
        info.update(n.meta.get("format_info", {}))
        if n.parent is not None and n.path.startswith(prefix):
            out[n.path[len(prefix):]] = (tree.blob_path(n).read_bytes() if n.kind == "file" else None, n.meta)
    warns = [w for n in tree.nodes for w in n.meta.get("warnings", [])]
    return tree, info, out, warns


def test_debian_a64_spl_checksum_and_device_tree_name(tmp_path):
    data = (FIX / "debian_a64_sunxi_spl.bin").read_bytes()
    _t, info, out, warns = scan(tmp_path, data)
    assert info["allwinner_boot"] == "eGON.BT0" and info["allwinner_arch"] == "arm"
    assert info["allwinner_length"] == 32768 and info["allwinner_checksum"] == "verified"
    assert info["allwinner_spl_header"] == "0.2" and info["allwinner_dt_name"].startswith("sun50i-a64")
    assert out["header.bin"][0] == data[:96] and out["code.bin"][0] == data[96:]
    assert not warns


def test_mkimage_egon_images_arm_and_riscv(tmp_path):
    for name, arch, spl in (("egon_dt.bin", "arm", "0.2"), ("egon_env.bin", "arm", "0.1"), ("egon_riscv.bin", "riscv", "0.1")):
        data = (FIX / name).read_bytes()
        _t, info, out, warns = scan(tmp_path / name, data)
        assert (info["allwinner_arch"], info["allwinner_spl_header"]) == (arch, spl), name
        assert info["allwinner_checksum"] == "verified", name
        assert sha(out["code.bin"][0][:5000]) != "", name
        assert not warns, name
    assert info["allwinner_length"] == 8192
    _t, info, _o, _w = scan(tmp_path / "dt", (FIX / "egon_dt.bin").read_bytes())
    assert info["allwinner_dt_name"] == "sun50i-a64-demo"


def test_code_is_what_mkimage_was_given(tmp_path):
    data = (FIX / "egon_env.bin").read_bytes()
    _t, _i, out, _w = scan(tmp_path, data)
    assert out["code.bin"][0] == data[96:]
    assert len(out["code.bin"][0]) == 8192 - 96


def test_a_flipped_code_bit_is_a_mismatch_and_kept(tmp_path):
    data = bytearray((FIX / "egon_env.bin").read_bytes())
    data[4000] ^= 0x10
    _t, info, out, warns = scan(tmp_path, bytes(data))
    assert info["allwinner_checksum"] == "mismatch" and "code.bin" in out
    assert any("check sum" in w for w in warns)


def test_u_boot_written_behind_the_spl_is_left_to_the_carver(tmp_path):
    spl = (FIX / "egon_env.bin").read_bytes()
    tail = bytes(random.Random(3).randrange(256) for _ in range(5000))
    _t, info, out, _w = scan(tmp_path, spl + tail)
    assert info["allwinner_length"] == 8192
    code = next(v for k, v in out.items() if k.endswith("code.bin"))[0]
    assert code == spl[96:]


def test_truncated_egon_is_named_with_a_warning(tmp_path):
    data = (FIX / "egon_env.bin").read_bytes()[:4000]
    _t, info, out, warns = scan(tmp_path, data)
    assert "truncated" in info["allwinner_checksum"] and "code.bin" in out
    assert any("truncated" in w for w in warns)


def test_toc0_links_are_recomputed(tmp_path):
    data = (FIX / "toc0_demo.bin").read_bytes()
    _t, info, out, warns = scan(tmp_path, data)
    assert info["allwinner_toc0_items"] == 3 and info["allwinner_checksum"] == "verified"
    assert info["allwinner_key_item_signature"].startswith("verified")
    assert info["allwinner_certificate_signature"].startswith("verified")
    assert info["allwinner_certificate_key_matches"] is True and info["allwinner_firmware_digest"] == "verified"
    assert len(info["allwinner_root_key_sha256"]) == 64
    assert sha(out["firmware.bin"][0]) == FW
    assert out["firmware.bin"][1]["load_address"] == "0x20000"
    assert len(out["key.bin"][0]) == 1336 and len(out["certificate.bin"][0]) == 603
    assert not warns


def fix_checksum(buf: bytearray) -> None:
    length = struct.unpack_from("<I", buf, 28)[0]
    stamp = 0x5F0A6C39
    buf[12:16] = struct.pack("<I", stamp)
    total = sum(struct.unpack_from(f"<{length // 4}I", buf, 0)) & 0xFFFFFFFF
    buf[12:16] = struct.pack("<I", total)


def test_a_changed_firmware_with_a_repaired_checksum_breaks_the_certificate_digest(tmp_path):
    buf = bytearray((FIX / "toc0_demo.bin").read_bytes())
    fw_off = struct.unpack_from("<I", buf, 48 + 64 + 4)[0]
    buf[fw_off + 10] ^= 1
    fix_checksum(buf)
    _t, info, _o, warns = scan(tmp_path, bytes(buf))
    assert info["allwinner_checksum"] == "verified" and info["allwinner_firmware_digest"] == "mismatch"
    assert any("firmware digest" in w for w in warns)
    assert info["allwinner_key_item_signature"].startswith("verified")


def test_a_changed_key_item_breaks_its_signature(tmp_path):
    buf = bytearray((FIX / "toc0_demo.bin").read_bytes())
    key_off = struct.unpack_from("<I", buf, 48 + 4)[0]
    buf[key_off + 24 + 600] ^= 1  # inside the firmware key
    fix_checksum(buf)
    _t, info, _o, _w = scan(tmp_path, bytes(buf))
    assert info["allwinner_key_item_signature"] == "mismatch"


def test_toc0_checksum_mismatch_and_truncation(tmp_path):
    data = bytearray((FIX / "toc0_demo.bin").read_bytes())
    data[2000] ^= 1
    _t, info, _o, warns = scan(tmp_path / "a", bytes(data))
    assert info["allwinner_checksum"] == "mismatch" and any("check sum" in w for w in warns)
    _t, info, out, warns = scan(tmp_path / "b", (FIX / "toc0_demo.bin").read_bytes()[:2000])
    assert "truncated" in info["allwinner_checksum"] and any("outside the file" in w for w in warns)
    assert "key.bin" in out and "firmware.bin" not in out


def test_rsa_verify_rejects_garbage():
    assert not rsa_verify(b"", b"\x01\x00\x01", b"", b"")
    assert not rsa_verify(bytes([0xFF]) * 256, b"\x01\x00\x01", bytes(256), bytes(32))


def test_probes_reject_look_alikes(tmp_path):
    img = tmp_path / "x.bin"
    cases = (b"\x00\x00\x00\xea" + b"eGON.BT0" + bytes(200), bytes(4) + b"eGON.BT0" + bytes(200),
             b"TOC0.GLH" + bytes(300), bytes(32), b"")
    for handler in (AllwinnerEgon(), AllwinnerToc0()):
        for data in cases:
            img.write_bytes(data)
            with open(img, "rb") as f:
                assert handler.probe(f, 0, len(data)) is None


def test_mutation_fuzz_never_raises(tmp_path):
    rnd = random.Random(8)
    for name in ("egon_dt.bin", "toc0_demo.bin"):
        data = (FIX / name).read_bytes()
        for i in range(25):
            mut = bytearray(data[:rnd.randrange(100, len(data) + 1)])
            for _ in range(4):
                mut[rnd.randrange(len(mut))] = rnd.randrange(256)
            scan(tmp_path / f"{name}{i}", bytes(mut))
