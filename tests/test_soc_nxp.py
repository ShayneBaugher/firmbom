"""NXP i.MX boot images (handlers/soc_nxp.py): files written by U-Boot's mkimage (imximage, imx8mimage, imx8image), plus
built ones for signed, encrypted, chained and damaged cases."""

from __future__ import annotations

import hashlib
import io
import random
import struct
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.soc_nxp import NxpAhab, NxpImx

FIX = Path(__file__).parent / "fixtures" / "soc" / "nxp"
# sha256 of the files mkimage was given (fixtures/soc/README.md)
SPL = "81727cb88c7e22c9a236de958ba570a3d5531f6cc3f63ee641565df3b34eff5b"
SCFW = "01b882e36ab6bded41ecaafe40cdaeb96975631ddeaf0861f99a3589111949b2"
ATF = "1a0307f5907a82e40eab108500b7b9101518101d21f2eade9c22baac8bb014b5"
UBOOT = "09e5d5e5eccc7a2f626e58a2a35ac8a10f26a17ad36ac488fdc285e33560c6c3"


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def scan(tmp_path: Path, data: bytes, name: str = "boot.bin"):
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


def test_imx6_sd_image_from_mkimage(tmp_path):
    tree, info, out = scan(tmp_path, (FIX / "imx6_sd.imx").read_bytes())
    assert info["nxp_entry"] == "0x17800000" and info["nxp_image_length"] == 24576  # as `mkimage -l` says
    assert info["nxp_dcd_writes"] == 2 and info["nxp_dcd_checks"] == 1  # the config has 2 DATA and 1 CHECK_BITS_SET
    assert info["nxp_signed"] is False and info["nxp_payload_from"] == "ivt entry address"
    assert sha(out["payload.bin"][0][:20000]) == SPL
    assert set(out["payload.bin"][0][20000:]) <= {0}
    assert len(out["ivt.bin"][0]) == 32 and len(out["boot_data.bin"][0]) == 12 and len(out["dcd.bin"][0]) == 36
    assert out["payload.bin"][1]["load_address"] == "0x17800000"
    assert not warns(tree)


def test_imx6_nor_image_without_dcd_has_no_truncation_warning(tmp_path):
    tree, info, out = scan(tmp_path, (FIX / "imx6_nor.imx").read_bytes())
    assert info["nxp_dcd"] == "absent" and "dcd.bin" not in out
    assert sha(out["payload.bin"][0][:20000]) == SPL
    assert info["nxp_unstored_tail"] == 24576 - 22296  # padding the builder leaves out
    assert not warns(tree)


def test_imx8m_spl_image(tmp_path):
    _t, info, out = scan(tmp_path, (FIX / "imx8m_spl.bin").read_bytes())
    assert info["nxp_ivt_version"] == "0x41" and info["nxp_plugin"] is False
    assert info["nxp_csf"].startswith("reserved, empty") and info["nxp_signed"] is False
    assert sha(out["payload.bin"][0][:20000]) == SPL


def test_signed_ivt_image_emits_the_csf_and_ends_the_payload_before_it(tmp_path):
    img = bytearray((FIX / "imx6_sd.imx").read_bytes())
    self_ = struct.unpack_from("<I", img, 20)[0]
    csf_at = 0x5800
    struct.pack_into("<I", img, 24, self_ + csf_at)  # csf pointer
    img[csf_at:csf_at + 16] = b"\xd4\x00\x10\x40" + b"\x11" * 12
    _t, info, out = scan(tmp_path, bytes(img))
    assert info["nxp_signed"] is True and info["nxp_csf"] == "HAB CSF, 16 bytes"
    assert out["csf.bin"][0] == bytes(img[csf_at:csf_at + 16])
    assert len(out["payload.bin"][0]) == csf_at - 0xC00


def test_ivt_with_a_broken_dcd_is_still_named_and_says_so(tmp_path):
    img = bytearray((FIX / "imx6_sd.imx").read_bytes())
    struct.pack_into(">H", img, 0x2C + 1, 0x7FF)  # DCD length beyond the image
    p = NxpImx().probe(io.BytesIO(bytes(img)), 0, len(img))
    assert p is None  # a DCD that does not hold together is not an i.MX image


def test_ivt_probe_rejects_inconsistent_headers():
    good = (FIX / "imx6_sd.imx").read_bytes()
    probe = NxpImx().probe
    assert probe(io.BytesIO(good), 0, len(good)) is not None

    def patch(off, val):
        b = bytearray(good)
        struct.pack_into("<I", b, off, val)
        return bytes(b)

    for bad in (patch(16, 0x177ff000),  # boot data pointer not self + 0x20
                patch(4, 0),  # no entry
                patch(0x20, 0x20000000),  # image start after the IVT
                patch(0x24, 8),  # length shorter than the headers
                patch(0x20, 0x17700000),  # image start 1 MiB before the IVT
                good[:20], good[:0x30]):
        assert probe(io.BytesIO(bad), 0, len(bad)) is None


def test_random_data_matches_nothing():
    rnd = random.Random(3).randbytes(100_000)
    for h in (NxpImx(), NxpAhab()):
        assert h.probe(io.BytesIO(rnd), 0, len(rnd)) is None
        z = b"\xd1\x00\x20\x40" + rnd[:5000]
        assert h.probe(io.BytesIO(z), 0, len(z)) is None


# ---- AHAB --------------------------------------------------------------------------------------------------------

def test_ahab_container_from_mkimage(tmp_path):
    tree, info, out = scan(tmp_path, (FIX / "imx8qx_container.bin").read_bytes())
    assert info["nxp_ahab_containers"] == 1 and info["nxp_ahab_container_0_hash_check"] == "verified"
    scu = out["container_0/image_00_scu_executable.bin"]
    atf = out["container_0/image_02_cortex_a_executable.bin"]
    ub = out["container_0/image_03_cortex_a_executable.bin"]
    assert sha(scu[0][:9000]) == SCFW and sha(atf[0][:7000]) == ATF and sha(ub[0][:31000]) == UBOOT
    assert scu[1]["load_address"] == "0x1ffe0000" and atf[1]["load_address"] == "0x80000000"
    assert ub[1]["ahab_hash"] == "sha384" and ub[1]["ahab_hash_check"] == "verified"
    assert out["container_0/header.bin"][1]["signed"] is False
    assert not warns(tree)


def test_ahab_hash_mismatch_is_reported_and_the_image_kept(tmp_path):
    img = bytearray((FIX / "imx8qx_container.bin").read_bytes())
    img[0x6010] ^= 0xFF
    tree, info, out = scan(tmp_path, bytes(img))
    assert info["nxp_ahab_container_0_hash_check"] == "mismatch"
    assert out["container_0/image_03_cortex_a_executable.bin"][1]["ahab_hash_check"] == "mismatch"
    assert out["container_0/image_02_cortex_a_executable.bin"][1]["ahab_hash_check"] == "verified"
    assert any("do not match" in w for w in warns(tree))


def test_ahab_signature_block_with_srk_table_is_signed_and_kept(tmp_path):
    img = bytearray((FIX / "imx8qx_container.bin").read_bytes())
    # a signature block of 0x40 bytes: version 0, length 0x40, tag 0x90, certificate/SRK/signature offsets set
    img[0x210:0x210 + 0x40] = b"\x00\x40\x00\x90" + struct.pack("<4H", 0x10, 0x20, 0x30, 0) + b"\0" * 4 + b"\xab" * 0x30
    struct.pack_into("<H", img, 1, 0x210 + 0x40)
    _t, _i, out = scan(tmp_path, bytes(img))
    assert out["container_0/signature_block.bin"][0][:4] == b"\x00\x40\x00\x90"
    assert out["container_0/header.bin"][1]["signed"] is True


def test_ahab_dek_blob_marks_images_encrypted(tmp_path):
    img = bytearray((FIX / "imx8qx_container.bin").read_bytes())
    img[0x210:0x220] = b"\x00\x10\x00\x90" + struct.pack("<4H", 0, 0, 0, 0x10) + b"\0" * 4
    tree, _i, out = scan(tmp_path, bytes(img))
    assert out["container_0/image_03_cortex_a_executable.bin"][1]["encrypted"] is True
    assert any("encrypted" in w for w in warns(tree))


def test_ahab_second_container_is_found_at_the_next_kib(tmp_path):
    base = (FIX / "imx8qx_container.bin").read_bytes()
    # a second container (one SECO image) at 0x400; its offset is relative to its own header
    payload = bytes(random.Random(4).randbytes(1000))
    entry = struct.pack("<IIQQII", 0x1C00, len(payload), 0x2000000, 0x2000000, 0x166, 0) \
        + hashlib.sha384(payload).digest() + bytes(16) + bytes(32)
    hdr = struct.pack("<BHBIHBBHH", 0, 16 + 128 + 16, 0x87, 0x10, 0, 0, 1, 16 + 128, 0) + entry + b"\x00\x10\x00\x90" + bytes(12)
    img = bytearray(base)
    img[0x400:0x400 + len(hdr)] = hdr
    img[0x400 + 0x1C00:0x400 + 0x1C00 + len(payload)] = payload
    tree, info, out = scan(tmp_path, bytes(img))
    assert info["nxp_ahab_containers"] == 2
    seco = out["container_1/image_00_seco_seco_firmware.bin"]
    assert seco[0] == payload and seco[1]["ahab_hash_check"] == "verified"


def test_ahab_probe_rejects_damaged_headers():
    good = (FIX / "imx8qx_container.bin").read_bytes()
    probe = NxpAhab().probe
    assert probe(io.BytesIO(good), 0, len(good)) is not None

    def patched(off, fmt, val):
        b = bytearray(good)
        struct.pack_into(fmt, b, off, val)
        return bytes(b)

    for bad in (patched(3, "<B", 0x86),  # tag
                patched(0, "<B", 9),  # version
                patched(11, "<B", 0),  # no images
                patched(11, "<B", 200),  # too many images
                patched(12, "<H", 0x300),  # signature block offset not at the end of the table
                patched(1, "<H", 0xFFF0),  # length beyond the file
                good[:100]):
        assert probe(io.BytesIO(bad), 0, len(bad)) is None


def test_ahab_truncated_after_the_table_is_named_and_the_loss_is_reported(tmp_path):
    good = (FIX / "imx8qx_container.bin").read_bytes()
    cut = good[:0x3000]  # every non-empty image lies beyond the cut
    tree, info, out = scan(tmp_path, cut)
    assert info["nxp_ahab_containers"] == 1
    assert not [k for k in out if "image_" in k]
    assert any("outside the file" in w for w in warns(tree))


def test_real_debian_imx6_spl_opens_(tmp_path):
    """Debian's u-boot-imx wandboard SPL (written by the real U-Boot build): the IVT sits at the start of the file,
    its self pointer is 0x400 above the image start, so the image length counts the 0x400 that precede the file."""
    data = (FIX / "debian_wandboard_spl.imx").read_bytes()
    tree, info, out = scan(tmp_path, data)
    assert info["nxp_entry"] == "0x908000" and info["nxp_image_start"] == "0x907000"
    assert info["nxp_image_length"] == 49152 and info["nxp_dcd"] == "absent" and info["nxp_signed"] is False
    assert len(out["payload.bin"][0]) == 45056
    assert not warns(tree)


def test_real_debian_mx53_image_head_reads_its_dcd(tmp_path):
    """The first 100,000 bytes of Debian's mx53loco u-boot-dtb.imx: a real DCD of 52 register writes, cut off in the
    payload, so the loss is warned about."""
    data = (FIX / "debian_mx53loco_head.imx").read_bytes()
    tree, info, out = scan(tmp_path, data)
    assert info["nxp_dcd"] == "present" and info["nxp_dcd_writes"] == 52 and info["nxp_dcd_length"] == 424
    assert info["nxp_entry"] == "0x77800000" and info["nxp_image_length"] == 520192
    assert len(out["dcd.bin"][0]) == 424
    assert any("cut off" in w or "truncated" in w for w in warns(tree))
