"""MediaTek boot images (handlers/soc_mediatek.py): preloaders published with OpenWrt, files written by U-Boot's mkimage,
and built ones for damaged and unsigned cases."""

from __future__ import annotations

import hashlib
import random
import struct
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.soc_mediatek import MediatekDevice, MediatekGfh, MediatekScatter, parse_scatter

FIX = Path(__file__).parent / "fixtures" / "soc" / "mediatek"
PAYLOAD = "1adcd999c1c5bca7602fae364504eb4b6feb32a8e2204b13bcfe9e4d0de7793b"  # what mkimage was given


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def scan(tmp_path: Path, data: bytes, name: str = "boot.bin"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    img = tmp_path / name
    img.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(img)
    prefix = img.name + "/"
    out = {}
    for n in tree.nodes:
        if n.parent is None or not n.path.startswith(prefix):
            continue
        out[n.path[len(prefix):]] = (tree.blob_path(n).read_bytes() if n.kind == "file" else None, n.meta)
    info = {}
    for n in tree.nodes:  # the device header handler writes on the root, the GFH handler on bootloader.bin
        info.update(n.meta.get("format_info", {}))
    return tree, {"format_info": info}, out


def warns(tree):
    return [w for n in tree.nodes for w in n.meta.get("warnings", [])]


def find(out, suffix):
    return next(v for k, v in out.items() if k.endswith(suffix))


def test_openwrt_emmc_preloader_opens_and_the_sha256_is_checked(tmp_path):
    data = (FIX / "preloader_emmc_mt7986.bin").read_bytes()
    tree, meta, out = scan(tmp_path, data)
    assert "device_header.bin" in out
    info = meta["format_info"]
    assert info["mtk_boot_media"] == "eMMC" and info["mtk_gfh_offset"] == 0x600
    assert info["mtk_signature_check"] == "verified" and info["mtk_load_address"] == "0x200d00"
    assert find(out, "device_header.bin")[0] == data[:0x600]
    boot = find(out, "bootloader.bin")[0]
    assert boot == data[0x600:]
    payload = find(out, "payload.bin")[0]
    assert payload == data[0x600 + 0x300:-32]
    assert find(out, "signature.bin")[0] == data[-32:]
    assert find(out, "gfh_headers.bin")[1]["headers"] == "FILE_INFO,BL_INFO,BROM_CFG,BL_SEC_KEY,ANTI_CLONE,BROM_SEC_CFG"
    assert not warns(tree)


def test_openwrt_spi_nand_preloader_finds_the_gfh_at_the_page_size(tmp_path):
    data = (FIX / "preloader_spinand_mt7986.bin").read_bytes()
    _tree, meta, out = scan(tmp_path, data)
    info = meta["format_info"]
    assert "device_header.bin" in out
    assert info["mtk_boot_media"].startswith("serial NAND (SPI-NAND") and info["mtk_gfh_offset"] == 0x800
    assert info["mtk_signature_check"] == "verified"
    assert find(out, "bootloader.bin")[0] == data[0x800:]


def test_mkimage_nor_sdmmc_and_snfi_images(tmp_path):
    for name, media, gfh_at in (("nor.bin", "serial NOR", 0x600), ("sdmmc_arm64.bin", "SD/MMC", 0x600),
                                ("snand_2k64.bin", "serial NAND (SNFI/AP)", 0x1000)):
        _t, meta, out = scan(tmp_path / name, (FIX / name).read_bytes())
        info = meta["format_info"]
        assert info["mtk_boot_media"] == media, name
        assert info["mtk_gfh_offset"] == gfh_at, name
        assert info["mtk_load_address"] == "0x200d00" or info["mtk_load_address"].startswith("0x"), name
        assert info["mtk_signature_check"] == "verified", name
        payload = find(out, "payload.bin")[0]
        assert sha(payload[:3000]) == PAYLOAD, name


def test_arm64_flag_and_security_config_are_read(tmp_path):
    _t, meta, _o = scan(tmp_path, (FIX / "sdmmc_arm64.bin").read_bytes())
    info = meta["format_info"]
    assert info["mtk_jump_arm64"] is True
    assert info["mtk_jtag_enabled"] is True and info["mtk_uart_enabled"] is True


def test_a_bare_gfh_image_without_the_device_header(tmp_path):
    data = (FIX / "nor.bin").read_bytes()[0x600:]
    _t, meta, out = scan(tmp_path, data)
    assert "device_header.bin" not in out and "gfh_headers.bin" in out
    assert meta["format_info"]["mtk_signature_check"] == "verified"
    assert find(out, "payload.bin")[0][:3000] and sha(find(out, "payload.bin")[0][:3000]) == PAYLOAD


def test_a_flipped_payload_bit_is_reported_and_kept(tmp_path):
    data = bytearray((FIX / "nor.bin").read_bytes())
    data[0x600 + 0x300 + 100] ^= 1
    tree, meta, out = scan(tmp_path, bytes(data))
    assert meta["format_info"]["mtk_signature_check"] == "mismatch"
    assert any("SHA-256" in str(w) for w in warns(tree))
    assert find(out, "payload.bin")[0]


def test_truncated_image_is_named_with_a_warning(tmp_path):
    data = (FIX / "preloader_emmc_mt7986.bin").read_bytes()[:0x600 + 0x300 + 5000]
    tree, meta, out = scan(tmp_path, data)
    assert "device_header.bin" in out
    assert "truncated" in meta["format_info"]["mtk_signature_check"]
    assert any("truncated" in str(w) for w in warns(tree))
    assert len(find(out, "payload.bin")[0]) == 5000


def test_probes_reject_look_alikes(tmp_path):
    img = tmp_path / "x.bin"
    for handler in (MediatekDevice(), MediatekGfh()):
        for data in (b"EMMC_BOOT\0\xff\xff" + bytes(2048), b"MMM\x01\x38\x00\x00\x00FILE_INFO" + bytes(200),
                     b"SPINAND!" + bytes(4000), bytes(64), b"",
                     b"SPINAND!\x01\x00\x00\x00\x10\x00\x00\x00\x00\x08\x00", b"SDMMC_BOOT\x00\xff"):  # the last two came from fuzzing
            img.write_bytes(data)
            with open(img, "rb") as f:
                assert handler.probe(f, 0, len(data)) is None


def test_truncation_fuzz_never_raises(tmp_path):
    data = (FIX / "snand_2k64.bin").read_bytes()
    rnd = random.Random(5)
    for i in range(40):
        cut = rnd.randrange(0, len(data))
        mut = bytearray(data[:cut])
        for _ in range(3):
            if mut:
                mut[rnd.randrange(len(mut))] = rnd.randrange(256)
        scan(tmp_path / str(i), bytes(mut))


NEW_SCATTER = """############################################################################################################
#  General Setting
############################################################################################################
- general: MTK_PLATFORM_CFG
  info:
    - config_version: V1.1.2
      platform: MT6765
      project: demo
      storage: EMMC
      boot_channel: MSDC_0
      block_size: 0x20000
############################################################################################################
#  Layout Setting
############################################################################################################
- partition_index: SYS0
  partition_name: preloader
  file_name: preloader_demo.bin
  is_download: true
  type: SV5_BL_BIN
  linear_start_addr: 0x0
  physical_start_addr: 0x0
  partition_size: 0x40000
  region: EMMC_BOOT1_BOOT2
  storage: HW_STORAGE_EMMC
- partition_index: SYS1
  partition_name: pgpt
  file_name: NONE
  is_download: false
  type: NORMAL_ROM
  linear_start_addr: 0x0
  partition_size: 0x80000
  region: EMMC_USER
"""

OLD_SCATTER = """PRELOADER 0x0
{
  file_name: preloader_old.bin
  partition_size: 0x40000
}
BOOTIMG 0x1000000
{
  file_name: boot.img
  partition_size: 0x1000000
}
"""


def test_new_style_scatter_file_lists_partitions(tmp_path):
    _t, meta, out = scan(tmp_path, NEW_SCATTER.encode(), "MT6765_scatter.txt")
    assert "partitions.tsv" in out
    info = meta["format_info"]
    assert info["mtk_scatter_partitions"] == 2
    assert info["mtk_scatter_files"] == ["preloader_demo.bin"]
    tsv = find(out, "partitions.tsv")[0].decode()
    assert "preloader\tpreloader_demo.bin\t0x0\t0x40000" in tsv


def test_old_style_scatter_file(tmp_path):
    parts = parse_scatter(OLD_SCATTER)
    assert [p["partition_name"] for p in parts] == ["PRELOADER", "BOOTIMG"]
    assert parts[1]["file_name"] == "boot.img" and parts[1]["linear_start_addr"] == "0x1000000"


def test_ordinary_text_is_not_a_scatter_file(tmp_path):
    img = tmp_path / "t.txt"
    img.write_bytes(b"# a comment\nhello: world\n")
    with open(img, "rb") as f:
        assert MediatekScatter().probe(f, 0, 25) is None
