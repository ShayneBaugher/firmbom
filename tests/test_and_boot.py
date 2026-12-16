"""Android boot, recovery and init_boot images (and_boot.py), headers v0, v1 and v4.

The images were built with AOSP ``mkbootimg.py`` (tests/fixtures/and/README.md); the expected sizes, load addresses
and strings are what ``unpack_bootimg.py`` printed for them.
"""

from __future__ import annotations

import os
import struct
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import and_boot
from firmbom.extract.handlers import and_boot

FX = Path(__file__).parent / "fixtures" / "and"


def _scan(tmp_path: Path, data: bytes, name: str = "boot.img"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w").scan(src)


def _parts(tree) -> dict[str, int]:
    return {n.path.split("/")[-1]: n.size for n in tree.nodes if n.path.count("/") == 1 and n.kind == "file"}


def test_v0_with_second_stage_and_extra_cmdline(tmp_path):
    tree = _scan(tmp_path, (FX / "acme_boot_v0.img").read_bytes())
    root = tree.nodes[0]
    assert root.fmt == "android-boot"
    info = root.meta["format_info"]
    assert info["header_version"] == 0 and info["page_size"] == 2048 and info["name"] == "acmeboard"
    assert info["os_version"] == "9.0.0" and info["os_patch_level"] == "2025-06"
    assert info["load_addresses"] == {"kernel": "0x10008000", "ramdisk": "0x11000000", "second": "0x10f00000",
                                      "tags": "0x10000100"}
    assert info["cmdline"].startswith("console=ttyS0 androidboot.acme_option_001=1")
    assert info["extra_cmdline"].startswith("option_017=1") and info["extra_cmdline"].strip().endswith("option_025=1")
    assert info["id_verified"] is True and info["image_kind"] == "boot"
    assert _parts(tree) == {"kernel": 6002, "ramdisk": 244, "second": 3000}


def test_v1_recovery_image_has_a_dt_table(tmp_path):
    tree = _scan(tmp_path, (FX / "acme_recovery_v1.img").read_bytes(), "recovery.img")
    root = tree.nodes[0]
    info = root.meta["format_info"]
    assert info["header_version"] == 1 and info["os_patch_level"] == "2026-01" and info["id_verified"] is True
    assert _parts(tree)["recovery_dtbo"] == 592
    dtbo = next(n for n in tree.nodes if n.path.endswith("/recovery_dtbo"))
    assert dtbo.fmt == "dt-table"


def test_id_mismatch_is_recorded_not_fatal(tmp_path):
    data = bytearray((FX / "acme_boot_v0.img").read_bytes())
    data[2048 + 100] ^= 0xFF  # a kernel byte: the SHA-1 in the header no longer matches
    tree = _scan(tmp_path, bytes(data))
    assert tree.nodes[0].fmt == "android-boot"
    assert tree.nodes[0].meta["format_info"]["id_verified"] is False
    assert _parts(tree)["kernel"] == 6002


def test_v4_boot_signature_is_emitted(tmp_path):
    tree = _scan(tmp_path, (FX / "acme_boot_v4.img").read_bytes())
    info = tree.nodes[0].meta["format_info"]
    assert info["header_version"] == 4 and info["os_version"] == "14.0.0" and info["page_size"] == 4096
    assert _parts(tree) == {"kernel": 6002, "ramdisk": 244, "boot_signature": 4096}
    assert "id_verified" not in info  # v3 and v4 headers carry no id


def test_init_boot_has_a_ramdisk_and_no_kernel(tmp_path):
    tree = _scan(tmp_path, (FX / "acme_init_boot_v4.img").read_bytes(), "init_boot.img")
    root = tree.nodes[0]
    assert root.fmt == "android-boot"
    assert root.meta["format_info"]["image_kind"] == "init_boot"
    assert _parts(tree) == {"ramdisk": 244}
    # the ramdisk is a gzip'd cpio archive, which the engine opens in turn
    assert any(n.path.endswith("/ramdisk/ramdisk.out") or "/ramdisk/" in n.path for n in tree.nodes)


def test_images_that_are_not_boot_images(tmp_path):
    good = bytearray((FX / "acme_boot_v0.img").read_bytes())
    # neither kernel nor ramdisk
    bad = bytearray(good)
    struct.pack_into("<II", bad, 8, 0, 0)
    struct.pack_into("<I", bad, 16, 0)
    assert _scan(tmp_path / "a", bytes(bad)).nodes[0].fmt != "android-boot"
    # an absurd kernel size
    bad = bytearray(good)
    struct.pack_into("<I", bad, 8, 0x7FFFFFFF)
    assert _scan(tmp_path / "b", bytes(bad)).nodes[0].fmt != "android-boot"
    # an impossible page size
    bad = bytearray(good)
    struct.pack_into("<I", bad, 36, 1000)
    assert _scan(tmp_path / "c", bytes(bad)).nodes[0].fmt != "android-boot"
    # a header version from the future, and a v3 header with a wrong header size (the older reader would still take
    # both for a v3 image; this one declines, so they are checked on the parser)
    bad = bytearray(good)
    struct.pack_into("<I", bad, 40, 99)
    assert and_boot.parse(bytes(bad)) is None
    bad = bytearray((FX / "acme_boot_v4.img").read_bytes())
    struct.pack_into("<I", bad, 20, 1234)
    assert and_boot.parse(bytes(bad)) is None
    # random data behind the magic
    assert _scan(tmp_path / "f", b"ANDROID!" + os.urandom(6000)).nodes[0].fmt != "android-boot"


def test_truncated_image_is_not_a_boot_image(tmp_path):
    data = (FX / "acme_boot_v0.img").read_bytes()
    assert _scan(tmp_path, data[:2048 + 1000]).nodes[0].fmt != "android-boot"  # the kernel is cut short
