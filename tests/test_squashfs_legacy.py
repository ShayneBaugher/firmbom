"""squashfs v3 and vendor-magic images are recognised and reported when nothing can read them."""

from __future__ import annotations

import shutil
import struct
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor


def _sb(magic: bytes, major: int, endian: str = "<", size: int = 8192) -> bytes:
    sb = bytearray(magic + bytes(115))
    struct.pack_into(endian + "II", sb, 4, 12, size)  # inodes, bytes_used
    struct.pack_into(endian + "HH", sb, 28, major, 0)
    if major == 3:
        struct.pack_into(endian + "Q", sb, 63, size)  # 3.x states its size in the 64-bit field
    return bytes(sb) + bytes(size - len(sb))


@pytest.mark.skipif(shutil.which("unsquashfs") or shutil.which("sasquatch"), reason="a tool would try to read it")
@pytest.mark.parametrize("magic,major,endian", [(b"hsqs", 3, "<"), (b"sqsh", 3, ">"), (b"shsq", 3, "<"),
                                                 (b"sqlz", 3, "<")])
def test_legacy_image_at_offset_zero_is_reported(tmp_path: Path, magic, major, endian):
    img = tmp_path / "rootfs.sqfs"
    img.write_bytes(_sb(magic, major, endian))
    tree = Extractor(tmp_path / "w").scan(img)
    assert any("squashfs v3" in u["reason"] for u in tree.stats.unextracted_containers) or any(
        "squashfs v3" in e["error"] for e in tree.stats.errors), (tree.stats.unextracted_containers, tree.stats.errors)


@pytest.mark.skipif(shutil.which("unsquashfs") or shutil.which("sasquatch"), reason="a tool would try to read it")
def test_legacy_image_carved_from_a_blob_is_reported(tmp_path: Path):
    img = tmp_path / "fw.bin"
    img.write_bytes(b"HDR!" * 64 + _sb(b"hsqs", 3) + bytes(512))
    tree = Extractor(tmp_path / "w").scan(img)
    assert any("squashfs v3" in f["reason"] for f in tree.stats.carve_failures), tree.stats.carve_failures


def test_version_4_is_left_to_the_main_handler(tmp_path: Path):
    from firmbom.extract.registry import by_name
    legacy = by_name("squashfs-legacy")
    img = tmp_path / "v4.sqfs"
    img.write_bytes(_sb(b"hsqs", 4))
    with open(img, "rb") as f:
        assert legacy.probe(f, 0, img.stat().st_size) is None
