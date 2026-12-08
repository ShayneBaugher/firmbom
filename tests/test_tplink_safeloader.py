"""TP-Link safeloader images: the text partition table at 0x1014 and partition data at base + 0x1014 (each
partition has a 0x1014-byte header at its base). The image is invented (Acme) and built at run time; the layout
follows the public images that were checked."""

from __future__ import annotations

import io
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.tplink_images import PART_SHIFT, TABLE_OFF, SafeLoader


def _image() -> tuple[bytes, dict[str, bytes]]:
    parts = {
        "fs-uboot": b"Acme boot loader\n" * 40,
        "os-image": b"Acme kernel " * 90,
        "file-system": b"hsqs" + b"Acme root filesystem payload " * 60,
        "soft-version": b"soft_ver:1.0.0 Acme\n",
    }
    layout = {"partition-table": (0x800, 0x800), "fs-uboot": (0x1000, len(parts["fs-uboot"])),
              "os-image": (0x4000, len(parts["os-image"])), "file-system": (0x8000, len(parts["file-system"])),
              "soft-version": (0x20000, len(parts["soft-version"]))}
    table = "".join(f"fwup-ptn {n} base 0x{b:05x} size 0x{s:05x}\t\r\n" for n, (b, s) in layout.items())
    end = max(b + PART_SHIFT + s for b, s in layout.values())
    img = bytearray(end)
    img[:0x14] = b"\xff" * 0x14
    img[TABLE_OFF:TABLE_OFF + len(table)] = table.encode("ascii")
    for name, data in parts.items():
        base = layout[name][0]
        img[base + PART_SHIFT:base + PART_SHIFT + len(data)] = data
    return bytes(img), parts


def test_table_is_matched_and_the_claimed_length_covers_the_partitions():
    img, parts = _image()
    h = SafeLoader()
    m = h.probe(io.BytesIO(img), 0, len(img))
    assert m is not None and m.length == len(img)
    fs_end = 0x8000 + PART_SHIFT + len(parts["file-system"])
    cut = img[:fs_end - 100]  # file-system runs past the end: its data is truncated, the claim ends at the image
    m = h.probe(io.BytesIO(cut), 0, len(cut))
    assert m is not None and m.length == len(cut)
    assert h.probe(io.BytesIO(img[:0x1000]), 0, 0x1000) is None  # no table


def test_partitions_are_emitted_by_name(tmp_path: Path):
    img, parts = _image()
    path = tmp_path / "acme-safeloader.bin"
    path.write_bytes(img)
    tree = Extractor(tmp_path / "work").scan(path)
    by_name = {n.path.rsplit("/", 1)[-1]: n for n in tree.nodes if n.path.endswith(".bin")}
    for name in ("fs-uboot.bin", "os-image.bin", "file-system.bin", "soft-version.bin"):
        assert name in by_name, sorted(by_name)
    assert tree.blob_path(by_name["os-image.bin"]).read_bytes() == parts["os-image"]
    assert tree.blob_path(by_name["file-system.bin"]).read_bytes() == parts["file-system"]
