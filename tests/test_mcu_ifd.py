"""Intel flash descriptor (handlers/mcu_ifd.py) against ifdtool -x of coreboot, run over the same images."""

from __future__ import annotations

import hashlib
import io
import struct
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import mcu_ifd

FIX = Path(__file__).parent / "fixtures" / "mcu" / "ifd"


def oracle(name: str) -> dict[str, str]:
    out = {}
    for line in (FIX / f"{name}.regions.sha256.txt").read_text().splitlines():
        digest, fname = line.split(None, 1)
        out[fname.strip()] = digest
    return out


def regions_of(tmp_path: Path, data: bytes):
    p = tmp_path / "flash.rom"
    p.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(p)
    got = {n.path.split("/")[-1]: hashlib.sha256(tree.blob_path(n).read_bytes()).hexdigest()
           for n in tree.nodes if n.kind == "file" and n.path.startswith("flash.rom/flashregion_")}
    return tree, got


@pytest.mark.parametrize("name", ["ifd_v1", "ifd_v2", "ifd_sig0"])
def test_regions_equal_ifdtool_extraction(tmp_path, name):
    tree, got = regions_of(tmp_path, (FIX / f"{name}.rom").read_bytes())
    assert got == oracle(name)
    root = next(n for n in tree.nodes if n.parent is None)
    assert root.fmt == "intel_ifd"


def test_v2_has_the_ec_and_platform_data_regions(tmp_path):
    _tree, got = regions_of(tmp_path, (FIX / "ifd_v2.rom").read_bytes())
    assert "flashregion_8_ec.bin" in got and "flashregion_4_platform_data.bin" in got


def test_a_truncated_image_cuts_the_last_region_and_says_so(tmp_path):
    data = (FIX / "ifd_v1.rom").read_bytes()[:0x30000]
    tree, got = regions_of(tmp_path, data)
    assert set(got) == set(oracle("ifd_v1"))
    warns = [w for n in tree.nodes for w in n.meta.get("warnings", [])]
    assert any("cut short" in w for w in warns)
    assert got["flashregion_1_bios.bin"] != oracle("ifd_v1")["flashregion_1_bios.bin"]


def test_descriptor_found_inside_a_larger_blob(tmp_path):
    data = b"\x00" * 0x2000 + (FIX / "ifd_v1.rom").read_bytes() + b"\xff" * 0x100
    p = tmp_path / "blob.bin"
    p.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(p)
    got = {n.path.split("/")[-1]: hashlib.sha256(tree.blob_path(n).read_bytes()).hexdigest()
           for n in tree.nodes if n.kind == "file" and "flashregion_" in n.path}
    assert got == oracle("ifd_v1")


def test_signature_without_a_table_is_not_a_descriptor():
    blob = bytearray(0x2000)
    blob[0x10:0x14] = mcu_ifd.SIGNATURE
    assert mcu_ifd.IntelFlashDescriptor().probe(io.BytesIO(bytes(blob)), 0, len(blob)) is None
    struct.pack_into("<II", blob, 0x14, 0x04040103, 0x00100207)  # a map but an all-zero region table
    assert mcu_ifd.IntelFlashDescriptor().probe(io.BytesIO(bytes(blob)), 0, len(blob)) is None


def test_region_outside_the_image_is_ignored():
    data = bytearray((FIX / "ifd_v1.rom").read_bytes())
    struct.pack_into("<I", data, 0x40 + 4 * 3, (0x7FFE << 16) | 0x7FF0)  # GbE far beyond the 256 KiB image
    got = mcu_ifd.parse(bytes(data[:0x1000]), 0x10, len(data))
    assert got is not None and 3 not in [i for i, _b, _s in got]
