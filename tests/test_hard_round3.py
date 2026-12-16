"""Crashes found by `python -m bench.fuzzall` in round 3, each with the input that raised."""

from __future__ import annotations

from pathlib import Path

from test_cod_support import root_warnings, scan_bytes

FOUND = Path(__file__).parent / "fixtures" / "hard" / "found"


def test_vendor_boot_with_a_cut_ramdisk_table_warns_instead_of_raising(tmp_path):
    data = (FOUND / "vendor-boot-cut-table.bin").read_bytes()
    tree = scan_bytes(tmp_path, "vendor_boot.img", data)
    assert tree.nodes[0].fmt == "vendor-boot"
    assert any("table cut short" in w for w in root_warnings(tree))
    assert not any("IndexError" in w or "struct.error" in w or "unpack_from" in w for w in root_warnings(tree))
