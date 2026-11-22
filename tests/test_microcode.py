"""Intel microcode updates: checksum-validated headers, bundled per directory or firmware file."""

from __future__ import annotations

import struct
from pathlib import Path

from firmbom.analyze.microcode import find_updates
from firmbom.scan import scan

from test_build_paths import _tar


def _update(cpuid: int, rev: int, date: int, pf: int = 0x12, data_size: int = 2000, corrupt: bool = False) -> bytes:
    total = 48 + data_size
    body = bytes((i * 7 + rev) & 0xFF for i in range(data_size))
    hdr = [1, rev, date, cpuid, 0, 1, pf, data_size, total, 0, 0, 0]
    raw = struct.pack("<12I", *hdr) + body
    s = sum(struct.unpack(f"<{total // 4}I", raw)) & 0xFFFFFFFF
    hdr[4] = (-s) & 0xFFFFFFFF
    if corrupt:
        hdr[4] ^= 1
    return struct.pack("<12I", *hdr) + body


def test_find_updates_checks_checksum_and_alignment():
    good = _update(0x906EA, 0xF4, 0x02152023)
    bad = _update(0x806EC, 0xF6, 0x03012023, corrupt=True)
    buf = b"\0" * 32 + good + bad + b"\x01" + good  # last copy misaligned
    ups = find_updates(buf)
    assert [(u["cpuid"], u["revision"], u["date"], u["offset"]) for u in ups] == [(0x906EA, 0xF4, "2023-02-15", 32)]


def _amd_container(*patches: tuple[int, int, int, int]) -> bytes:
    """patches: (installed cpuid, equiv id, patch level, data_code)."""
    table = b"".join(struct.pack("<3I2H", cpu, 0, 0, eq, 0) for cpu, eq, _l, _d in patches) + b"\0" * 16
    out = struct.pack("<3I", 0x00414D44, 0, len(table)) + table
    for _cpu, eq, level, code in patches:
        patch = struct.pack("<2I", code, level) + b"\0" * 16 + struct.pack("<H", eq) + b"\0" * 38 + b"\x5a" * 64
        out += struct.pack("<2I", 1, len(patch)) + patch
    return out


def test_amd_container_patches(tmp_path: Path):
    img = tmp_path / "fw.tar"
    _tar(img, {"/lib/firmware/amd-ucode/microcode_amd_fam17h.bin":
               _amd_container((0x00830F10, 0x8310, 0x0830107C, 0x20230719), (0x00800F82, 0x8082, 0x0800820E, 0x20220304))})
    comps = [c for c in scan(img, tmp_path / "w", isolate=False).components if c.name == "amd-microcode"]
    assert len(comps) == 1
    c = comps[0]
    assert c.version == "20230719" and c.supplier == "Advanced Micro Devices, Inc."
    assert c.properties["firmbom:microcode_list"] == (
        "cpuid 0x00800f82 patch 0x0800820e 2022-03-04; cpuid 0x00830f10 patch 0x0830107c 2023-07-19")


def test_microcode_bundles(tmp_path: Path):
    img = tmp_path / "fw.tar"
    _tar(img, {
        "/lib/firmware/intel-ucode/06-9e-0a": _update(0x906EA, 0xF4, 0x02152023),
        "/lib/firmware/intel-ucode/06-8e-0c": _update(0x806EC, 0xF6, 0x05102024, pf=0x94),
        "/usr/share/doc/random.bin": _update(0x906EA, 0xF4, 0x02152023, data_size=2016),
    })
    comps = [c for c in scan(img, tmp_path / "w", isolate=False).components if c.name == "intel-microcode"]
    assert len(comps) == 1
    c = comps[0]
    assert c.version == "20240510" and c.supplier == "Intel Corporation"
    assert c.properties["firmbom:microcode_updates"] == "2"
    assert "cpuid 0x806ec pf 0x94 rev 0xf6 2024-05-10" in c.properties["firmbom:microcode_list"]
