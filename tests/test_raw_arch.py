"""Headerless firmware: the CPU is identified from the structure it reads at reset."""

from __future__ import annotations

import random
import struct
from pathlib import Path

from firmbom.analyze.raw_arch import arm_vectors, cortex_m, identify_raw, mpc5xxx_rchw, tricore_bmhd
from firmbom.scan import scan


def cm_table(v7: bool = True, irqs: int = 10, base: int = 0x0800_0000, lpc: bool = False) -> bytes:
    h = base + 0x201
    w = [0x2002_0000, base + 0x1C1, h, h + 2]
    w += [h + 4, h + 6, h + 8] if v7 else [0, 0, 0]
    w += [0, 0, 0, 0, h + 10, (h + 12) if v7 else 0, 0, h + 14, h + 16]
    if lpc:
        w[7] = (-sum(w[:7])) & 0xFFFF_FFFF
    w += [h] * irqs + [0xDEAD_BEEF]
    return struct.pack(f"<{len(w)}I", *w) + b"\x00" * 4096


def test_cortex_m():
    i = cortex_m(cm_table())
    assert i["architecture"] == "arm cortex-m (armv7-m)" and i["load_address"] == "0x08000000"
    assert i["reset_handler"] == "0x080001c0" and i["irq_vectors"] == "10" and i["initial_sp"] == "0x20020000"
    assert cortex_m(cm_table(v7=False, base=0))["architecture"] == "arm cortex-m (armv6-m)"
    assert cortex_m(cm_table(lpc=True, base=0))["boot_checksum"] == "nxp-lpc vector checksum"
    bad = bytearray(cm_table())
    bad[4:8] = struct.pack("<I", 0x0800_01C0)  # even reset handler: not Thumb
    assert cortex_m(bytes(bad)) is None
    bad = bytearray(cm_table())
    bad[32:36] = b"\x01\x00\x00\x00"  # reserved vector 8 set
    assert cortex_m(bytes(bad)) is None


def test_arm_tricore_ppc():
    ldr = struct.pack("<8I", *([0xE59FF018] * 5 + [0xE1A00000] + [0xE59FF018, 0xE59FF014]))
    assert arm_vectors(ldr)["endianness"] == "little"
    assert arm_vectors(struct.pack(">8I", *struct.unpack("<8I", ldr)))["endianness"] == "big"
    assert arm_vectors(struct.pack("<8I", *[0xEAFFFFFE] * 8)) is None  # a table of "b ." stubs
    bmhd = struct.pack("<HHIII", 0x0370, 0xB359, 0xA000_0020, 0x1234_5678, 0xEDCB_A987) + b"\x00" * 16
    t = tricore_bmhd(bmhd)
    assert t["entry_point"] == "0xa0000020" and "TC3xx" in t["boot_structure"]
    assert tricore_bmhd(bmhd[:8] + b"\x00" * 24) is None  # CRC pair does not complement
    p = mpc5xxx_rchw(b"\x01\x5a\x00\x00" + struct.pack(">I", 0x0000_1000))
    assert p["isa"] == "ppc-vle" and p["entry_point"] == "0x00001000"
    assert mpc5xxx_rchw(b"\x00\x5a\x00\x00" + struct.pack(">I", 0x0000_1002)) is None  # Book E code is 4-aligned


def test_random_data_is_not_identified():
    rng = random.Random(7)
    hits = sum(1 for _ in range(20000) if identify_raw(bytes(rng.getrandbits(8) for _ in range(96))))
    assert hits == 0
    assert identify_raw(b"\x00" * 4096) is None and identify_raw(b"\xff" * 4096) is None


def test_scan_reports_root_architecture(tmp_path: Path):
    img = tmp_path / "app.bin"
    img.write_bytes(cm_table(irqs=82))
    r = scan(img, tmp_path / "w", isolate=False)
    assert r.root.properties["firmbom:cpu_architecture"] == "arm cortex-m (armv7-m)"
    assert r.root.properties["firmbom:load_address"] == "0x08000000"
    assert r.root.properties["firmbom:irq_vectors"] == "82"
    assert "armv7-m" in r.info["raw_architectures"]


def test_odd_lengths_never_raise():
    t = cm_table(irqs=4)
    for n in range(0, 300):
        identify_raw(t[:n])
    assert cortex_m(t[:67])["irq_vectors"] == "0"

def test_msp430_from_ti_txt(tmp_path: Path):
    from firmbom.analyze.raw_arch import msp430_vectors

    seg = bytearray(b"\xff" * 0x1000)  # 0xF000-0xFFFF
    seg[0:8] = bytes.fromhex("31400024b01208f0")  # mov #0x2400, sp; call #0xf008
    vt = [0xFFFF] * 16
    vt[-1] = 0xF000  # reset
    vt[5] = 0xF004
    seg[0xFE0:0x1000] = struct.pack("<16H", *vt)
    assert msp430_vectors(bytes(seg), 0xF000)["reset_handler"] == "0xf000"
    assert msp430_vectors(bytes(seg), 0xE000) is None  # does not reach 0xFFFF
    lines = ["@F000"] + [" ".join(f"{b:02X}" for b in seg[i:i + 16]) for i in range(0, len(seg), 16)] + ["q"]
    img = tmp_path / "fw.txt"
    img.write_text("\n".join(lines) + "\n")
    r = scan(img, tmp_path / "w", isolate=False)
    assert r.root.properties["firmbom:cpu_architecture"] == "msp430"