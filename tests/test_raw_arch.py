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


def test_cortex_m_reserved_vectors_filled_by_the_vendor():
    # Silicon Labs EFR32: the default handler in vectors 7-10, the ApplicationProperties address in vector 13
    t = bytearray(cm_table())
    default = struct.unpack_from("<I", t, 12 * 4)[0]
    for i in (7, 8, 9, 10):
        struct.pack_into("<I", t, i * 4, default)
    struct.pack_into("<I", t, 13 * 4, 0x0800_0E64)
    assert cortex_m(bytes(t))["architecture"] == "arm cortex-m (armv7-m)"
    for slot, value in ((8, default + 0x40), (13, 0x2000_0100)):  # an unnamed handler; a pointer to RAM
        bad = bytearray(t)
        struct.pack_into("<I", bad, slot * 4, value)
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

def _avr(n: int = 19, size: int = 4000) -> bytes:
    """An rjmp vector table: reset to 0x22, every other vector to one default handler at word 0x32."""
    words = [0xC000 | (0x22 - 1)] + [0xC000 | ((0x32 - (i + 1)) & 0x0FFF) for i in range(1, n)]
    return struct.pack(f"<{n}H", *words) + bytes([0x11, 0x24]) * ((size - 2 * n) // 2)


def _stm8(entries: int = 25) -> bytes:
    vec = [0x88A7] + [0, 0, 0, 0, 0x8953, 0, 0x8960] + [0] * (entries - 8)
    return b"".join(b"\x82" + a.to_bytes(3, "big") for a in vec) + bytes.fromhex("cc88ecae0098") * 200


def test_coprocessor_images_without_executable_format():
    """MikroTik ships its PoE, fan and switch controllers' firmware as bare images in /etc: AVR and STM8 vector
    tables, Cortex-M tables behind a 64-byte header stating the payload length (a SysTick handler in SRAM),
    and MIPS RouterBOOT images known by their function returns."""
    from firmbom.analyze.raw_arch import avr_vectors, identify_code, mips_code, stm8_vectors
    a = avr_vectors(_avr())
    assert a["architecture"] == "avr" and a["reset_handler"] == "0x0044" and a["irq_vectors"] == "18"
    assert avr_vectors(_avr(n=6)) is None  # too few vectors
    s = identify_code(bytes(64) + _stm8())
    assert s["architecture"] == "stm8" and s["header_bytes"] == "64" and s["reset_handler"] == "0x0088a7"
    assert stm8_vectors(b"\x82" + bytes(3) + _stm8()[4:]) is None  # reset vector must point into flash
    w = struct.unpack("<16I", cm_table(v7=False)[:64])
    payload = struct.pack("<16I", *w[:15], 0x2000_04F9) + bytes(4096)  # SysTick running from SRAM
    assert cortex_m(payload) is not None
    header = struct.pack("<II", 0x40, len(payload)) + b"CCR2016".ljust(56, b"\0")
    c = identify_code(header + payload)
    assert c["architecture"] == "arm cortex-m (armv6-m)" and c["header_bytes"] == "64"
    assert identify_code(struct.pack("<II", 0x40, 5) + bytes(56) + payload) is None  # length not the payload's
    mips = (bytes.fromhex("27bdffe8afbf0014") + bytes.fromhex("03e0000800000000") + bytes(48)) * 9
    assert mips_code(mips)["endianness"] == "big"
    assert mips_code(bytes.fromhex("03e00008") * 3 + bytes(100)) is None
    rng = random.Random(11)
    assert not any(identify_code(bytes(rng.getrandbits(8) for _ in range(4096))) for _ in range(300))


def test_coprocessor_firmware_in_a_file_system_is_a_firmware_component(tmp_path: Path):
    from test_build_paths import _tar
    mips = (bytes.fromhex("27bdffe8afbf0014") + bytes.fromhex("03e0000800000000") + bytes(48)) * 64
    img = tmp_path / "fw.tar"
    _tar(img, {"/etc/qca9531-7.16.2.fwf": b"0359" + bytes(28) + mips, "/etc/poeio.atflash": _avr(),
               "/etc/notes.dat": bytes(range(256)) * 16})
    r = scan(img, tmp_path / "w", isolate=False)
    fw = [c for c in r.components if c.type == "firmware"]
    files = {f.rsplit("/", 1)[-1] for c in fw for f in c.files}
    assert files == {"qca9531-7.16.2.fwf", "poeio.atflash"}, [(c.name, c.type, c.files) for c in r.components]
    assert "avr" in fw[0].properties["firmbom:code_architectures"]
