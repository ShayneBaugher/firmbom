"""Constant extraction from machine code (firmbom.analyze.code_features).

The byte sequences are hand-written encodings of a few instructions per architecture; each test states the
instruction pair it encodes. Tests skip cleanly when the optional Capstone dependency is absent. The no-Capstone
path is tested without Capstone (monkeypatched), so it runs everywhere.
"""

from __future__ import annotations

import pytest

from firmbom.analyze import code_features as cf

needs_capstone = pytest.mark.skipif(not cf.HAVE_CAPSTONE, reason="capstone is not installed")


def _consts(arch: str, hexbytes: str, base: int = 0x1000) -> list[tuple[int, int]]:
    sec = cf.Section(addr=base, data=bytes.fromhex(hexbytes), loaded=True)
    return cf.section_constants(sec, arch)


@needs_capstone
def test_arm_movw_movt_pair_rejoins_the_constant():
    # movw r0, #0x1234 ; movt r0, #0x5678 (ARM mode)
    got = _consts("arm", "340201e3" "780645e3")
    assert (0x1004, 0x56781234) in got


@needs_capstone
def test_thumb2_movw_movt_pair_rejoins_the_constant():
    # movw r0, #0x1234 ; movt r0, #0x5678 (Thumb-2 T3 encodings)
    got = _consts("thumb", "41f23420" "c5f27860")
    assert (0x1004, 0x56781234) in got


@needs_capstone
def test_mips_big_endian_lui_ori_rejoins_the_constant():
    # lui $t0, 0x1234 ; ori $t0, $t0, 0x5678
    got = _consts("mipseb", "3c081234" "35085678")
    assert (0x1004, 0x12345678) in got


@needs_capstone
def test_mips_little_endian_lui_addiu_sign_extends_the_low_half():
    # lui $t0, 0x1234 ; addiu $t0, $t0, -1  -> 0x1234_0000 - 1
    got = _consts("mipsel", "3412083c" "ffff0825")
    assert (0x1004, 0x1233FFFF) in got


@needs_capstone
def test_x86_64_movabs_immediate():
    # movabs rax, 0x123456789
    got = _consts("x86_64", "48b8" "8967452301000000")
    assert (0x1000, 0x123456789) in got


@needs_capstone
def test_aarch64_movz_movk_chain_rejoins_the_constant():
    # movz x0, #0x1234 ; movk x0, #0x5678, lsl #16
    got = _consts("aarch64", "804682d2" "00cfaaf2")
    assert (0x1004, 0x56781234) in got


@needs_capstone
def test_riscv64_lui_addi_rejoins_the_constant():
    # lui a0, 0x3125 ; addi a0, a0, 0x678
    got = _consts("riscv64", "37551203" "13058567")
    assert (0x1004, 0x3125678) in got


@needs_capstone
def test_dull_constants_are_dropped_by_the_filter():
    bits = 32
    assert not cf.keep_value(0xFFFFFFFF, bits)  # all-ones mask
    assert not cf.keep_value(0x0000FFFF, bits)  # low-ones mask
    assert not cf.keep_value(0x10000, bits)  # power of two
    assert not cf.keep_value(0x80000000, bits)  # power of two
    assert not cf.keep_value(0x1234, bits)  # below 0x10000
    assert not cf.keep_value(0x01010101, bits)  # two distinct bytes
    assert not cf.keep_value(0xFFFFFF80, bits)  # sign-extended small number: two distinct bytes
    assert cf.keep_value(0x12345678, bits)


def test_addresses_inside_the_image_are_dropped():
    span = (0x10000, 0x20000)
    assert not cf.keep_value(0x12345, 32, span)  # an image address: not a constant of the library
    assert cf.keep_value(0x12345, 32)  # the same value without the image span is kept


def test_no_capstone_path_says_so(monkeypatch):
    monkeypatch.setattr(cf, "HAVE_CAPSTONE", False)
    assert cf.available() is False
    with pytest.raises(cf.CapstoneMissing):
        cf.extract(object())
    with pytest.raises(cf.CapstoneMissing):
        cf.section_constants(cf.Section(addr=0, data=b"\0" * 8, loaded=False), "x86_64")


def test_no_capstone_detector_records_the_capability(monkeypatch):
    from firmbom.analyze.detectors import code_match

    monkeypatch.setattr(cf, "HAVE_CAPSTONE", False)

    class _Facts:
        def __init__(self):
            self.optional_capabilities: dict = {}
            self.code_packs: list = []

    facts = _Facts()
    out = code_match.detect_code_match(None, facts)
    assert out == []
    assert facts.optional_capabilities["code_match"]["status"] == "unavailable"


def test_arch_keys_follow_the_elf_machine():
    assert cf.arch_keys(40, 32, False) == ["arm", "thumb"]
    assert cf.arch_keys(8, 32, True) == ["mipseb"]
    assert cf.arch_keys(8, 32, False) == ["mipsel"]
    assert cf.arch_keys(62, 64, False) == ["x86_64"]
    assert cf.arch_keys(183, 64, False) == ["aarch64"]
    assert cf.arch_keys(243, 64, False) == ["riscv64"]
    assert cf.arch_keys(20, 32, True) == []  # PowerPC: no decoding here
