"""Round 14 (speed): ``section_constants`` for ARM, Thumb and AArch64 decodes each distinct word once
(``analyze/armmemo.py``); the result must be the plain instruction-by-instruction sweep's, list for list."""

import random
import struct

import pytest

pytest.importorskip("capstone")

from firmbom.analyze import armmemo, code_features as cf  # noqa: E402


def _plain(sec, arch, monkeypatch):
    """The sweep of ``code_features`` with the memo switched off."""
    with monkeypatch.context() as m:
        m.setattr(armmemo, "arm_section_constants", lambda s, md: None)
        m.setattr(armmemo, "thumb_section_constants", lambda s, md: None)
        m.setattr(armmemo, "a64_section_constants", lambda s, md: None)
        return cf.section_constants(sec, arch)


def _clear():
    for memo in armmemo._MEMO.values():
        memo.clear()


def _arm_words(rng, n):
    out = []
    for _ in range(n):
        r = rng.random()
        if r < 0.15:  # movw / movt pairs on the same register
            reg = rng.randrange(13)
            imm = rng.randrange(1 << 16)
            out.append(0xE3000000 | ((imm >> 12) << 16) | (reg << 12) | (imm & 0xFFF))
            imm2 = rng.randrange(1 << 16)
            out.append(0xE3400000 | ((imm2 >> 12) << 16) | (reg << 12) | (imm2 & 0xFFF))
        elif r < 0.30:  # ldr rN, [pc, #disp]
            out.append(0xE59F0000 | (rng.randrange(13) << 12) | rng.randrange(0x1000))
        elif r < 0.40:  # b / bl
            out.append(rng.choice((0xEA000000, 0xEB000000, 0x0A000000, 0xFA000000)) | rng.randrange(1 << 24))
        elif r < 0.50:  # add/sub rd, pc, #imm (adr)
            out.append(rng.choice((0xE28F0000, 0xE24F0000)) | (rng.randrange(13) << 12) | rng.randrange(0x1000))
        elif r < 0.60:  # mov rd, #imm (rotated)
            out.append(0xE3A00000 | (rng.randrange(13) << 12) | rng.randrange(0x1000))
        else:
            out.append(rng.getrandbits(32))
    return out[:n]


def _thumb_halfwords(rng, n):
    out = []
    while len(out) < n:
        r = rng.random()
        if r < 0.12:  # it with any condition and mask
            out.append(0xBF00 | (rng.randrange(15) << 4) | rng.randrange(16))
        elif r < 0.22:  # movw / movt (32 bit)
            reg = rng.randrange(13)
            out += [rng.choice((0xF240, 0xF2C0)) | rng.randrange(16) | (rng.randrange(2) << 10),
                    (rng.randrange(8) << 12) | (reg << 8) | rng.randrange(256)]
        elif r < 0.30:  # ldr rN, [pc, #imm8*4]
            out.append(0x4800 | (rng.randrange(8) << 8) | rng.randrange(256))
        elif r < 0.36:  # add rd, pc, #imm (adr)
            out.append(0xA000 | (rng.randrange(8) << 8) | rng.randrange(256))
        elif r < 0.44:  # movs rd, #imm8 (also the filler of an IT block)
            out.append(0x2000 | (rng.randrange(8) << 8) | rng.randrange(256))
        elif r < 0.52:  # ldr.w rN, [pc, #imm12]
            out += [0xF8DF, (rng.randrange(13) << 12) | rng.randrange(0x1000)]
        elif r < 0.58:  # b.w / bl
            out += [rng.choice((0xF000, 0xF400, 0xF7FF)) | rng.randrange(0x400), 0xD000 | rng.randrange(0x1000)]
        else:
            out.append(rng.getrandbits(16))
    return out[:n]


def _a64_words(rng, n):
    out = []
    for _ in range(n):
        r = rng.random()
        if r < 0.15:  # movz / movk / movn, 32 and 64 bit
            out.append(rng.choice((0xD2800000, 0xF2800000, 0x12800000, 0x52800000, 0x72800000, 0x92800000))
                       | (rng.randrange(4) << 21) | (rng.randrange(1 << 16) << 5) | rng.randrange(31))
        elif r < 0.30:  # ldr literal
            out.append(rng.choice((0x58000000, 0x18000000, 0x98000000)) | (rng.randrange(1 << 19) << 5)
                       | rng.randrange(31))
        elif r < 0.40:  # adr / adrp
            out.append(rng.choice((0x10000000, 0x90000000)) | (rng.randrange(1 << 21) << 5) | rng.randrange(31))
        elif r < 0.50:  # b / bl / cbz
            out.append(rng.choice((0x14000000, 0x94000000, 0xB4000000)) | rng.randrange(1 << 24))
        elif r < 0.60:  # prfm literal
            out.append(0xD8000000 | (rng.randrange(1 << 19) << 5) | rng.randrange(32))
        elif r < 0.70:  # add/sub immediate
            out.append(rng.choice((0x91000000, 0xD1000000)) | (rng.randrange(1 << 12) << 10) | rng.randrange(1 << 10))
        else:
            out.append(rng.getrandbits(32))
    return out


def _check(monkeypatch, arch, data, addr):
    sec = cf.Section(addr=addr, data=data, loaded=True)
    want = _plain(sec, arch, monkeypatch)
    got = cf.section_constants(sec, arch)
    assert got == want
    mode, cs_arch = cf._cs_mode(arch)
    md = cf._cs.Cs(cs_arch, mode)
    md.detail = True
    fast = {"arm": armmemo.arm_section_constants, "thumb": armmemo.thumb_section_constants,
            "aarch64": armmemo.a64_section_constants}[arch]
    assert fast(sec, md) == want  # the memo itself answered (not the fallback)
    return want


@pytest.mark.parametrize("seed", range(6))
@pytest.mark.parametrize("addr", [0x8000, 0x10004, 0x7FFF0000, 0xFFFF0000])
def test_arm_equals_plain_sweep(monkeypatch, seed, addr):
    rng = random.Random(seed)
    words = _arm_words(rng, 3000)
    data = struct.pack("<%dI" % len(words), *words) + b"\x01\x02"  # a short tail
    _clear()
    want = _check(monkeypatch, "arm", data, addr)
    assert want  # the words carry constants
    _check(monkeypatch, "arm", data[8:], addr + 8)  # the memo is warm now


@pytest.mark.parametrize("seed", range(8))
@pytest.mark.parametrize("addr", [0x8000, 0x10002, 0x7FFF0000, 0xFFFF0000])
def test_thumb_equals_plain_sweep(monkeypatch, seed, addr):
    rng = random.Random(100 + seed)
    hws = _thumb_halfwords(rng, 6000)
    data = struct.pack("<%dH" % len(hws), *hws) + b"\x07"
    _clear()
    want = _check(monkeypatch, "thumb", data, addr)
    assert want
    _check(monkeypatch, "thumb", data[6:], addr + 6)


def test_thumb_it_blocks_and_calls_across_chunk_edges(monkeypatch):
    """Sections longer than one Capstone call (SWEEP_CHUNK), with an ``it`` block and 32-bit units placed on and around
    the chunk edge, and runs of nested ``it``."""
    rng = random.Random(7)
    chunk = cf.SWEEP_CHUNK // 2
    for shift in range(-6, 7):
        hws = [0x2001] * (chunk * 2 + 40)
        at = chunk + shift
        hws[at] = 0xBF08  # it eq
        hws[at + 1] = 0xF240  # movw (two halfwords)
        hws[at + 2] = 0x1234
        hws[at + 3] = 0xF2C0  # movt
        hws[at + 4] = 0x5678
        hws[at + 6] = 0xBF04
        hws[at + 7] = 0xBF01
        hws[at + 8] = 0xBF0F
        for k in range(10):
            hws[at + 20 + k] = rng.choice((0xBF08, 0xBF04, 0xBF02, 0xBF01, 0xBFE1, 0x2001))
        data = struct.pack("<%dH" % len(hws), *hws)
        _clear()
        _check(monkeypatch, "thumb", data, 0x20000)
        _check(monkeypatch, "thumb", data, 0x20002)


def test_thumb_it_effect_reaches_four_instructions(monkeypatch):
    """Every ``it`` halfword followed by plain ones, and two ``it`` in a row at every distance."""
    base = [0x2001] * 8
    hws = []
    for hw in range(0xBF00, 0xC000):
        hws += [hw] + base
    for a in (0xBF08, 0xBF04, 0xBF02, 0xBF01):
        for b in (0xBF08, 0xBF04, 0xBF02, 0xBF01):
            for gap in range(5):
                hws += [a] + [0x2001] * gap + [b] + [0x2001] * 6
    data = struct.pack("<%dH" % len(hws), *hws)
    _clear()
    _check(monkeypatch, "thumb", data, 0x1000)


@pytest.mark.parametrize("seed", range(6))
@pytest.mark.parametrize("addr", [0x400000, 0x10000008, 0xFFFFF000])
def test_aarch64_equals_plain_sweep(monkeypatch, seed, addr):
    rng = random.Random(200 + seed)
    words = _a64_words(rng, 3000)
    data = struct.pack("<%dI" % len(words), *words) + b"\x00"
    _clear()
    want = _check(monkeypatch, "aarch64", data, addr)
    assert want
    _check(monkeypatch, "aarch64", data[16:], addr + 16)


def test_odd_or_huge_section_addresses_keep_the_plain_sweep(monkeypatch):
    words = _arm_words(random.Random(3), 200)
    data = struct.pack("<%dI" % len(words), *words)
    md = cf._cs.Cs(*reversed(cf._cs_mode("arm")))
    md.detail = True
    for addr in (0x8002, 0xFFFFFF00, -4):
        sec = cf.Section(addr=addr, data=data, loaded=True)
        assert armmemo.arm_section_constants(sec, md) is None
    thumb = cf._cs.Cs(*reversed(cf._cs_mode("thumb")))
    assert armmemo.thumb_section_constants(cf.Section(addr=0x8001, data=data, loaded=True), thumb) is None
    a64 = cf._cs.Cs(*reversed(cf._cs_mode("aarch64")))
    assert armmemo.a64_section_constants(cf.Section(addr=1 << 41, data=data, loaded=True), a64) is None


def test_address_dependent_words_are_decoded_where_they_sit(monkeypatch):
    """Words whose decoded immediates move with the address are not memoised."""
    rng = random.Random(11)
    words = [0xE28F0000 | rng.randrange(0x1000) for _ in range(500)] + _arm_words(rng, 500)
    data = struct.pack("<%dI" % len(words), *words)
    _clear()
    _check(monkeypatch, "arm", data, 0x9000)
    _check(monkeypatch, "arm", data, 0x30000)
