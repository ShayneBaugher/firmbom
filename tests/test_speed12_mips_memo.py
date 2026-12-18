"""MIPS sweep with each distinct word decoded once (code_features._mips_section_constants) gives exactly what the
instruction-by-instruction sweep gives, at any section address, for both byte orders."""

import random
import struct

import pytest

from firmbom.analyze import code_features as cf

pytestmark = pytest.mark.skipif(not cf.HAVE_CAPSTONE, reason="capstone is not installed")


def _words(seed: str, count: int = 6000) -> list[int]:
    """Words of the instructions that matter (lui, ori, addiu, branches, jumps, loads, logic) with random fields,
    next to fully random words, repeated as real code repeats."""
    rng = random.Random(seed)
    ops = [0x0F, 0x0D, 0x09, 0x03, 0x02, 0x04, 0x05, 0x06, 0x07, 0x01, 0x23, 0x2B, 0x0C, 0x0A, 0x0B, 0x00, 0x11, 0x3F]
    out = []
    for _ in range(count):
        r = rng.random()
        if r < 0.15:
            out.append(rng.getrandbits(32))
        elif r < 0.35 and out:
            out.append(out[rng.randrange(len(out))])  # a repeated word
        else:
            out.append(rng.choice(ops) << 26 | rng.getrandbits(26))
    return out


@pytest.mark.parametrize("arch", ["mipseb", "mipsel"])
@pytest.mark.parametrize("addr", [0x400000, 0x1A0BC, 0x0FFFFF00, 0x0FFFFFF8, 0x10000000, 0x7FFFF000, 0xFFFFF000])
def test_memo_equals_the_plain_sweep(arch, addr, monkeypatch):
    fmt = ">%dI" if arch == "mipseb" else "<%dI"
    words = _words(f"{arch}-{addr}")
    sec = cf.Section(addr=addr, data=struct.pack(fmt % len(words), *words) + b"\x01\x02", loaded=True)
    cf._MIPS_MEMO[arch].clear()
    memo = cf.section_constants(sec, arch)
    cf._MIPS_MEMO[arch].clear()
    monkeypatch.setattr(cf, "_mips_section_constants", lambda *a: None)
    plain = cf.section_constants(sec, arch)
    assert memo == plain
    assert len(plain) > 500


def test_a_second_section_reuses_the_words_and_still_agrees(monkeypatch):
    fmt = ">%dI"
    a = struct.pack(fmt % 3000, *_words("one", 3000))
    b = struct.pack(fmt % 3000, *_words("one", 3000)[500:] + _words("two", 500))
    cf._MIPS_MEMO["mipseb"].clear()
    first = [cf.section_constants(cf.Section(addr=x, data=d, loaded=True), "mipseb")
             for x, d in ((0x400000, a), (0x900000, b))]
    monkeypatch.setattr(cf, "_mips_section_constants", lambda *a: None)
    plain = [cf.section_constants(cf.Section(addr=x, data=d, loaded=True), "mipseb")
             for x, d in ((0x400000, a), (0x900000, b))]
    assert first == plain


def test_an_address_dependent_word_falls_back_to_the_plain_sweep(monkeypatch):
    sec = cf.Section(addr=0x400000, data=struct.pack(">4I", 0x3C041234, 0x34840005, 0x0C100000, 0x10000003), loaded=True)

    def boom(*a, **k):
        raise cf._AddressDependent

    monkeypatch.setattr(cf, "_mips_learn", boom)
    cf._MIPS_MEMO["mipseb"].clear()
    got = cf.section_constants(sec, "mipseb")
    monkeypatch.setattr(cf, "_mips_section_constants", lambda *a: None)
    assert got == cf.section_constants(sec, "mipseb")
