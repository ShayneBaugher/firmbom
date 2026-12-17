"""The Capstone sweep over the decoder's own result array (code_features.disasm_chunk) gives exactly what the copying
``Cs.disasm`` gives: the same constants for every architecture, the same rows for the patch-presence sweep."""

import random

import pytest

from firmbom.analyze import code_features as cf
from firmbom.analyze import patch_presence as pp

pytestmark = pytest.mark.skipif(not cf.HAVE_CAPSTONE, reason="capstone is not installed")

ARCHES = ["x86", "x86_64", "arm", "thumb", "aarch64", "mipsel", "mipseb", "riscv32", "riscv64"]


def _bytes(arch: str, size: int = 48 * 1024) -> bytes:
    rng = random.Random(f"speed8-{arch}")
    b = bytearray(rng.randbytes(size))
    for _ in range(size // 48):  # zero runs and repeated bytes, as in padding and real code
        p = rng.randrange(size - 32)
        b[p:p + rng.randrange(1, 32)] = bytes(rng.randrange(1, 32))
    return bytes(b)


def _copying(monkeypatch):
    monkeypatch.setattr(cf, "disasm_chunk", lambda md, code, offset: md.disasm(code, offset))


@pytest.mark.parametrize("arch", ARCHES)
def test_constants_equal_the_copying_decoder(arch, monkeypatch):
    assert cf._VIEW_DISASM is not None, "this Capstone must offer the pieces the view decoder needs"
    sec = cf.Section(addr=0x10000, data=_bytes(arch), loaded=True)
    fast = cf.section_constants(sec, arch)
    _copying(monkeypatch)
    slow = cf.section_constants(sec, arch)
    assert fast and fast == slow


@pytest.mark.parametrize("arch", ["x86_64", "arm", "mipseb"])
def test_patch_presence_rows_equal_the_copying_decoder(arch, monkeypatch):
    data = _bytes(arch)
    fast = pp._sweep(0x8000, data, arch)
    _copying(monkeypatch)
    assert fast and fast == pp._sweep(0x8000, data, arch)


def test_a_bytearray_takes_the_copying_path():
    mode, cs_arch = cf._cs_mode("x86_64")
    md = cf._cs.Cs(cs_arch, mode)
    got = [(i.address, i.mnemonic) for i in cf.disasm_chunk(md, bytearray(b"\x90\x90\xc3"), 0x100)]
    assert got == [(0x100, "nop"), (0x101, "nop"), (0x102, "ret")]
