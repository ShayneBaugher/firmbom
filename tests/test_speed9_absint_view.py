"""The weakness sweep over the decoder's own result array (code_features.disasm_chunk) gives exactly what the copying
``Cs.disasm`` gives: the same instructions and the same pass-1 tables, for every architecture the analysis handles."""

import random
from types import SimpleNamespace

import pytest

from firmbom.analyze import code_features as cf
from firmbom.weakness import absint

pytestmark = pytest.mark.skipif(not cf.HAVE_CAPSTONE or cf._VIEW_DISASM is None, reason="needs Capstone's internals")

ELFS = {
    "x86_64": SimpleNamespace(machine=absint.EM_X86_64, bits=64, big_endian=False),
    "i386": SimpleNamespace(machine=absint.EM_386, bits=32, big_endian=False),
    "aarch64": SimpleNamespace(machine=absint.EM_AARCH64, bits=64, big_endian=False),
    "armv7": SimpleNamespace(machine=absint.EM_ARM, bits=32, big_endian=False),
    "mips32": SimpleNamespace(machine=absint.EM_MIPS, bits=32, big_endian=True),
}


def _bytes(name: str, size: int = 96 * 1024) -> bytes:
    rng = random.Random(f"speed9-{name}")
    b = bytearray(rng.randbytes(size))
    for _ in range(size // 48):
        p = rng.randrange(size - 32)
        b[p:p + rng.randrange(1, 32)] = bytes(rng.randrange(1, 32))
    return bytes(b)


def _copying(monkeypatch):
    monkeypatch.setattr(absint, "disasm_chunk", lambda cs, code, offset: cs.disasm(code, offset))


def _rows(arch, thumb, data):
    cs = absint._mkcs(arch, thumb)
    return [(i.address, i.size, i.mnemonic, i.group(absint.CS_GRP_CALL), i.group(absint.CS_GRP_JUMP),
             i.group(absint.CS_GRP_RET), absint._direct(i, arch), absint._unconditional(i))
            for i in absint._sweep(cs, data, 0x4000, absint._step(arch, thumb))]


@pytest.mark.parametrize("name", sorted(ELFS))
def test_sweep_equals_the_copying_decoder(name, monkeypatch):
    arch = absint.arch_for(ELFS[name])
    data = _bytes(name)
    fast = _rows(arch, False, data)
    thumb_fast = _rows(arch, True, data) if arch.is_arm else None
    _copying(monkeypatch)
    assert fast and fast == _rows(arch, False, data)
    if arch.is_arm:
        assert thumb_fast and thumb_fast == _rows(arch, True, data)


@pytest.mark.parametrize("name", ["x86_64", "armv7", "mips32"])
def test_pass_one_tables_equal_the_copying_decoder(name, monkeypatch):
    arch = absint.arch_for(ELFS[name])
    data = _bytes(name)
    sec = SimpleNamespace(addr=0x4000, size=len(data))
    elf = SimpleNamespace(vaddr_read=lambda addr, n: data[addr - 0x4000:addr - 0x4000 + n])

    def tables():
        out = absint.BinaryAnalysis()
        sw = absint._sweep_text(elf, [sec], absint._mkcs(arch, False), arch, False, [(0x4000, 0x4400)], out,
                                [10 ** 9])
        return (out.decoded_insns, sorted(sw.starts), sw.calls, sorted(sw.pred_count.items()),
                sorted(sw.cond_pred.items()), sorted(sw.uncond_after), sw.regions)

    fast = tables()
    _copying(monkeypatch)
    assert fast[0] and fast == tables()
