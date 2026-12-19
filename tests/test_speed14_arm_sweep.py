"""Round 14: the ARM-mode pass-1 sweep of the weakness analysis decodes each distinct word once
(``weakness/armsweep.py``) and must give the tables of the instruction-by-instruction sweep; the block decoder and the
PLT namer read the same instructions as before."""

from __future__ import annotations

import random
import struct
from types import SimpleNamespace

import pytest

capstone = pytest.importorskip("capstone")

from firmbom.weakness import absint as A, armsweep  # noqa: E402


class _Elf:
    def __init__(self, blob: bytes, base: int):
        self.blob, self.base = blob, base

    def vaddr_read(self, addr, n):
        off = addr - self.base
        return self.blob[off:off + n]


def _arch():
    return A.Arch("armv7", capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM, 4, (1 << 32) - 1, frozenset({"sp"}),
                  ("r0", "r1", "r2", "r3"), "r0", frozenset(), "arm", is_arm=True)


def _words(rng: random.Random, n: int) -> list[int]:
    out = []
    for _ in range(n):
        k = rng.randrange(12)
        if k == 0:
            out.append(rng.choice((0xEA000000, 0xEB000000, 0x1A000000, 0x0B000000, 0xCA000000)) | rng.getrandbits(24))
        elif k == 1:
            out.append(0xFA000000 | rng.getrandbits(25))  # blx imm
        elif k == 2:
            out.append(0xE12FFF10 | rng.randrange(16))  # bx rN
        elif k == 3:
            out.append(0xE12FFF30 | rng.randrange(16))  # blx rN
        elif k == 4:
            out.append(0xE8BD8000 | rng.getrandbits(15))  # pop {..., pc}
        elif k == 5:
            out.append(0xE51FF000 | rng.getrandbits(12))  # ldr pc, [pc, #-x]
        elif k == 6:
            out.append(0xE1A0F00E)  # mov pc, lr
        elif k == 7:
            out.append(0xE320F000)  # nop
        else:
            out.append(rng.getrandbits(32))
    return out


def _tables(sw, out, budget):
    return (sw.starts, sw.calls, list(sw.pred_count.items()), list(sw.cond_pred.items()), sw.uncond_after, sw.regions,
            out.decoded_insns, budget[0])


def _run(words, base, use_memo, monkeypatch, budget_insns=10 ** 9, extra=b""):
    data = struct.pack("<%dI" % len(words), *words) + extra
    arch = _arch()
    cs = A._mkcs(arch, False)
    armsweep._MEMO.clear()
    if not use_memo:
        monkeypatch.setattr(armsweep, "records", lambda *a, **k: None)
    sec = SimpleNamespace(addr=base, size=len(data))
    plt = [(base, base + 64)]
    out, budget = A.BinaryAnalysis(), [budget_insns]
    try:
        sw = A._sweep_text(_Elf(data, base), [sec], cs, arch, False, plt, out, budget)
    except A._Budget:
        return "budget", out.decoded_insns > 0
    return _tables(sw, out, budget)


@pytest.mark.parametrize("seed", range(4))
@pytest.mark.parametrize("base", [0x8000, 0x10000, 0x7FFFFFC0, 0x7FFFF000, 0xFFFF0000, 0x100, 0x30])
def test_word_memo_equals_sweep(seed, base, monkeypatch):
    words = _words(random.Random(seed * 7 + base), 3000)
    with monkeypatch.context() as m:
        slow = _run(words, base, False, m)
    fast = _run(words, base, True, monkeypatch)
    assert fast == slow
    assert fast[1]  # the words hold calls


def test_memo_is_used_and_odd_sections_decline():
    words = _words(random.Random(5), 2000)
    data = struct.pack("<2000I", *words)
    armsweep._MEMO.clear()
    cs = A._mkcs(_arch(), False)
    recs = armsweep.records(cs, data, 0x8000)
    assert recs is not None and len(recs) == 2000
    assert len(armsweep._MEMO) == len(set(words))
    assert armsweep.records(cs, b"\0" * 64, 0x8002) is None
    assert armsweep.records(cs, b"\0" * 64, 0xFFFFFFF0) is None
    assert armsweep.records(cs, b"\0" * 64, -4) is None


def test_tail_bytes_and_a_section_near_zero(monkeypatch):
    words = _words(random.Random(9), 200)
    for base in (0, 4, 0x20):
        with monkeypatch.context() as m:
            slow = _run(words, base, False, m, extra=b"\x01\x02\x03")
        assert _run(words, base, True, monkeypatch, extra=b"\x01\x02\x03") == slow


def test_budget_runs_out_the_same_way(monkeypatch):
    words = _words(random.Random(3), 500)
    with monkeypatch.context() as m:
        slow = _run(words, 0x8000, False, m, budget_insns=100)
    assert slow[0] == "budget"
    assert _run(words, 0x8000, True, monkeypatch, budget_insns=100) == slow
    with monkeypatch.context() as m:
        full = _run(words, 0x8000, False, m)
    decoded = full[6]
    with monkeypatch.context() as m:
        edge_slow = _run(words, 0x8000, False, m, budget_insns=decoded)
    assert edge_slow == _run(words, 0x8000, True, monkeypatch, budget_insns=decoded)
    assert edge_slow[0] != "budget"


def test_block_decoder_gives_capstones_instructions():
    words = _words(random.Random(11), 300)
    data = struct.pack("<%dI" % len(words), *words)
    arch = _arch()
    cs = A._mkcs(arch, False)
    elf = _Elf(data, 0x8000)
    got = [(i.address, i.size, i.mnemonic, i.op_str, tuple(i.groups), tuple(i.regs_write),
            tuple((o.type, o.imm if o.type == 2 else o.reg) for o in i.operands))
           for i in A._disasm_block(elf, cs, 0x8000, 0x8000 + len(data), arch)]
    want = [(i.address, i.size, i.mnemonic, i.op_str, tuple(i.groups), tuple(i.regs_write),
             tuple((o.type, o.imm if o.type == 2 else o.reg) for o in i.operands))
            for i in cs.disasm(data, 0x8000)]
    assert got == want and got


def _plain_coverage(arch, thumb, data, base):
    return sum(i.size for i in A._sweep(A._mkcs(arch, thumb), data, base, A._step(arch, thumb)))


@pytest.mark.parametrize("base", [0x8000, 0x10002, 0x7FFFF000, 0x80000000, 0xFFFF0000, 0x30])
def test_mode_choice_coverage_equals_the_sweep(base):
    from test_speed14_arm_memo import _thumb_halfwords
    arch = _arch()
    rng = random.Random(base)
    words = _words(rng, 3000)
    arm = struct.pack("<%dI" % len(words), *words) + b"\x01"
    hws = _thumb_halfwords(rng, 6000)
    thumb = struct.pack("<%dH" % len(hws), *hws) + b"\x05"
    big = struct.pack("<%dH" % (70000), *_thumb_halfwords(rng, 70000))  # past one Capstone call of the sweep
    for data in (arm, thumb, big, b"", b"\x00\x00"):
        for isthumb in (False, True):
            assert A._coverage(arch, isthumb, data, base) == _plain_coverage(arch, isthumb, data, base)
