"""Round 13: the weakness simulator's MIPS blocks are rebuilt from per-word templates and must give what Capstone's
own decode gives (attributes the simulator reads), and the analysis built on them must not change."""

from __future__ import annotations

import random
import struct

import pytest

capstone = pytest.importorskip("capstone")

from capstone.mips import MIPS_OP_IMM, MIPS_OP_MEM, MIPS_OP_REG  # noqa: E402

from firmbom.weakness import absint as A  # noqa: E402
from firmbom.weakness import mipsview as V  # noqa: E402
from test_speed13_weakness_sweep import _arch, _words  # noqa: E402


def _view(ins):
    ops = []
    for op in ins.operands:
        if op.type == MIPS_OP_REG:
            ops.append((op.type, op.reg))
        elif op.type == MIPS_OP_IMM:
            ops.append((op.type, op.imm))
        elif op.type == MIPS_OP_MEM:
            ops.append((op.type, op.mem.base, op.mem.disp))
        else:
            ops.append((op.type,))
    return (ins.address, ins.size, ins.id, ins.mnemonic, tuple(ops), sorted(ins.groups), tuple(ins.regs_write),
            [ins.reg_name(r) for r in ins.regs_write])


def _mine(ins):
    ops = []
    for op in ins.operands:
        if op.type == MIPS_OP_REG:
            ops.append((op.type, op.reg))
        elif op.type == MIPS_OP_IMM:
            ops.append((op.type, op.imm))
        elif op.type == MIPS_OP_MEM:
            ops.append((op.type, op.mem.base, op.mem.disp))
        else:
            ops.append((op.type,))
    return (ins.address, ins.size, ins.id, ins.mnemonic, tuple(ops), sorted(ins.groups), tuple(ins.regs_write),
            [ins.reg_name(r) for r in ins.regs_write])


@pytest.mark.parametrize("big", [True, False])
@pytest.mark.parametrize("start", [0x400000, 0x0FFFFF00, 0x7FFFF000, 0xFFFFE000])
def test_block_equals_capstone(big, start):
    cs = A._mkcs(_arch(big))
    rng = random.Random(start + big)
    words = [w for w in _words(rng, 4000)
             if list(cs.disasm(struct.pack(">I" if big else "<I", w), 0x400000))][:1500]
    data = struct.pack((">%dI" if big else "<%dI") % len(words), *words)
    V._MEMO[big].clear()
    got = V.block(cs, data, start, big)
    want = list(cs.disasm(data, start))
    assert len(want) == len(words) > 1000
    if got is None:
        assert start == 0xFFFFE000  # (a target that leaves 32 bits near the top: Capstone decodes the block)
        return
    assert [_mine(i) for i in got] == [_view(i) for i in want]
    assert all(i.group(capstone.CS_GRP_CALL) == (capstone.CS_GRP_CALL in i.groups) for i in got)


def test_block_stops_at_the_word_the_decoder_rejects():
    cs = A._mkcs(_arch(True))
    # 0x7C000000 is not a MIPS32 instruction Capstone decodes in this mode (probe a few until one is rejected)
    bad = next(w for w in range(0xFC000000, 0xFC000400) if not list(cs.disasm(struct.pack(">I", w), 0x400000)))
    data = struct.pack(">3I", 0, bad, 0)
    got = V.block(cs, data, 0x400000, True)
    assert got is not None and [i.address for i in got] == [0x400000]
    assert len(list(cs.disasm(data, 0x400000))) == 1


def test_block_declines_odd_starts_and_region_edges():
    cs = A._mkcs(_arch(True))
    assert V.block(cs, b"\0" * 8, 0x400002, True) is None
    assert V.block(cs, b"\0" * 8, 0xFFFFFFF8, True) is None
    assert V.block(cs, b"\0" * 3, 0x400000, True) is None
    data = struct.pack(">3I", 0, 0x0B000010, 0)  # a j in the last word of a region
    assert V.block(cs, data, 0x0FFFFFF8, True) is None


def test_analysis_unchanged_with_and_without_block_view(monkeypatch):
    # a tiny synthetic ELF-like object: one code section calling through the GOT is covered by the corpus runs; here the
    # simulator is driven over random words and must give the same state either way
    words = _words(random.Random(11), 400)
    data = struct.pack(">400I", *words)
    arch = _arch(True)
    cs = A._mkcs(arch)

    class E:
        got: dict = {}
        sections: list = []

        def vaddr_read(self, a, n):
            return data[a - 0x400000:a - 0x400000 + n]

        def section_at(self, a):
            return None

        def word(self, a, n):
            return None

    def run():
        sim = A.Simulator(E(), arch, False, lambda a: None, [10 ** 6])
        sim.enter()
        calls = 0
        for ins in A._disasm_block(E(), cs, 0x400000, 0x400000 + len(data), arch):
            sim._reg_name = ins.reg_name
            try:
                sim.step(ins)
            except A._Budget:
                break
            calls += 1
        return sim.regs, sim.slots, sim.calls, sim.tainted, calls

    fast = run()
    monkeypatch.setattr(V, "block", lambda *a, **k: None)
    assert run() == fast
