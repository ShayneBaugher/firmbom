"""Round 13: the MIPS pass-1 sweep of the weakness analysis decodes each distinct word once (word memo) and must give
the tables of the instruction-by-instruction sweep."""

from __future__ import annotations

import random
import struct
from types import SimpleNamespace

import pytest

capstone = pytest.importorskip("capstone")

from firmbom.weakness import absint as A  # noqa: E402


class _Elf:
    def __init__(self, blob: bytes, base: int):
        self.blob, self.base = blob, base

    def vaddr_read(self, addr, n):
        off = addr - self.base
        return self.blob[off:off + n]


def _arch(big: bool):
    mode = capstone.CS_MODE_MIPS32 | (capstone.CS_MODE_BIG_ENDIAN if big else capstone.CS_MODE_LITTLE_ENDIAN)
    return A.Arch("mips32", capstone.CS_ARCH_MIPS, mode, 4, (1 << 32) - 1, frozenset({"sp"}), ("a0", "a1", "a2", "a3"),
                  "v0", frozenset(), "mips")


def _words(rng: random.Random, n: int) -> list[int]:
    out = []
    for _ in range(n):
        k = rng.randrange(10)
        if k == 0:
            out.append((2 << 26) | rng.getrandbits(26))  # j
        elif k == 1:
            out.append((3 << 26) | rng.getrandbits(26))  # jal
        elif k == 2:
            out.append((rng.choice((4, 5, 6, 7, 1)) << 26) | (rng.getrandbits(10) << 16) | rng.getrandbits(16))  # branches
        elif k == 3:
            out.append(0x03E00008)  # jr ra
        elif k == 4:
            out.append(0x04110000 | rng.getrandbits(16))  # bal
        elif k == 5:
            out.append((rng.getrandbits(5) << 21) | 0x0000F809)  # jalr
        elif k == 6:
            out.append(0)  # nop
        else:
            out.append(rng.getrandbits(32))
    return out


def _tables(sw, out, budget):
    return (sw.starts, sw.calls, list(sw.pred_count.items()), list(sw.cond_pred.items()), sw.uncond_after, sw.regions,
            out.decoded_insns, budget[0])


def _run(words, big, base, use_memo, monkeypatch, budget_insns=10 ** 9, extra=b""):
    data = struct.pack((">%dI" if big else "<%dI") % len(words), *words) + extra
    arch = _arch(big)
    cs = A._mkcs(arch)
    A._MIPS_SWEEP_MEMO[big].clear()
    if not use_memo:
        monkeypatch.setattr(A, "_mips_sweep_records", lambda *a, **k: None)
    sec = SimpleNamespace(addr=base, size=len(data))
    plt = [(base, base + 64)]
    out, budget = A.BinaryAnalysis(), [budget_insns]
    try:
        sw = A._sweep_text(_Elf(data, base), [sec], cs, arch, False, plt, out, budget)
    except A._Budget:
        return "budget", out.decoded_insns > 0
    return _tables(sw, out, budget)


@pytest.mark.parametrize("big", [True, False])
@pytest.mark.parametrize("base", [0x400000, 0x10000000, 0x0FFFFFF0, 0x7FFFFFC0, 0xFFFF0000])
def test_word_memo_equals_sweep(big, base, monkeypatch):
    rng = random.Random(base ^ big)
    words = _words(rng, 3000)
    with monkeypatch.context() as m:
        slow = _run(words, big, base, False, m)
    fast = _run(words, big, base, True, monkeypatch)
    assert fast == slow


def test_memo_is_used(monkeypatch):
    words = _words(random.Random(5), 2000)
    data = struct.pack(">2000I", *words)
    A._MIPS_SWEEP_MEMO[True].clear()
    recs = A._mips_sweep_records(A._mkcs(_arch(True)), data, 0x400000, True)
    assert recs is not None and len(recs) == 2000
    assert len(A._MIPS_SWEEP_MEMO[True]) == len(set(words))


def test_unaligned_or_huge_section_sweeps_one_by_one():
    cs = A._mkcs(_arch(True))
    assert A._mips_sweep_records(cs, b"\0" * 64, 0x400002, True) is None
    assert A._mips_sweep_records(cs, b"\0" * 64, 0xFFFFFFF0, True) is None
    assert A._mips_sweep_records(cs, b"\0" * 64, -4, True) is None


def test_tail_bytes_and_region_edge(monkeypatch):
    base = 0x10000000 - 64  # the section crosses a 256 MB boundary
    words = _words(random.Random(9), 100)
    with monkeypatch.context() as m:
        slow = _run(words, True, base, False, m, extra=b"\x01\x02\x03")
    assert _run(words, True, base, True, monkeypatch, extra=b"\x01\x02\x03") == slow


def test_budget_runs_out_the_same_way(monkeypatch):
    words = _words(random.Random(3), 500)
    with monkeypatch.context() as m:
        slow = _run(words, True, 0x400000, False, m, budget_insns=100)
    assert slow[0] == "budget"
    assert _run(words, True, 0x400000, True, monkeypatch, budget_insns=100) == slow
    # exactly enough budget: no overrun on either path
    with monkeypatch.context() as m:
        full = _run(words, True, 0x400000, False, m)
    decoded = full[6]
    with monkeypatch.context() as m:
        edge_slow = _run(words, True, 0x400000, False, m, budget_insns=decoded)
    assert edge_slow == _run(words, True, 0x400000, True, monkeypatch, budget_insns=decoded)
    assert edge_slow[0] != "budget"


def test_jump_in_last_word_of_a_region_sweeps_one_by_one():
    cs = A._mkcs(_arch(True))
    data = struct.pack(">4I", 0, 0x0B000010, 0, 0)  # a j at 0x0FFFFFFC
    assert A._mips_sweep_records(cs, data, 0x0FFFFFF8, True) is None
    assert A._mips_sweep_records(cs, data, 0x0FFFFFF0, True) is not None
