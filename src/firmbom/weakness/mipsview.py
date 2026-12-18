"""MIPS instructions for the weakness simulator without a Capstone record per instruction (round 13).

A MIPS word decodes to the same mnemonic, operands, groups and written registers at any address, except for an
immediate operand that names an address (a branch, jump or call target). Each distinct word is decoded once, into a
template; a block of code is then rebuilt from its words: :class:`MipsInsn` carries the attributes the simulator reads
(``address``, ``size``, ``id``, ``mnemonic``, ``operands``, ``groups``, ``regs_write``, ``reg_name``, ``group``).

An operand that moves with the address is found by decoding the word at two more addresses (far from 0 and from 4 GiB,
in three different 256 MB regions): equal at all three is absolute; ``address + k`` is a relative target; the region of
the address plus 28 bits is a jump target. A word that changes any other way, or a block that cannot be rebuilt
(a word at the end of a 256 MB region, a target outside 32 bits), is decoded by Capstone as before.
"""

from __future__ import annotations

import struct

from capstone import CS_MODE_BIG_ENDIAN, Cs
from capstone.mips import MIPS_OP_IMM, MIPS_OP_MEM, MIPS_OP_REG

from ..analyze.code_features import mips_decode

_B0 = 0x40000000
_PROBES = (0x50000040, 0x60000000)
_LITERAL = frozenset({"addiu", "addi", "ori", "andi", "xori", "lui", "slti", "sltiu", "sll", "srl", "sra"})
_MEMO_LIMIT = 1 << 20
# word -> template (see ``_learn``), None when the decoder rejects the word, False when the word is not modelled
_MEMO: dict[bool, dict[int, object]] = {False: {}, True: {}}


class _Mem:
    __slots__ = ("base", "disp", "index")

    def __init__(self, base: int, disp: int):
        self.base, self.disp, self.index = base, disp, 0


class _Op:
    __slots__ = ("type", "reg", "imm", "mem")

    def __init__(self, spec: tuple):
        self.type = spec[0]
        self.reg = spec[1] if spec[0] == MIPS_OP_REG else 0
        self.imm = spec[1] if spec[0] == MIPS_OP_IMM else 0
        self.mem = _Mem(spec[1], spec[2]) if spec[0] == MIPS_OP_MEM else None


class MipsInsn:
    __slots__ = ("address", "id", "mnemonic", "operands", "groups", "regs_write", "reg_name")
    size = 4

    def __init__(self, address: int, t: tuple, operands: list, reg_name):
        self.address = address
        self.id, self.mnemonic, self.groups, self.regs_write = t[0], t[1], t[2], t[3]
        self.operands = operands
        self.reg_name = reg_name

    def group(self, group_id: int) -> bool:
        return group_id in self.groups


def _signature(insn) -> tuple:
    ops = []
    for op in insn.operands:
        t = op.type
        if t == MIPS_OP_REG:
            ops.append((t, op.reg))
        elif t == MIPS_OP_IMM:
            ops.append((t, op.imm))
        elif t == MIPS_OP_MEM:
            ops.append((t, op.mem.base, op.mem.disp))
        else:
            ops.append((t,))
    return (insn.id, insn.mnemonic, tuple(insn.groups), tuple(insn.regs_write), tuple(ops))


def _learn(cs: Cs, memo: dict, words: list[int], big: bool) -> None:
    """Record the distinct ``words`` (not in ``memo``): (id, mnemonic, groups, regs_write, operand specs, rels, shared
    operand objects or None). ``rels``: per immediate operand that moves with the address, (index, mode, value)."""
    order = "big" if big else "little"
    sigs = mips_decode(cs, words, order, _B0, _signature)
    probe = [i for i, s in enumerate(sigs)
             if s is not None and s[1] not in _LITERAL and any(o[0] == MIPS_OP_IMM for o in s[4])]
    shifted = []
    if probe:
        sub = [words[i] for i in probe]
        shifted = [(b, mips_decode(cs, sub, order, b, _signature)) for b in _PROBES]
    where = {i: k for k, i in enumerate(probe)}
    for i, (w, s) in enumerate(zip(words, sigs)):
        if s is None:
            memo[w] = None
            continue
        rels: list[tuple[int, int, int]] = []
        k = where.get(i)
        ok = True
        if k is not None:
            for b, rs in shifted:
                r = rs[k]
                if r is None or r[:4] != s[:4] or len(r[4]) != len(s[4]):
                    ok = False
                    break
            for p, o in enumerate(s[4] if ok else ()):
                if o[0] != MIPS_OP_IMM:
                    if any(rs[k][4][p] != o for _b, rs in shifted):
                        ok = False
                    continue
                v = o[1]
                vals = [(b, rs[k][4][p]) for b, rs in shifted]
                if not 0 <= v < 1 << 32 or any(x[0] != MIPS_OP_IMM or not 0 <= x[1] < 1 << 32 for _b, x in vals):
                    ok = False
                    break
                if all(x[1] == v for _b, x in vals):
                    continue
                if all(x[1] == v + b - _B0 + 4 * (k - i) for b, x in vals):
                    rels.append((p, 1, v - _B0 - 4 * i))
                elif all(x[1] == (v & 0x0FFFFFFF) | ((b + 4 * k) & 0xF0000000) for b, x in vals):
                    rels.append((p, 2, v & 0x0FFFFFFF))
                else:
                    ok = False
                    break
        if not ok:
            memo[w] = False
            continue
        ops = [_Op(o) for o in s[4]] if not rels else None
        memo[w] = (s[:2] + (frozenset(s[2]), s[3]), s[4], tuple(rels), ops)


def block(cs: Cs, data: bytes, start: int, big: bool) -> list | None:
    """The instructions of ``data`` (at ``start``) that Capstone's ``disasm`` would give, stopping at the first word
    the decoder rejects; None when this block has to be decoded by Capstone."""
    n = len(data) >> 2
    if start < 0 or start & 3 or start + len(data) >= 1 << 32 or not n:
        return None
    words = struct.unpack((">%dI" if big else "<%dI") % n, data[:n << 2])
    memo = _MEMO[big]
    if len(memo) > _MEMO_LIMIT:
        memo.clear()
    missing = sorted(set(words).difference(memo))
    if missing:
        _learn(cs, memo, missing, big)
    reg_name = cs.reg_name
    out = []
    addr = start
    for w in words:
        t = memo[w]
        if t is None:
            break
        if t is False:
            return None
        if t[2]:
            if (addr & 0x0FFFFFFF) >= 0x0FFFFFFC:
                return None
            ops = [_Op(o) for o in t[1]]
            for p, mode, v in t[2]:
                imm = addr + v if mode == 1 else v | (addr & 0xF0000000)
                if not 0 <= imm < 1 << 32:
                    return None
                ops[p].imm = imm
        else:
            ops = t[3]
        out.append(MipsInsn(addr, t[0], ops, reg_name))
        addr += 4
    return out
