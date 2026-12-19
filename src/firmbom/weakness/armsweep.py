"""Pass-1 sweep records for ARM-mode code without a Capstone record per instruction (round 14).

Same idea as the MIPS sweep in ``absint`` (round 13): an ARM instruction is one 4-byte word that decodes to the same
group (call, jump, return), the same fall-through and the same first operand at any address, except for a direct
target, which is the word's address plus a constant. The pass-1 sweep reads only those, so each distinct word is
decoded once into ``(kind, unconditional, mode, value)`` (kind 0 other, 1 call, 2 jump or return; mode -1 no direct
target, 0 the target is ``value``, 1 the word's address plus ``value``) and the sweep replays the records in address
order. A word whose target moves with its address any other way keeps the instruction-by-instruction sweep.

Only ARM mode: Thumb decodes in units of two or four bytes and its IT blocks change how later instructions decode.
"""

from __future__ import annotations

import struct

from capstone import CS_GRP_CALL, CS_GRP_JUMP, CS_GRP_RET, Cs
from capstone.arm import ARM_OP_IMM

from ..analyze.code_features import mips_decode

NONE = (0, False, -1, 0)
_MEMO: dict[int, tuple | None] = {}
_LIMIT = 1 << 20
_B0 = 0x40000000
_PROBES = (0x50000040, 0x60000000)


class AddressDependent(Exception):
    pass


def _record(ins) -> tuple:
    from .absint import _unconditional  # (absint imports this module)
    groups = ins.groups
    if CS_GRP_CALL in groups:
        kind, uncond = 1, False
    elif CS_GRP_JUMP in groups or CS_GRP_RET in groups:
        kind, uncond = 2, CS_GRP_RET in groups or _unconditional(ins)
    else:
        return NONE
    ops = ins.operands
    if ops and ops[0].type == ARM_OP_IMM:
        return (kind, uncond, 0, ops[0].imm)
    return (kind, uncond, -1, 0)


def _learn(cs: Cs, words: list[int]) -> None:
    recs = mips_decode(cs, words, "little", _B0, _record)
    cand = [i for i, r in enumerate(recs) if r is not None and r[2] == 0]
    if cand:
        sub = [words[i] for i in cand]
        shifted = [(b, mips_decode(cs, sub, "little", b, _record)) for b in _PROBES]
        for k, i in enumerate(cand):
            r0 = recs[i]
            v = r0[3]
            for _b, rs in shifted:
                r = rs[k]
                if r is None or r[:3] != r0[:3]:
                    raise AddressDependent
            if all(rs[k][3] == v for _, rs in shifted):
                continue
            if all(rs[k][3] == v + b - _B0 + 4 * (k - i) for b, rs in shifted):
                recs[i] = (r0[0], r0[1], 1, v - _B0 - 4 * i)  # a branch target: the word's address and an offset
            else:
                raise AddressDependent
    _MEMO.update(zip(words, recs))


def records(cs: Cs, data: bytes, base: int) -> list | None:
    """The record of every 4-byte word of ``data`` (None when the decoder rejects it); None overall when the section
    must be swept instruction by instruction."""
    n = len(data) >> 2
    if base < 0 or base & 3 or base + len(data) >= 1 << 31:  # (Capstone's ARM immediates are signed 32-bit)
        return None
    words = struct.unpack("<%dI" % n, data[:n << 2])
    if len(_MEMO) > _LIMIT:
        _MEMO.clear()
    missing = sorted(set(words).difference(_MEMO))
    if missing:
        try:
            _learn(cs, missing)
        except AddressDependent:
            return None
    return [_MEMO[w] for w in words]
