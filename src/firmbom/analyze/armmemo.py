"""``code_features.section_constants`` for ARM, Thumb and AArch64 with each distinct instruction word decoded once.

The sweep of :mod:`code_features` decodes every instruction of every executable section with Capstone and reads a few
attributes of each. A program repeats few distinct instruction words (about one word in ten of an ARM firmware's code),
and Capstone decodes a word the same at any address except for the operands that name an address, so each distinct
word is decoded once and the sweep replays the recorded effect, as for MIPS (``_mips_section_constants``).

Records (what the sweep reads of an instruction; ``None`` is a word the decoder rejects):

* ARM and Thumb:  ``(0,)`` nothing (a jump or call, or no constant);  ``(1, reg, imm16)`` ``movw``;
  ``(2, reg, imm16)`` ``movt``;  ``(3, disp)`` ``ldr`` of the literal at ``pc + disp``;  ``(4, imms)`` the immediate
  operands.
* AArch64:  ``(0,)``;  ``(1, mn, reg, imm, shift)`` ``movz``/``mov``/``movk``;  ``(3, size, off)`` ``ldr`` literal at
  ``address + off``;  ``(4, imms)``.

A word with an operand that could name an address is decoded at three addresses (for Thumb one of them in the other
4-byte alignment); when the records differ the word is address dependent in a way the memo does not model (``_COMPLEX``) and is decoded again by Capstone at
its own address every time it occurs, so the output never depends on the memo.

Thumb adds two things. A 32-bit unit is two halfwords (``hw1`` in ``0xE800..0xFFFF``) and is keyed by both. An ``it``
instruction changes how the next one to four instructions decode (their mnemonics carry the condition), so from an
``it`` on, the block is decoded by Capstone itself, in one call, as the plain sweep does; a block that contains another
``it`` makes the whole section fall back to the plain sweep. The plain sweep decodes in calls of at most
``SWEEP_CHUNK`` bytes that end at an undecodable word and restart (Capstone clears the IT state at each call); the
replay here follows the same call structure.
"""

from __future__ import annotations

import struct

from capstone import CS_GRP_CALL, CS_GRP_JUMP
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG, ARM_REG_PC
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_REG

from . import code_features as cf

_NONE = (0,)
_COMPLEX = ("complex",)
_LIMIT = 1 << 21
_MEMO: dict[str, dict] = {"arm": {}, "thumb": {}, "aarch64": {}}
_BASES = (0x40000000, 0x50000040, 0x60000000)
_THUMB_BASES = (0x40000000, 0x50000000, 0x60000002)
_GROUP = 4096  # units decoded per buffer while learning (bounds Capstone's result array)


# ---- records ---------------------------------------------------------------------------------------------------

def arm_record(insn) -> tuple:
    groups = insn.groups
    if CS_GRP_JUMP in groups or CS_GRP_CALL in groups:
        return _NONE
    ops = insn.operands
    mn = insn.mnemonic
    IMM, MEM, REG = ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG
    n = len(ops)
    if mn == "movw" and n == 2 and ops[1].type == IMM and ops[0].type == REG:
        return (1, ops[0].reg, ops[1].imm & 0xFFFF)
    if mn == "movt" and n == 2 and ops[1].type == IMM and ops[0].type == REG:
        return (2, ops[0].reg, ops[1].imm & 0xFFFF)
    if mn.startswith("ldr") and not mn.startswith("ldrex") and n == 2 and ops[1].type == MEM:
        m = ops[1].mem
        if m.base == ARM_REG_PC and m.index == 0:
            return (3, m.disp)
        return _NONE
    imms = tuple(op.imm & 0xFFFFFFFF for op in ops if op.type == IMM)
    return (4, imms) if imms else _NONE


def a64_record(insn) -> tuple:
    groups = insn.groups
    if CS_GRP_JUMP in groups or CS_GRP_CALL in groups:
        return _NONE
    ops = insn.operands
    mn = insn.mnemonic
    if mn in ("adr", "adrp"):
        return _NONE
    n = len(ops)
    if (mn.startswith("ldr") or mn.startswith("ldrsw")) and n == 2 and ops[0].type == ARM64_OP_REG \
            and ops[1].type == ARM64_OP_IMM:
        size = 8 if mn == "ldr" and cf._is_x_reg(insn, ops[0].reg) else 4
        return (3, size, ops[1].imm)  # (the target address; learned as an offset from the word's own address)
    if mn in ("movz", "mov", "movk") and n == 2 and ops[0].type == ARM64_OP_REG and ops[1].type == ARM64_OP_IMM:
        shift = ops[1].shift.value if ops[1].shift.type else 0
        imm = ops[1].imm & 0xFFFF if mn != "mov" or shift else ops[1].imm
        return (1, mn, ops[0].reg, imm, shift)
    imms = tuple(op.imm & 0xFFFFFFFFFFFFFFFF for op in ops if op.type == ARM64_OP_IMM)
    return (4, imms) if imms else _NONE


# ---- learning --------------------------------------------------------------------------------------------------

def _learn_fixed(md, memo: dict, words: list[int], make, a64: bool) -> None:
    """Record the distinct 4-byte ``words`` (little-endian) not in ``memo``. A word whose record carries an operand that
    could name an address (an immediate; an AArch64 literal load) is decoded at two more addresses: the record must
    be the same (the literal load's target must move with the word)."""
    b0 = _BASES[0]
    recs = cf.mips_decode(md, words, "little", b0, make)
    kinds = (3, 4) if a64 else (4,)
    cand = [i for i, r in enumerate(recs) if r is not None and r[0] in kinds]
    if cand:
        sub = [words[i] for i in cand]
        for base in _BASES[1:]:
            other = cf.mips_decode(md, sub, "little", base, make)
            for k, i in enumerate(cand):
                r0, r = recs[i], other[k]
                if r0 is _COMPLEX or r == r0:
                    continue
                if r0[0] == 3 and r is not None and r[0] == 3 and r0[1] == r[1] \
                        and r[2] - (base + 4 * k) == r0[2] - (b0 + 4 * i):
                    continue  # an ldr literal: its target moves with the address, as it must
                recs[i] = _COMPLEX
    for i, r in enumerate(recs):
        if a64 and r is not None and r[0] == 3:
            recs[i] = (3, r[1], r[2] - (b0 + 4 * i))
    memo.update(zip(words, recs))

def _thumb_decode_units(md, units: list[tuple[int, int]], base: int) -> list:
    """The record of each ``(key, size)`` unit laid out one after the other from ``base``, decoded in groups (a unit
    the decoder rejects is None; there are no ``it`` units here, so the decoder's IT state stays clear)."""
    out: list = [None] * len(units)
    for g in range(0, len(units), _GROUP):
        part = units[g:g + _GROUP]
        buf = b"".join(k.to_bytes(s, "little") if s == 2 else struct.pack("<HH", k & 0xFFFF, k >> 16)
                       for k, s in part)
        pos = {}
        o = 0
        for j, (_k, s) in enumerate(part):
            pos[o] = j
            o += s
        off = 0
        total = len(buf)
        while off < total:
            for insn in cf.disasm_chunk(md, buf[off:], base + off):
                o = insn.address - base
                off = o + insn.size
                out[g + pos[o]] = arm_record(insn)
            if off < total:
                off += part[pos[off]][1]  # the unit at ``off`` is rejected: resume after it
    return out


def _learn_thumb(md, memo: dict, keys: list[int]) -> None:
    """Record the distinct Thumb units ``keys``; a unit with an immediate operand is decoded at two more addresses
    (one in the other 4-byte alignment) and kept only when the record is the same."""
    units = [(k, 4 if k & 0xFFFF >= 0xE800 else 2) for k in keys]
    recs = _thumb_decode_units(md, units, _THUMB_BASES[0])
    cand = [i for i, r in enumerate(recs) if r is not None and r[0] == 4]
    if cand:
        sub = [units[i] for i in cand]
        for base in _THUMB_BASES[1:]:
            other = _thumb_decode_units(md, sub, base)
            for k, i in enumerate(cand):
                if other[k] != recs[i]:
                    recs[i] = _COMPLEX
    memo.update(zip(keys, recs))

# ---- replay ----------------------------------------------------------------------------------------------------

def _arm_apply(rec, addr, index, pending, add, sec, pc_bias):
    kind = rec[0]
    if kind == 1:
        pending[rec[1]] = (index, rec[2])
    elif kind == 2:
        p = pending.get(rec[1])
        if p is not None and index - p[0] <= cf.JOIN_WINDOW:
            add((addr, (rec[2] << 16) | p[1]))
    elif kind == 3:
        word = cf._ldr_literal_word(sec, ((addr + pc_bias) & ~3) + rec[1], 4, False)
        if word is not None:
            add((addr, word))
    elif kind == 4:
        for v in rec[1]:
            add((addr, v))


def _decode_one(md, data: bytes, off: int, addr: int, make):
    """The record of the one instruction at ``off`` (None when the decoder rejects it)."""
    for insn in cf.disasm_chunk(md, data[off:off + 16], addr):
        return make(insn)
    return None


def arm_section_constants(sec, md) -> list[tuple[int, int]] | None:
    """:func:`code_features.section_constants` for ARM mode (None: sweep instruction by instruction)."""
    data = sec.data
    n = len(data) >> 2
    if sec.addr < 0 or sec.addr & 3 or sec.addr + len(data) >= 1 << 32:
        return None
    words = struct.unpack("<%dI" % n, data[:n << 2])
    memo = _MEMO["arm"]
    if len(memo) > _LIMIT:
        memo.clear()
    missing = sorted(set(words).difference(memo))
    if missing:
        _learn_fixed(md, memo, missing, arm_record, False)
    out: list[tuple[int, int]] = []
    add = out.append
    pending: dict = {}
    index = 0
    addr = sec.addr - 4
    for i, w in enumerate(words):
        addr += 4
        rec = memo[w]
        if rec is _COMPLEX:
            rec = _decode_one(md, data, i << 2, addr, arm_record)
        if rec is None:
            continue
        index += 1
        if rec[0]:
            _arm_apply(rec, addr, index, pending, add, sec, 8)
    return out


def a64_section_constants(sec, md) -> list[tuple[int, int]] | None:
    """:func:`code_features.section_constants` for AArch64 (None: sweep instruction by instruction)."""
    data = sec.data
    n = len(data) >> 2
    if sec.addr < 0 or sec.addr & 3 or sec.addr + len(data) >= 1 << 40:
        return None
    words = struct.unpack("<%dI" % n, data[:n << 2])
    memo = _MEMO["aarch64"]
    if len(memo) > _LIMIT:
        memo.clear()
    missing = sorted(set(words).difference(memo))
    if missing:
        _learn_fixed(md, memo, missing, a64_record, True)
    mask = (1 << 64) - 1
    jw = cf.JOIN_WINDOW
    out: list[tuple[int, int]] = []
    add = out.append
    pending: dict = {}
    index = 0
    addr = sec.addr - 4
    for i, w in enumerate(words):
        addr += 4
        rec = memo[w]
        if rec is _COMPLEX:
            rec = _decode_one(md, data, i << 2, addr, a64_record)
            if rec is not None and rec[0] == 3:
                rec = (3, rec[1], rec[2] - addr)
        if rec is None:
            continue
        index += 1
        kind = rec[0]
        if not kind:
            continue
        if kind == 1:
            _, mn, reg, imm, shift = rec
            if mn == "movk":
                p = pending.get(reg)
                base = p[1] if p is not None and index - p[0] <= jw else 0
                value = (base & ~(0xFFFF << shift)) | ((imm & 0xFFFF) << shift)
            else:
                value = imm << shift
            pending[reg] = (index, value & mask)
            add((addr, value & mask))
        elif kind == 3:
            word = cf._ldr_literal_word(sec, addr + rec[2], rec[1], False)
            if word is not None:
                add((addr, word))
        else:
            for v in rec[1]:
                add((addr, v))
    return out


def thumb_section_constants(sec, md) -> list[tuple[int, int]] | None:
    """:func:`code_features.section_constants` for Thumb (None: sweep instruction by instruction)."""
    data = sec.data
    n = len(data)
    if sec.addr < 0 or sec.addr & 1 or sec.addr + n >= 1 << 32:
        return None
    m = n >> 1
    hws = struct.unpack("<%dH" % m, data[:m << 1])
    memo = _MEMO["thumb"]
    if len(memo) > _LIMIT:
        memo.clear()
    miss = {h for h in set(hws) if h < 0xE800 and not (h & 0xFF00 == 0xBF00 and h & 0xF)}
    miss.update(a | (b << 16) for a, b in zip(hws, hws[1:]) if a >= 0xE800)
    missing = sorted(miss.difference(memo))
    if missing:
        _learn_thumb(md, memo, missing)
    out: list[tuple[int, int]] = []
    add = out.append
    pending: dict = {}
    state = [0]  # [instruction index]
    chunk = cf.SWEEP_CHUNK
    off = 0
    while off < n:
        cend = min(n, off + chunk)  # one Capstone call of the plain sweep: [off, cend)
        while off + 2 <= cend:
            hw = hws[off >> 1]
            if hw >= 0xE800:
                if off + 4 > cend:
                    break
                rec = memo[hw | (hws[(off >> 1) + 1] << 16)]
                size = 4
            elif hw & 0xFF00 == 0xBF00 and hw & 0xF:
                off, whole = _thumb_it_block(md, data, off, cend, sec, pending, add, state)
                if whole:
                    continue
                break
            else:
                rec = memo[hw]
                size = 2
            addr = sec.addr + off
            if rec is _COMPLEX:
                rec = _decode_one(md, data, off, addr, arm_record)
            if rec is None:
                break
            state[0] += 1
            if rec[0]:
                _arm_apply(rec, addr, state[0], pending, add, sec, 4)
            off += size
        if off < n:
            if cend < n and off > cend - 16:
                continue
            off += 2
    return out


def _it_decode(md, data, off, cend, addr):
    """The instructions of an ``it`` and of what it affects, decoded by Capstone in one call, as the plain sweep does.
    An ``it`` changes the decoding of at most the next four instructions (checked against Capstone over random
    sequences of ``it`` and plain instructions, nested ones included), so the call is read until four instructions
    follow the last ``it`` in it. Returns ``(instructions, whole)``; ``whole`` is False when the call ended earlier (a
    rejected instruction or the end of the chunk)."""
    count = 5
    while True:
        got = list(md.disasm(data[off:cend], addr, count))
        last = max((k for k, insn in enumerate(got) if insn.mnemonic.startswith("it")), default=0)
        if len(got) < count or len(got) - 1 - last >= 4:
            break
        count = last + 5
    return got, len(got) - 1 - last >= 4


def _thumb_it_block(md, data, off, cend, sec, pending, add, state):
    """:func:`_it_decode` applied to the sweep; returns ``(offset after the last instruction decoded, whole)``."""
    got, whole = _it_decode(md, data, off, cend, sec.addr + off)
    for insn in got:
        state[0] += 1
        rec = arm_record(insn)
        if rec[0]:
            _arm_apply(rec, insn.address, state[0], pending, add, sec, 4)
    if not got:
        return off, False
    return got[-1].address - sec.addr + got[-1].size, whole


def thumb_coverage(data: bytes, base: int, md) -> int | None:
    """The bytes of ``data`` (at ``base``) the plain Thumb sweep decodes: the sum of the sizes of its instructions
    (None: sweep instruction by instruction). The walk of :func:`thumb_section_constants` without the constants."""
    n = len(data)
    if base < 0 or base & 1 or base + n >= 1 << 32:
        return None
    m = n >> 1
    hws = struct.unpack("<%dH" % m, data[:m << 1])
    memo = _MEMO["thumb"]
    if len(memo) > _LIMIT:
        memo.clear()
    miss = {h for h in set(hws) if h < 0xE800 and not (h & 0xFF00 == 0xBF00 and h & 0xF)}
    miss.update(a | (b << 16) for a, b in zip(hws, hws[1:]) if a >= 0xE800)
    missing = sorted(miss.difference(memo))
    if missing:
        _learn_thumb(md, memo, missing)
    covered = 0
    off = 0
    while off < n:
        cend = min(n, off + cf.SWEEP_CHUNK)
        while off + 2 <= cend:
            hw = hws[off >> 1]
            if hw >= 0xE800:
                if off + 4 > cend:
                    break
                rec = memo[hw | (hws[(off >> 1) + 1] << 16)]
                size = 4
            elif hw & 0xFF00 == 0xBF00 and hw & 0xF:
                got, whole = _it_decode(md, data, off, cend, base + off)
                if got:
                    covered += sum(i.size for i in got)
                    off = got[-1].address - base + got[-1].size
                if whole:
                    continue
                break
            else:
                rec = memo[hw]
                size = 2
            if rec is _COMPLEX:
                rec = _decode_one(md, data, off, base + off, arm_record)
            if rec is None:
                break
            covered += size
            off += size
        if off < n:
            if cend < n and off > cend - 16:
                continue
            off += 2
    return covered
