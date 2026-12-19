"""Code-level features of an executable: the constants its machine code loads, read with Capstone.

A stripped static copy of a library keeps almost no strings or symbol names, but its machine code still carries the
constants the source wrote into it (table sizes, magic numbers, initial state, protocol codes). This module reads the
executable sections of an ELF file by a linear sweep (no execution, no relocation) and yields the constants each
instruction stream loads, with the split loads re-joined:

* ARM and Thumb-2: ``movw`` + ``movt`` pairs and ``ldr`` literal-pool words; any other immediate operand of a
  non-branch instruction.
* AArch64: ``movz``/``movk`` chains, ``ldr`` literal words, other immediate operands.
* MIPS (both byte orders): ``lui`` + ``ori`` / ``addiu``, other immediates.
* RISC-V (32 and 64 bit): ``lui`` + ``addi`` / ``addiw``, other immediates.
* x86 and x86-64: immediate operands of non-branch instructions.

Capstone is an OPTIONAL dependency. Without it :func:`available` is False and :func:`extract` raises
:class:`CapstoneMissing`; the code-match detector then records that the capability is absent (see
``detectors/code_match.py``) and the scan goes on without this evidence.

The filter :func:`keep_value` drops values that say nothing about a library: below 0x10000, addresses inside the
image, all-ones and low-ones masks, powers of two, and values with at most two distinct bytes. The same filter is
used for the reference pack (``tools/build_code_pack.py``) and for the scanned file, so the two agree.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

try:  # optional dependency
    import capstone as _cs
    from capstone import CS_ARCH_ARM, CS_ARCH_ARM64, CS_ARCH_MIPS, CS_ARCH_RISCV, CS_ARCH_X86
    from capstone import (CS_GRP_CALL, CS_GRP_JUMP, CS_MODE_32, CS_MODE_64, CS_MODE_ARM, CS_MODE_BIG_ENDIAN,
                          CS_MODE_LITTLE_ENDIAN, CS_MODE_MIPS32, CS_MODE_RISCV32, CS_MODE_RISCV64, CS_MODE_RISCVC,
                          CS_MODE_THUMB)
    from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG, ARM_REG_PC
    from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_REG
    from capstone.mips import MIPS_OP_IMM, MIPS_OP_REG
    from capstone.riscv import RISCV_OP_IMM, RISCV_OP_REG
    from capstone.x86 import X86_OP_IMM
    HAVE_CAPSTONE = True
except ImportError:  # pragma: no cover - exercised by the no-Capstone test through monkeypatching
    _cs = None
    HAVE_CAPSTONE = False
    ARM_OP_IMM = ARM_OP_MEM = ARM_OP_REG = ARM_REG_PC = ARM64_OP_IMM = ARM64_OP_REG = None
    MIPS_OP_IMM = MIPS_OP_REG = RISCV_OP_IMM = RISCV_OP_REG = X86_OP_IMM = None

EM_386 = 3
EM_MIPS = 8
EM_ARM = 40
EM_X86_64 = 62
EM_AARCH64 = 183
EM_RISCV = 243

SHF_EXECINSTR = 0x4
SHF_ALLOC = 0x2
SHT_NOBITS = 8
PT_LOAD = 1

# A pending load older than this many instructions is not re-joined (a split constant is built within a few).
JOIN_WINDOW = 4
# Immediate values are counted at this width per arch (bit width of the machine word).
ARCHS_64 = frozenset({"x86_64", "aarch64", "riscv64"})


class CapstoneMissing(RuntimeError):
    """Raised by :func:`extract` when the optional Capstone dependency is not installed."""


def available() -> bool:
    return HAVE_CAPSTONE


@dataclass(frozen=True)
class Section:
    """An executable section: its address (the object file's section offset for relocatable files), its file bytes
    and whether it is loaded (its addresses are image addresses)."""

    addr: int
    data: bytes
    loaded: bool


def arch_keys(machine: int, bits: int, big_endian: bool) -> list[str]:
    """The Capstone decodings to try for an ELF machine: an ARM file is decoded both as ARM and as Thumb, because
    stripped firmware has no mapping symbols to tell the two apart (wrong-mode decodes add values the pack does not
    carry, so they do not match)."""
    if machine == EM_386 and bits == 32:
        return ["x86"]
    if machine == EM_X86_64 and bits == 64:
        return ["x86_64"]
    if machine == EM_ARM and bits == 32 and not big_endian:
        return ["arm", "thumb"]
    if machine == EM_AARCH64 and bits == 64 and not big_endian:
        return ["aarch64"]
    if machine == EM_MIPS and bits == 32:
        return ["mipseb" if big_endian else "mipsel"]
    if machine == EM_RISCV:
        return ["riscv64" if bits == 64 else "riscv32"]
    return []


def word_bits(arch: str) -> int:
    return 64 if arch in ARCHS_64 else 32


def keep_value(value: int, bits: int, span: tuple[int, int] | None = None) -> bool:
    """True for a constant that can identify a library. Dropped: values below 0x10000 (instruction-sized offsets),
    values inside ``span`` (addresses of the image), all-ones and low-ones masks (``v & (v + 1) == 0``), powers of
    two, and values whose word has at most two distinct bytes (zero-fill, byte patterns, sign-extended small
    numbers)."""
    v = value & ((1 << bits) - 1)
    if v < 0x10000:
        return False
    if span is not None and span[0] <= v < span[1]:
        return False
    if v & (v + 1) == 0 or v & (v - 1) == 0:
        return False
    return len(set(v.to_bytes(bits // 8, "little"))) > 2


def _mask(arch: str) -> int:
    return (1 << word_bits(arch)) - 1


def _ldr_literal_word(sec: Section, addr: int, size: int, big_endian: bool) -> int | None:
    """The ``size``-byte word stored at address ``addr`` inside the section (None outside it)."""
    off = addr - sec.addr
    if off < 0 or off + size > len(sec.data):
        return None
    return int.from_bytes(sec.data[off:off + size], "big" if big_endian else "little")


def _sext(value: int, bits: int) -> int:
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


def _make_viewer():
    """A ``disasm`` that yields Capstone's own ``CsInsn`` objects over the decoder's result array instead of over a
    copy of each record (``CsInsn.__init__`` copies the record and its detail, about half of the time of a sweep).
    Every attribute is Capstone's own code reading the same bytes, so the values are the same; an instruction is only
    valid until its chunk is released, so a caller must not keep one past its loop iteration. None when this Capstone
    lacks the pieces (then ``Cs.disasm`` is used)."""
    try:
        import ctypes
        lib, record = _cs._cs, _cs._cs_insn
        insn_cls, ok, error = _cs.CsInsn, _cs.CS_ERR_OK, _cs.CsError
    except AttributeError:  # pragma: no cover - a Capstone without these names
        return None
    _OPERAND_FIELD = {CS_ARCH_ARM: "arm", CS_ARCH_ARM64: "arm64", CS_ARCH_MIPS: "mips", CS_ARCH_RISCV: "riscv",
                      CS_ARCH_X86: "x86"}

    class _View(insn_cls):
        def __init__(self, cs, raw):  # (not calling super().__init__: that is the copy this class avoids)
            self._raw = raw
            self._cs = cs

        @property
        def operands(self):
            # the operand records themselves, not copies of them (``get_arch_info`` copies each one)
            name = _OPERAND_FIELD.get(self._cs.arch)
            if name is None:
                return insn_cls.__getattr__(self, "operands")
            a = getattr(self._raw.detail.contents.arch, name)
            return a.operands[:a.op_count]

    def disasm(md, code: bytes, offset: int):
        found = ctypes.POINTER(record)()
        res = lib.cs_disasm(md.csh, code, len(code), offset, 0, ctypes.byref(found))
        if res > 0:
            try:
                for i in range(res):
                    yield _View(md, found[i])
            finally:
                lib.cs_free(found, res)
        else:
            status = lib.cs_errno(md.csh)
            if status != ok:
                raise error(status)

    return disasm


_VIEW_DISASM = _make_viewer() if HAVE_CAPSTONE else None


def disasm_chunk(md, code: bytes, offset: int):
    """The instructions Capstone decodes from ``code`` (stopping at the first it cannot decode), valid only while
    the caller is inside the loop that receives them."""
    if _VIEW_DISASM is not None and type(code) is bytes:
        return _VIEW_DISASM(md, code, offset)
    return md.disasm(code, offset)


def section_constants(sec: Section, arch: str) -> list[tuple[int, int]]:
    """(address, value) for every constant the section's linear sweep loads, in address order and without the
    filter (see :func:`keep_value`). Addresses are the section's addresses plus the offset of the instruction."""
    if not HAVE_CAPSTONE:
        raise CapstoneMissing("capstone is not installed")
    mode, cs_arch = _cs_mode(arch)
    md = _cs.Cs(cs_arch, mode)
    md.detail = True
    if arch == "mipsel" or arch == "mipseb":
        done = _mips_section_constants(sec, arch, md)
        if done is not None:
            return done
    elif arch in ("arm", "thumb", "aarch64"):
        # (round 14) each distinct instruction word decoded once; None keeps the sweep below
        from . import armmemo
        fast = {"arm": armmemo.arm_section_constants, "thumb": armmemo.thumb_section_constants,
                "aarch64": armmemo.a64_section_constants}[arch]
        done = fast(sec, md)
        if done is not None:
            return done
    out: list[tuple[int, int]] = []
    add = out.append
    mask = _mask(arch)
    bits = word_bits(arch)
    # pending split loads: register -> (instruction index, value so far, instruction address)
    pending: dict[object, tuple[int, int]] = {}
    index = 0
    pc_bias = 4 if arch == "thumb" else 8
    step = _STEP[arch]
    data = sec.data
    off = 0
    while off < len(data):
        # Capstone stops at the first word it cannot decode (data in the code section, padding): the sweep resumes
        # after it, one minimum instruction length later. The slice is decoded in chunks; an instruction cut by the
        # chunk's end is decoded again from its own start.
        end = min(len(data), off + SWEEP_CHUNK)
        for insn in disasm_chunk(md, data[off:end], sec.addr + off):
            off = insn.address - sec.addr + insn.size
            index += 1
            groups = insn.groups
            if CS_GRP_JUMP in groups or CS_GRP_CALL in groups:
                continue
            ops = insn.operands
            mn = insn.mnemonic
            if arch == "arm" or arch == "thumb":
                _arm_constants(insn, ops, mn, index, pending, add, sec, pc_bias, mask)
            elif arch == "aarch64":
                _a64_constants(insn, ops, mn, index, pending, add, sec, mask)
            elif arch in ("mipsel", "mipseb"):
                _mips_constants(insn, ops, mn, index, pending, add, mask)
            elif arch in ("riscv32", "riscv64"):
                _riscv_constants(insn, ops, mn, index, pending, add, mask)
            else:  # x86, x86_64
                for op in ops:
                    if op.type == X86_OP_IMM:
                        size = op.size or (bits // 8)
                        if size >= 4:
                            add((insn.address, op.imm & ((1 << (8 * size)) - 1)))
        if off < len(data):
            if end < len(data) and off > end - 16:
                continue  # an instruction cut by the chunk's end: decode it in the next chunk
            off += step  # an undecodable word: skip one minimum instruction length
    return out


SWEEP_CHUNK = 1 << 16


_STEP = {"x86": 1, "x86_64": 1, "arm": 4, "thumb": 2, "aarch64": 4, "mipsel": 4, "mipseb": 4, "riscv32": 2,
         "riscv64": 2}


def _cs_mode(arch: str):
    if arch == "x86":
        return CS_MODE_32, CS_ARCH_X86
    if arch == "x86_64":
        return CS_MODE_64, CS_ARCH_X86
    if arch == "arm":
        return CS_MODE_ARM, CS_ARCH_ARM
    if arch == "thumb":
        return CS_MODE_THUMB, CS_ARCH_ARM
    if arch == "aarch64":
        return CS_MODE_ARM, CS_ARCH_ARM64
    if arch == "mipsel":
        return CS_MODE_MIPS32 | CS_MODE_LITTLE_ENDIAN, CS_ARCH_MIPS
    if arch == "mipseb":
        return CS_MODE_MIPS32 | CS_MODE_BIG_ENDIAN, CS_ARCH_MIPS
    if arch == "riscv64":  # rv64gc objects mix 16-bit (C extension) and 32-bit instructions
        return CS_MODE_RISCV64 | CS_MODE_RISCVC, CS_ARCH_RISCV
    if arch == "riscv32":
        return CS_MODE_RISCV32 | CS_MODE_RISCVC, CS_ARCH_RISCV
    raise ValueError(f"unknown architecture key {arch}")


def _arm_constants(insn, ops, mn, index, pending, add, sec, pc_bias, mask):
    IMM, MEM, REG = ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG
    if mn == "movw" and len(ops) == 2 and ops[1].type == IMM and ops[0].type == REG:
        pending[ops[0].reg] = (index, ops[1].imm & 0xFFFF)
        return
    if mn == "movt" and len(ops) == 2 and ops[1].type == IMM and ops[0].type == REG:
        p = pending.get(ops[0].reg)
        if p is not None and index - p[0] <= JOIN_WINDOW:
            add((insn.address, ((ops[1].imm & 0xFFFF) << 16) | p[1]))
        return
    if mn.startswith("ldr") and not mn.startswith("ldrex") and len(ops) == 2 and ops[1].type == MEM:
        m = ops[1].mem
        if m.base == ARM_REG_PC and m.index == 0:
            base = (insn.address + pc_bias) & ~3
            word = _ldr_literal_word(sec, base + m.disp, 4, False)
            if word is not None:
                add((insn.address, word))
        return
    for op in ops:
        if op.type == IMM:
            add((insn.address, op.imm & 0xFFFFFFFF))


def _a64_constants(insn, ops, mn, index, pending, add, sec, mask):
    if mn in ("adr", "adrp"):
        return
    if (mn.startswith("ldr") or mn.startswith("ldrsw")) and len(ops) == 2 and ops[0].type == ARM64_OP_REG \
            and ops[1].type == ARM64_OP_IMM:
        size = 8 if mn == "ldr" and _is_x_reg(insn, ops[0].reg) else 4
        word = _ldr_literal_word(sec, ops[1].imm, size, False)
        if word is not None:
            add((insn.address, word))
        return
    if mn in ("movz", "mov", "movk") and len(ops) == 2 and ops[0].type == ARM64_OP_REG \
            and ops[1].type == ARM64_OP_IMM:
        shift = ops[1].shift.value if ops[1].shift.type else 0
        imm = ops[1].imm & 0xFFFF if mn != "mov" or shift else ops[1].imm
        reg = ops[0].reg
        if mn == "movk":
            p = pending.get(reg)
            base = p[1] if p is not None and index - p[0] <= JOIN_WINDOW else 0
            value = (base & ~(0xFFFF << shift)) | ((imm & 0xFFFF) << shift)
        else:
            value = imm << shift
        pending[reg] = (index, value & mask)
        add((insn.address, value & mask))
        return
    for op in ops:
        if op.type == ARM64_OP_IMM:
            add((insn.address, op.imm & mask))


def _is_x_reg(insn, reg) -> bool:
    return "x" in insn.reg_name(reg) if reg else False


def _mips_constants(insn, ops, mn, index, pending, add, mask):
    REG = MIPS_OP_REG
    if mn == "lui" and len(ops) == 2 and ops[0].type == REG and ops[1].type == MIPS_OP_IMM:
        value = (ops[1].imm & 0xFFFF) << 16
        pending[ops[0].reg] = (index, value)
        add((insn.address, value))
        return
    if mn in ("ori", "addiu") and len(ops) == 3 and ops[0].type == REG and ops[1].type == REG \
            and ops[2].type == MIPS_OP_IMM:
        p = pending.get(ops[1].reg)
        if p is not None and index - p[0] <= JOIN_WINDOW:
            lo = ops[2].imm & 0xFFFF if mn == "ori" else _sext(ops[2].imm, 16)
            value = (p[1] + lo) & 0xFFFFFFFF if mn == "addiu" else (p[1] | lo)
            pending[ops[0].reg] = (index, value)
            add((insn.address, value))
            return
    for op in ops:
        if op.type == MIPS_OP_IMM:
            add((insn.address, op.imm & 0xFFFFFFFF))


# MIPS words are decoded one by one (4 bytes, aligned, no context: the decoder gives the same instruction for the
# same word at any address except for the operands that name an address, which are re-derived: see ``rels``). A program repeats few distinct words (one in seven in a 1.5 MB text section), so each distinct word
# is decoded once and the sweep reads its recorded effect: (kind, dst, src, lo, is_ori, imms, rels).
#   kind 0: counted, no constant;  1: ``lui`` (dst register, value in lo);  2: ``ori``/``addiu`` dst, src, lo;
#   kind 3: only the immediate operands ``imms`` (already masked).  A word the decoder rejects is None.  ``rels``:
#   None, or per immediate (mode, value): 0 absolute, 1 the word's address plus value (mod 2^32), 2 value plus the
#   address's 256 MB region. (A word that moves with its address another way keeps the instruction-by-instruction sweep.)
_MIPS_MEMO: dict[str, dict[int, tuple | None]] = {"mipsel": {}, "mipseb": {}}
_MIPS_MEMO_LIMIT = 1 << 20
_MIPS_NONE = (0, 0, 0, 0, False, (), None, 0)


def _mips_record(insn) -> tuple:
    groups = insn.groups
    if CS_GRP_JUMP in groups or CS_GRP_CALL in groups:
        return _MIPS_NONE
    ops = insn.operands
    mn = insn.mnemonic
    REG = MIPS_OP_REG
    if mn == "lui" and len(ops) == 2 and ops[0].type == REG and ops[1].type == MIPS_OP_IMM:
        return (1, ops[0].reg, 0, (ops[1].imm & 0xFFFF) << 16, False, (), None, insn.id)
    imms = tuple(op.imm & 0xFFFFFFFF for op in ops if op.type == MIPS_OP_IMM)
    if mn in ("ori", "addiu") and len(ops) == 3 and ops[0].type == REG and ops[1].type == REG \
            and ops[2].type == MIPS_OP_IMM:
        lo = ops[2].imm & 0xFFFF if mn == "ori" else _sext(ops[2].imm, 16)
        return (2, ops[0].reg, ops[1].reg, lo, mn == "ori", imms, None, insn.id)
    return (3, 0, 0, 0, False, imms, None, insn.id) if imms else _MIPS_NONE


class _AddressDependent(Exception):
    """A MIPS word whose operands change with its address in a way the memo does not model."""


def _mips_probe(insn) -> tuple:
    """What the decoder read of a word decoded at another address: its id and its immediate operands."""
    return insn.id, tuple(op.imm & 0xFFFFFFFF for op in insn.operands if op.type == MIPS_OP_IMM)


def mips_decode(md, words: list[int], order: str, base: int, make=_mips_record) -> list:
    """``make`` of each word's instruction (None when the decoder rejects the word), the words laid out from address
    ``base``."""
    recs: list = [None] * len(words)
    buf = b"".join(w.to_bytes(4, order) for w in words)
    off = 0
    while off < len(buf):
        end = min(len(buf), off + SWEEP_CHUNK)
        for insn in disasm_chunk(md, buf[off:end], base + off):
            off = insn.address - base
            recs[off >> 2] = make(insn)
            off += insn.size
        if off < len(buf):
            if end < len(buf) and off > end - 16:
                continue
            off += 4
    return recs


def _mips_learn(md, memo: dict, words: list[int], big_endian: bool) -> None:
    """Decode the words not in ``memo`` (distinct words) and record each. A word with an immediate operand is decoded
    at two more addresses: an operand equal at all three is absolute, one that moves with the address (a branch
    target the decoder does not group as a jump) is kept as an offset from the word's address; anything else raises
    :class:`_AddressDependent` and nothing is recorded."""
    order = "big" if big_endian else "little"
    recs = mips_decode(md, words, order, 0)
    # (``ori`` and ``addiu`` take a literal: no address is in them, so only the other words with an immediate are
    # decoded again)
    cand = [i for i, r in enumerate(recs) if r is not None and r[5] and r[0] != 2]
    if cand:
        sub = [words[i] for i in cand]
        shifted = [(b, mips_decode(md, sub, order, b, _mips_probe)) for b in (0x40, 0x10000000)]
        for k, i in enumerate(cand):
            r0 = recs[i]
            rels = []
            for p, v in enumerate(r0[5]):
                for b, rs in shifted:
                    r = rs[k]
                    if r is None or r[0] != r0[7] or len(r[1]) != len(r0[5]):
                        raise _AddressDependent
                if all(rs[k][1][p] == v for _, rs in shifted):
                    rels.append((0, v))
                elif all(rs[k][1][p] == (v + b + 4 * (k - i)) & 0xFFFFFFFF for b, rs in shifted):
                    rels.append((1, (v - 4 * i) & 0xFFFFFFFF))  # a branch target: the word's address and an offset
                elif all(rs[k][1][p] == (v & 0x0FFFFFFF) | ((b + 4 * k) & 0xF0000000) for b, rs in shifted):
                    rels.append((2, v & 0x0FFFFFFF))  # a jump target: the address's 256 MB region and 28 bits
                else:
                    raise _AddressDependent
            if any(m for m, _ in rels):
                recs[i] = (*r0[:6], tuple(rels), r0[7])
    for w, r in zip(words, recs):
        memo[w] = r


def _mips_section_constants(sec: Section, arch: str, md) -> list[tuple[int, int]] | None:
    """:func:`section_constants` for MIPS: the same sweep, with each distinct word decoded once (None when a word's
    operands depend on its address in a way the memo does not model: the caller then sweeps instruction by
    instruction)."""
    data = sec.data
    n = len(data) >> 2
    if sec.addr < 0 or sec.addr + len(data) >= 1 << 32:
        return None
    fmt = (">%dI" if arch == "mipseb" else "<%dI") % n
    words = struct.unpack(fmt, data[:n << 2])
    memo = _MIPS_MEMO[arch]
    if len(memo) > _MIPS_MEMO_LIMIT:
        memo.clear()
    missing = sorted(set(words).difference(memo))
    if missing:
        try:
            _mips_learn(md, memo, missing, arch == "mipseb")
        except _AddressDependent:
            return None
    out: list[tuple[int, int]] = []
    add = out.append
    pending: dict[object, tuple[int, int]] = {}
    index = 0
    addr = sec.addr - 4
    for w in words:
        addr += 4
        rec = memo[w]
        if rec is None:
            continue
        index += 1
        kind = rec[0]
        if kind == 0:
            continue
        if kind == 1:
            pending[rec[1]] = (index, rec[3])
            add((addr, rec[3]))
            continue
        if kind == 2:
            p = pending.get(rec[2])
            if p is not None and index - p[0] <= JOIN_WINDOW:
                value = (p[1] | rec[3]) if rec[4] else (p[1] + rec[3]) & 0xFFFFFFFF
                pending[rec[1]] = (index, value)
                add((addr, value))
                continue
        if rec[6] is None:
            for imm in rec[5]:
                add((addr, imm))
        else:
            for mode, v in rec[6]:
                if mode == 0:
                    add((addr, v))
                elif mode == 1:
                    add((addr, (addr + v) & 0xFFFFFFFF))
                elif (addr & 0x0FFFFFFF) >= 0x0FFFFFFC:
                    return None  # (the region of the next word may be the decoder's: sweep one by one)
                else:
                    add((addr, v | (addr & 0xF0000000)))
    return out


def _riscv_constants(insn, ops, mn, index, pending, add, mask):
    REG = RISCV_OP_REG
    if mn.startswith("c."):  # compressed forms: c.lui rd, imm / c.addi rd, imm (rd is also the source)
        mn = mn[2:]
    if mn == "lui" and len(ops) == 2 and ops[0].type == REG and ops[1].type == RISCV_OP_IMM:
        value = _sext((ops[1].imm & 0xFFFFF) << 12, 32) & mask
        pending[ops[0].reg] = (index, value)
        add((insn.address, value))
        return
    if mn in ("addi", "addiw") and ops and ops[0].type == REG and ops[-1].type == RISCV_OP_IMM:
        if len(ops) == 3 and ops[1].type == REG:
            src = ops[1].reg
        elif len(ops) == 2:
            src = ops[0].reg
        else:
            src = None
        p = pending.get(src) if src is not None else None
        if p is not None and index - p[0] <= JOIN_WINDOW:
            value = (p[1] + _sext(ops[-1].imm, 12)) & mask
            pending[ops[0].reg] = (index, value)
            add((insn.address, value))
            return
    for op in ops:
        if op.type == RISCV_OP_IMM:
            add((insn.address, op.imm & mask))


def sections_of(elf) -> list[Section]:
    """Executable sections of a parsed ELF (``weakness.elfmap.Elf``) as :class:`Section` values. Loaded sections
    keep their addresses; relocatable objects (no loaded segments) keep their section-relative addresses."""
    out = []
    for s in elf.sections:
        if not s.executable or s.type == SHT_NOBITS or s.size == 0:
            continue
        data = elf.data[s.offset:s.offset + s.size]
        if len(data) != s.size:
            continue
        out.append(Section(addr=s.addr, data=data, loaded=bool(s.flags & SHF_ALLOC)))
    return out


def image_span(elf) -> tuple[int, int] | None:
    """[low, high) of the loaded image's addresses (the sections marked alloc), the span addresses are dropped
    from."""
    spans = [(s.addr, s.addr + s.size) for s in elf.sections if s.flags & SHF_ALLOC and s.size]
    if not spans:
        return None
    return min(a for a, _ in spans), max(b for _, b in spans)


def extract(elf) -> list[tuple[int, int]]:
    """Filtered (address, value) constants of every executable section of a parsed ELF file, for each Capstone
    decoding of its architecture. Raises :class:`CapstoneMissing` without Capstone."""
    if not HAVE_CAPSTONE:
        raise CapstoneMissing("capstone is not installed")
    keys = arch_keys(elf.machine, elf.bits, elf.big_endian)
    secs = sections_of(elf)
    span = image_span(elf)
    out: list[tuple[int, int]] = []
    for arch in keys:
        bits = word_bits(arch)
        for sec in secs:
            for addr, value in section_constants(sec, arch):
                if keep_value(value, bits, span):
                    out.append((addr, value))
    return out
