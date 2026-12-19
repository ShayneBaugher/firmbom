"""Capstone-based block-local constant and address propagation for the weakness rules (W3).

What it does, per ELF binary:

1. Chooses the instruction set (ARM or Thumb for armv7; the mode that decodes more bytes of the code).
2. Decodes every executable section once (linear sweep) and records the basic-block starts: direct branch targets
   and the instruction after each branch, jump or return (after the delay slot on MIPS). It records every call site.
3. For each block that contains a call whose callee may matter (every indirect call, and direct calls resolved to a
   dynamic symbol), re-simulates that block from its start with a small abstract state and reads the argument
   registers at each call.

The abstract values are tuples, or None for unknown:

* ``("c", v)``      a constant (an address or an integer), masked to the word size
* ``("frame", off)`` an address in this function's frame, relative to the frame base at block entry
* ``("got", name)``  a value loaded from the GOT slot of dynamic symbol ``name`` (a function pointer)
* ``("ret", name)``  the return value of a call to ``name`` (``None`` when the callee is not a dynamic symbol)
* ``("arith", )``   the result of arithmetic on a value that is not a constant

Limits, stated on purpose: propagation never crosses a block boundary (a register or stack slot set in one block and
read in another is unknown); the MIPS global pointer is assumed to be the .got base plus 0x7ff0 (the o32 convention
that -fPIC code relies on); a PLT stub is named by simulating the first instructions at its address; memory is
modelled only for the frame. Every budget (decoded instructions, decoded bytes) is counted, and an overrun is
reported in the result instead of being waited out.
"""

from __future__ import annotations

import bisect
import struct
from dataclasses import dataclass, field
from typing import Any, Callable

from capstone import (CS_ARCH_ARM, CS_ARCH_ARM64, CS_ARCH_MIPS, CS_ARCH_X86, CS_GRP_CALL, CS_GRP_JUMP, CS_GRP_RET,
                      CS_MODE_32, CS_MODE_64, CS_MODE_ARM, CS_MODE_BIG_ENDIAN, CS_MODE_LITTLE_ENDIAN, CS_MODE_MIPS32,
                      CS_MODE_THUMB, Cs)
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_MEM, ARM64_OP_REG
from capstone.mips import MIPS_OP_IMM, MIPS_OP_MEM, MIPS_OP_REG
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

from ..analyze import armmemo
from ..analyze.code_features import mips_decode, disasm_chunk
from ..core.elf import EM_386, EM_AARCH64, EM_ARM, EM_MIPS, EM_X86_64, Elf
from . import armsweep, mipsview

GP_OFFSET = 0x7FF0
MAX_PLT_SIM = 8
DEFAULT_BUDGET_INSNS = 1_500_000
MAX_TEXT_BYTES = 16 << 20

Value = tuple | None
_ZERO_NAMES = frozenset({"zero", "xzr", "wzr"})


@dataclass
class Arch:
    name: str
    cs_arch: int
    cs_mode: int
    word: int  # bytes
    mask: int
    frame: frozenset
    args: tuple
    ret: str
    caller_saved: frozenset
    kind: str  # x86 | aarch64 | arm | mips
    is_arm: bool = False
    # further argument registers, read only for a call whose format argument lies past ``args`` (the FORTIFY
    # __snprintf_chk family has it fifth); on arm and mips the fifth argument is on the stack and stays unknown
    more_args: tuple = ()


def _x86_canon(n: str) -> str:
    sub = {}
    for full, subs in {"rax": ["eax", "ax", "al", "ah"], "rbx": ["ebx", "bx", "bl", "bh"],
                       "rcx": ["ecx", "cx", "cl", "ch"], "rdx": ["edx", "dx", "dl", "dh"],
                       "rsi": ["esi", "si", "sil"], "rdi": ["edi", "di", "dil"],
                       "rbp": ["ebp", "bp", "bpl"], "rsp": ["esp", "sp", "spl"]}.items():
        for s in subs:
            sub[s] = full
    for i in range(8, 16):
        sub[f"r{i}d"] = sub[f"r{i}w"] = sub[f"r{i}b"] = f"r{i}"
    return sub.get(n, n)


def _a64_canon(n: str) -> str:
    if n in _ZERO_NAMES:
        return "zero"
    if n == "wsp":
        return "sp"
    if n == "fp":
        return "x29"
    if n == "lr":
        return "x30"
    if len(n) >= 2 and n[0] == "w" and n[1:].isdigit():
        return "x" + n[1:]
    return n


_ARM_ALIAS = {"sb": "r9", "sl": "r10", "fp": "fp", "r11": "fp", "ip": "r12", "r13": "sp", "r14": "lr"}


def _arm_canon(n: str) -> str:
    return _ARM_ALIAS.get(n, n)


def _mips_canon(n: str) -> str:
    return "fp" if n == "s8" else ("zero" if n == "zero" else n)


_CANON = {"x86": _x86_canon, "aarch64": _a64_canon, "arm": _arm_canon, "mips": _mips_canon}

_X86_CALLER = frozenset({"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"})
_A64_CALLER = frozenset({f"x{i}" for i in range(18)})
_ARM_CALLER = frozenset({"r0", "r1", "r2", "r3", "r12", "lr"})
_MIPS_CALLER = frozenset({"v0", "v1", "a0", "a1", "a2", "a3", "at", "ra"} | {f"t{i}" for i in range(10)})


def arch_for(elf: Elf) -> Arch | None:
    m = elf.machine
    # only the stack pointer starts as the frame base: the other frame-pointer names are general callee-saved
    # registers in optimised code, and they become frame addresses only through an explicit copy from sp
    if m == EM_X86_64:
        return Arch("x86_64", CS_ARCH_X86, CS_MODE_64, 8, (1 << 64) - 1, frozenset({"rsp"}),
                    ("rdi", "rsi", "rdx", "rcx"), "rax", _X86_CALLER, "x86", more_args=("r8", "r9"))
    if m == EM_386:
        return Arch("i386", CS_ARCH_X86, CS_MODE_32, 4, (1 << 32) - 1, frozenset({"esp"}),
                    ("esp",), "eax", frozenset({"eax", "ecx", "edx"}), "x86")
    if m == EM_AARCH64:
        return Arch("aarch64", CS_ARCH_ARM64, CS_MODE_ARM, 8, (1 << 64) - 1, frozenset({"sp"}),
                    ("x0", "x1", "x2", "x3"), "x0", _A64_CALLER, "aarch64", more_args=("x4", "x5", "x6", "x7"))
    if m == EM_ARM and elf.bits == 32:
        return Arch("armv7", CS_ARCH_ARM, CS_MODE_ARM, 4, (1 << 32) - 1, frozenset({"sp"}),
                    ("r0", "r1", "r2", "r3"), "r0", _ARM_CALLER, "arm", is_arm=True)
    if m == EM_MIPS and elf.bits == 32:
        endian = CS_MODE_BIG_ENDIAN if elf.big_endian else CS_MODE_LITTLE_ENDIAN
        return Arch("mips32", CS_ARCH_MIPS, CS_MODE_MIPS32 | endian, 4, (1 << 32) - 1, frozenset({"sp"}),
                    ("a0", "a1", "a2", "a3"), "v0", _MIPS_CALLER, "mips")
    return None


def _mkcs(arch: Arch, thumb: bool = False) -> Cs:
    mode = arch.cs_mode
    if arch.is_arm:
        mode = CS_MODE_THUMB if thumb else CS_MODE_ARM
    cs = Cs(arch.cs_arch, mode)
    cs.detail = True
    return cs


_MAX_INSN = 16  # longer than any encoding (x86 at most 15 bytes)


def _sweep(cs: Cs, data: bytes, base: int, step: int):
    """Linear sweep that resynchronises after an undecodable encoding (skipping ``step`` bytes), so data inside
    the code and the other instruction set do not end the sweep."""
    off = 0
    n = len(data)
    chunk_size = 1 << 16
    while off < n:
        chunk = data[off:off + chunk_size]
        end = off  # relative offset just past the last instruction decoded from this chunk
        # (round 9) the view decoder: an instruction is valid only inside the caller's loop iteration; both callers
        # (the mode choice and the pass-1 sweep) read integers off it and keep none
        for ins in disasm_chunk(cs, chunk, base + off):
            yield ins
            end = ins.address + ins.size - base
        if end >= n:
            break
        if end == off:
            end = off + step  # nothing decodes here: skip one unit
        elif end - off < len(chunk) and (off + len(chunk) >= n or off + len(chunk) - end >= _MAX_INSN):
            end += step  # the decoder stopped at an undecodable encoding at ``end``
        # else: an instruction cut by the chunk's end; the next chunk starts with it whole
        off = end


def _step(arch: Arch, thumb: bool) -> int:
    if arch.kind == "x86":
        return 1
    if arch.is_arm and thumb:
        return 2
    return 4


def _choose_arm_mode(elf: Elf, arch: Arch) -> bool:
    """True when Thumb decodes more of the first executable bytes than ARM (ties: ARM)."""
    # the largest code section decides: a tiny .init says nothing about the instruction set of the program
    sec = max((s for s in elf.sections if s.executable and s.type != 8 and s.size),
              key=lambda s: (s.size, -s.addr), default=None)
    if sec is None:
        return False
    data = elf.vaddr_read(sec.addr, min(sec.size, 16384)) or b""
    best = {}
    for thumb in (False, True):
        best[thumb] = _coverage(arch, thumb, data, sec.addr)
    return best[True] > best[False]


def _coverage(arch: Arch, thumb: bool, data: bytes, base: int) -> int:
    """The bytes of ``data`` the linear sweep decodes in one instruction set (round 14: from the word memos when the
    section allows, else instruction by instruction)."""
    cs = _mkcs(arch, thumb)
    if thumb:
        got = armmemo.thumb_coverage(data, base, cs)
        if got is not None:
            return got
    else:
        recs = armsweep.records(cs, data, base)
        if recs is not None:
            return 4 * (len(recs) - recs.count(None))
    return sum(ins.size for ins in _sweep(cs, data, base, _step(arch, thumb)))


def _canon_reg(arch: Arch, name: str | None) -> str | None:
    if not name:
        return None
    return _CANON[arch.kind](name)


class _Budget(Exception):
    pass


_REG_CANON: dict[tuple[str, int], str | None] = {}


class Simulator:
    """Abstract state for one block. ``elf`` supplies GOT names and read-only literal words."""

    def __init__(self, elf: Elf, arch: Arch, cs_thumb: bool, plt_name, insn_budget: list[int],
                 summary_of=None, summary_mode: bool = False):
        self.elf = elf
        self.arch = arch
        self.thumb = cs_thumb
        self.plt_name = plt_name  # callable(addr) -> name for a direct call target
        self.budget = insn_budget  # one-element list, shared across blocks
        self.summary_of = summary_of  # callable(addr) -> one-level summary of an internal callee, or None
        self.summary_mode = summary_mode  # True: the entry arguments are symbolic ("arg", i)
        self.regs: dict[str, Value] = {}
        self.slots: dict[int, Value] = {}
        self.calls: list[dict[str, Any]] = []
        self.tainted: set[int] = set()
        self.sum_sinks: list[tuple[int, str, int]] = []  # (argument index, sink API, argument slot)
        self.sum_fills: set[int] = set()  # argument indexes an input API fills
        self.ret_name: str | None = None  # input API whose result is returned
        self.pc = 0
        self._groups: list = []
        self._T: dict[str, int] = _OP_TYPES[arch.kind]

    # --- block entry ----------------------------------------------------------------------------
    def enter(self) -> None:
        self.regs = {r: ("frame", 0) for r in self.arch.frame}
        if self.arch.kind == "mips":
            self.regs["gp"] = ("c", self._gp())
        if self.summary_mode:
            for i, r in enumerate(self.arch.args):
                self.regs[r] = ("arg", i)
        self.slots = {}
        self.tainted = set()

    def _gp(self) -> int:
        got = next((s for s in self.elf.sections if s.name == ".got"), None)
        return (got.addr + GP_OFFSET) & self.arch.mask if got else 0

    # --- value helpers ----------------------------------------------------------------------------
    def _mask(self, v: int) -> int:
        return v & self.arch.mask

    def _signed(self, v: int) -> int:
        """A masked word read as a signed displacement (frame offsets are negative below the frame base)."""
        half = (self.arch.mask + 1) >> 1
        return v - (self.arch.mask + 1) if v >= half else v

    def regval(self, name: str | None) -> Value:
        if name is None:
            return None
        if name == "zero":
            return ("c", 0)
        if name == "pc":
            return ("c", self._mask(self.pc))
        v = self.regs.get(name)
        if v is None and name in _FRAME_POINTERS.get(self.arch.kind, ()) and name not in self.regs:
            # the frame-pointer assumption (see mem_addr); a value taken from it only counts as dynamic through the
            # input taint of the buffer it names
            return ("frame", 0)
        return v

    def alu(self, op: str, a: Value, b: Value) -> Value:
        if a is None or b is None:
            return None
        if a[0] == "c" and b[0] == "c":
            x, y = a[1], b[1]
            if op == "add":
                r = x + y
            elif op == "sub":
                r = x - y
            elif op == "mul":
                r = x * y
            elif op == "and":
                r = x & y
            elif op == "or":
                r = x | y
            elif op == "xor":
                r = x ^ y
            elif op == "shl":
                r = x << (y & 63)
            elif op == "shr":
                r = x >> (y & 63)
            else:
                return None
            return ("c", self._mask(r))
        if op in ("add", "sub") and a[0] == "frame" and b[0] == "c":
            d = self._signed(b[1])
            return ("frame", a[1] + d if op == "add" else a[1] - d)
        if op == "add" and a[0] == "c" and b[0] == "frame":
            return ("frame", b[1] + self._signed(a[1]))
        if a[0] in ("ret", "arith") or b[0] in ("ret", "arith"):
            return ("arith",)
        return None

    def load(self, addr: Value, size: int) -> Value:
        if addr is None:
            return None
        if addr[0] == "c":
            a = addr[1]
            if a in self.elf.got:
                return ("got", self.elf.got[a])
            s = self.elf.section_at(a)
            if s is not None and not s.writable and s.type != 8:
                w = self.elf.word(a, size)
                return ("c", w) if w is not None else None
            return None
        if addr[0] == "frame":
            return self.slots.get(addr[1])
        return None

    def store(self, addr: Value, v: Value) -> None:
        if addr is not None and addr[0] == "frame":
            self.slots[addr[1]] = v

    def mem_addr(self, op) -> Value:
        base_name = self.arch_reg(op.mem.base)
        disp = op.mem.disp
        if self.arch.kind == "x86":
            if base_name == "rip":
                return ("c", self._mask(self.pc + disp))
            if op.mem.index:
                return None
        if self.arch.kind in ("aarch64", "arm") and op.mem.index:
            return None
        if base_name is None:
            return ("c", self._mask(disp))
        bv = self.regval(base_name)
        if bv is None and base_name in _FRAME_POINTERS.get(self.arch.kind, ()):
            # a frame pointer used as a memory base: -O0 code keeps it equal to the frame base, set in a prologue
            # outside this block; it is only assumed here, never as a value
            bv = ("frame", 0)
        if bv is None:
            return None
        if bv[0] == "c":
            return ("c", self._mask(bv[1] + disp))
        if bv[0] == "frame":
            return ("frame", bv[1] + disp)
        return None

    def _canon_id(self, reg_id: int, reg_name) -> str | None:
        """The canonical name of a Capstone register id (the name of an id never changes: cached per architecture)."""
        key = (self.arch.kind, reg_id)
        try:
            return _REG_CANON[key]
        except KeyError:
            name = _REG_CANON[key] = _canon_reg(self.arch, reg_name(reg_id))
            return name

    def arch_reg(self, reg_id: int) -> str | None:
        if not reg_id:
            return None
        return self._canon_id(reg_id, self._reg_name)

    def operand_val(self, op, size: int) -> Value:
        k = self.arch.kind
        if op.type == self._T["reg"]:
            return self.regval(self.arch_reg(op.reg))
        if op.type == self._T["imm"]:
            return ("c", self._mask(op.imm))
        if op.type == self._T["mem"]:
            return self.load(self.mem_addr(op), size)
        return None

    def _pinned(self, name: str) -> bool:
        """The MIPS global pointer is the same value in every function (the prologue recomputes it to that
        value), so writes to it are ignored and it stays the assumed constant."""
        return self.arch.kind == "mips" and name == "gp"

    def setreg(self, name: str | None, v: Value, done: set) -> None:
        if name is None or name in _ZERO_NAMES or name == "zero" or self._pinned(name):
            return
        self.regs[name] = v
        done.add(name)

    # --- one instruction --------------------------------------------------------------------------
    def step(self, ins) -> None:  # (see _ARM_MODELLED)
        self._reg_name = ins.reg_name
        self.pc = _pc_of(ins, self.arch, self.thumb)
        self.budget[0] -= 1
        if self.budget[0] < 0:
            raise _Budget()
        self._size = self.arch.word
        # (round 13) ``ins.group(g)`` is ``g in ins.groups``, and ``groups`` builds a list on every access: read once
        groups = ins.groups
        if CS_GRP_CALL in groups:
            self._call(ins, ins.operands)  # clobbers caller-saved registers and sets the return value itself
            return
        done: set[str] = set()
        if CS_GRP_JUMP in groups or CS_GRP_RET in groups:
            self._groups = groups
            self._jump(ins, ins.operands)
        elif self.arch.kind != "arm" or _arm_models(ins.mnemonic):
            # (round 15: an ARM instruction `_arm` has no case for only clobbers what it writes, so its operands are
            # not read)
            getattr(self, "_" + self.arch.kind)(ins, ins.operands, done)
        written = {self._canon_id(r, ins.reg_name) for r in ins.regs_write}
        for name in written:
            if name and name not in done and name not in _ZERO_NAMES and not self._pinned(name):
                self.regs[name] = None

    # per-architecture semantics -----------------------------------------------------------------
    def _x86(self, ins, ops, done) -> None:
        m = ins.mnemonic
        if m == "push" and ops:
            sp = self.alu("sub", self.regval("rsp"), ("c", self._word_bytes()))
            self.setreg("rsp", sp, done)
            self.store(sp, self.operand_val(ops[0], self._size))
            return
        if m == "pop" and ops:
            sp = self.regval("rsp")
            v = self.load(sp, self._size)
            if ops[0].type == self._T["reg"]:
                self.setreg(self.arch_reg(ops[0].reg), v, done)
            self.setreg("rsp", self.alu("add", sp, ("c", self._word_bytes())), done)
            return
        if not ops:
            return
        d = ops[0]
        if m in ("mov", "movabs", "movzx", "movsx", "movsxd", "movq"):
            if d.type == self._T["mem"]:
                self.store(self.mem_addr(d), self.operand_val(ops[1], self._size))
                return
            self.setreg(self.arch_reg(d.reg), self.operand_val(ops[1], self._size), done)
        elif m == "lea":
            self.setreg(self.arch_reg(d.reg), self.mem_addr(ops[1]), done)
        elif m in ("add", "sub", "imul", "xor", "and", "or", "shl", "shr", "sal", "sar", "inc", "dec") and \
                d.type == self._T["reg"]:
            dn = self.arch_reg(d.reg)
            if m == "xor" and len(ops) == 2 and ops[1].type == self._T["reg"] and \
                    self.arch_reg(ops[1].reg) == dn:
                self.setreg(dn, ("c", 0), done)
                return
            if len(ops) == 3:
                a, b = self.operand_val(ops[1], self._size), self.operand_val(ops[2], self._size)
            else:
                a = self.regval(dn)
                b = ("c", 1) if m in ("inc", "dec") else self.operand_val(ops[1], self._size)
            op = {"inc": "add", "dec": "sub", "sar": "shr", "sal": "shl", "imul": "mul"}.get(m, m)
            self.setreg(dn, self.alu(op, a, b), done)

    def _word_bytes(self) -> int:
        return self.arch.word

    def _push_pop_arm(self, ins, ops, done) -> bool:
        """ARM/Thumb push and pop of a register list (multi-register stack operations)."""
        m = ins.mnemonic
        if m not in ("push", "pop"):
            return False
        n = len(ops)
        sp = self.regval("sp")
        if m == "push":
            new = self.alu("sub", sp, ("c", 4 * n))
            self.setreg("sp", new, done)
            for i, op in enumerate(ops):
                self.store(self._plus4(new, 4 * i), self.operand_val(op, 4))
            return True
        for i, op in enumerate(ops):
            if op.type == self._T["reg"] and self.arch_reg(op.reg) != "pc":
                self.setreg(self.arch_reg(op.reg), self.load(self._plus4(sp, 4 * i), 4), done)
        self.setreg("sp", self.alu("add", sp, ("c", 4 * n)), done)
        return True

    def _plus4(self, addr: Value, n: int) -> Value:
        return _plus(addr, n, self.arch.mask)

    def _aarch64(self, ins, ops, done) -> None:
        m = ins.mnemonic
        if not ops:
            return
        d = ops[0]
        dn = self.arch_reg(d.reg) if d.type == self._T["reg"] else None
        if m == "mov":
            self.setreg(dn, self.operand_val(ops[1], 8), done)
        elif m in ("movz", "movn"):
            imm = ops[1].imm if ops[1].type == self._T["imm"] else None
            sh = ops[1].shift.value if len(ops) > 1 and getattr(ops[1], "shift", None) and \
                ops[1].shift.type else 0
            if imm is not None and m == "movz":
                self.setreg(dn, ("c", self._mask(imm << sh)), done)
        elif m == "movk":
            imm = ops[1].imm if ops[1].type == self._T["imm"] else None
            sh = ops[1].shift.value if getattr(ops[1], "shift", None) and ops[1].shift.type else 0
            cur = self.regval(dn)
            if imm is not None and cur is not None and cur[0] == "c":
                v = (cur[1] & ~(0xFFFF << sh)) | (imm << sh)
                self.setreg(dn, ("c", self._mask(v)), done)
        elif m == "adrp":
            if ops[1].type == self._T["imm"]:
                self.setreg(dn, ("c", self._mask(ops[1].imm)), done)
        elif m in ("add", "sub", "orr", "eor", "and", "lsl"):
            if len(ops) == 3:
                a = self.operand_val(ops[1], 8)
                b = self.operand_val(ops[2], 8)
                if m == "orr" and self.arch_reg(ops[1].reg if ops[1].type == self._T["reg"] else 0) == "zero":
                    self.setreg(dn, b, done)
                    return
                op = {"orr": "or", "eor": "xor", "lsl": "shl"}.get(m, m)
                self.setreg(dn, self.alu(op, a, b), done)
        elif m.startswith("ldp"):
            mo = ops[2] if len(ops) > 2 and ops[2].type == self._T["mem"] else None
            addr = self.mem_addr(mo) if mo is not None else None
            self.setreg(dn, self.load(addr, 8), done)
            if mo is not None and ops[1].type == self._T["reg"]:
                nxt = _plus(addr, 8, self.arch.mask)
                self.setreg(self.arch_reg(ops[1].reg), self.load(nxt, 8), done)
            self._writeback(ins, mo, ops, addr, done)
        elif m.startswith("ldr") or m.startswith("ldur") or m.startswith("ld"):
            src = ops[1] if len(ops) > 1 else None
            if src is None:
                return
            if src.type == self._T["mem"]:
                addr = self.mem_addr(src)
                self.setreg(dn, self.load(addr, 8), done)
                self._writeback(ins, src, ops, addr, done)
            elif src.type == self._T["imm"]:
                self.setreg(dn, self.load(("c", self._mask(src.imm)), 8), done)
        elif m.startswith("stp"):
            if len(ops) > 2 and ops[2].type == self._T["mem"]:
                addr = self.mem_addr(ops[2])
                self.store(addr, self.operand_val(ops[0], 8))
                if ops[1].type == self._T["reg"]:
                    self.store(_plus(addr, 8, self.arch.mask), self.operand_val(ops[1], 8))
                self._writeback(ins, ops[2], ops, addr, done)
        elif m.startswith("str") or m.startswith("stur"):
            if len(ops) > 1 and ops[1].type == self._T["mem"]:
                addr = self.mem_addr(ops[1])
                self.store(addr, self.operand_val(ops[0], 8))
                self._writeback(ins, ops[1], ops, addr, done)

    def _writeback(self, ins, mo, ops, addr, done) -> None:
        """Pre-index ``[base, #imm]!`` sets the base to the access address; post-index ``[base], #imm`` adds imm.
        Only a frame base is tracked; any other base is left to the generic clobber."""
        if mo is None or mo.mem.base == 0:
            return
        base = self.arch_reg(mo.mem.base)
        if base not in self.arch.frame:
            return
        if "!" in ins.op_str:
            if addr is not None and addr[0] == "frame":
                self.setreg(base, addr, done)
        elif ops and ops[-1].type == self._T["imm"] and ops[-1] is not mo:
            cur = self.regval(base)
            if cur is not None and cur[0] == "frame":
                self.setreg(base, ("frame", cur[1] + ops[-1].imm), done)

    def _arm(self, ins, ops, done) -> None:
        m = ins.mnemonic.rstrip("s") if ins.mnemonic in ("movs", "adds", "subs", "rsbs") else ins.mnemonic
        if self._push_pop_arm(ins, ops, done):
            return
        if not ops:
            return
        d = ops[0]
        dn = self.arch_reg(d.reg) if d.type == self._T["reg"] else None

        def plain(op) -> bool:
            # a shifted register operand is not a plain value; an immediate's shift is already in its value
            if op.type == self._T["imm"]:
                return True
            return getattr(op, "shift", None) is None or op.shift.type == 0

        if m == "mov":
            if len(ops) > 1 and plain(ops[1]):
                self.setreg(dn, self.operand_val(ops[1], 4), done)
        elif m == "movw":
            if ops[1].type == self._T["imm"]:
                self.setreg(dn, ("c", ops[1].imm & 0xFFFF), done)
        elif m == "movt":
            cur = self.regval(dn)
            if ops[1].type == self._T["imm"] and cur is not None and cur[0] == "c":
                self.setreg(dn, ("c", self._mask((cur[1] & 0xFFFF) | (ops[1].imm << 16))), done)
        elif m in ("add", "sub", "rsb", "orr", "eor", "and", "lsl"):
            if len(ops) in (3, 4) and plain(ops[2]):
                a = self.operand_val(ops[1], 4)
                b = self.operand_val(ops[2], 4)
                if len(ops) == 4 and ops[3].type == self._T["imm"] and b is not None and b[0] == "c":
                    # "#imm8, #rot": the immediate rotated right by 2*rot (the PLT stubs use this form)
                    rot = (2 * ops[3].imm) % 32
                    v = b[1] & 0xFFFFFFFF
                    b = ("c", ((v >> rot) | (v << (32 - rot))) & 0xFFFFFFFF if rot else v)
                op = {"rsb": "sub", "orr": "or", "eor": "xor", "lsl": "shl"}.get(m, m)
                if m == "rsb" and a is not None and b is not None:
                    a, b = b, a
                self.setreg(dn, self.alu(op, a, b), done)
        elif m.startswith("ldr"):
            if len(ops) > 1 and ops[1].type == self._T["mem"]:
                self.setreg(dn, self.load(self.mem_addr(ops[1]), 4), done)
        elif m.startswith("str"):
            if len(ops) > 1 and ops[1].type == self._T["mem"]:
                self.store(self.mem_addr(ops[1]), self.operand_val(ops[0], 4))

    def _mips(self, ins, ops, done) -> None:
        m = ins.mnemonic
        if not ops:
            return
        d = ops[0]
        dn = self.arch_reg(d.reg) if d.type == self._T["reg"] else None
        if m == "lui":
            if ops[1].type == self._T["imm"]:
                self.setreg(dn, ("c", self._mask((ops[1].imm & 0xFFFF) << 16)), done)
        elif m in ("addiu", "addi", "addu", "add", "subu", "sub", "ori", "or", "and", "andi"):
            if len(ops) == 3:
                a = self.operand_val(ops[1], 4)
                b = self.operand_val(ops[2], 4)
                op = {"addiu": "add", "addi": "add", "addu": "add", "subu": "sub", "ori": "or",
                      "andi": "and"}.get(m, m)
                if op == "or" and ops[2].type == self._T["reg"] and self.arch_reg(ops[2].reg) == "zero":
                    self.setreg(dn, a, done)
                    return
                if op == "add" and ops[2].type == self._T["reg"] and self.arch_reg(ops[2].reg) == "zero":
                    self.setreg(dn, a, done)
                    return
                self.setreg(dn, self.alu(op, a, b), done)
        elif m == "move":
            self.setreg(dn, self.operand_val(ops[1], 4), done)
        elif m in ("lw", "lh", "lhu", "lb", "lbu", "ld"):
            if len(ops) > 1 and ops[1].type == self._T["mem"]:
                self.setreg(dn, self.load(self.mem_addr(ops[1]), 4), done)
        elif m in ("sw", "sh", "sb", "sd"):
            if len(ops) > 1 and ops[1].type == self._T["mem"]:
                self.store(self.mem_addr(ops[1]), self.operand_val(ops[0], 4))

    # calls and jumps --------------------------------------------------------------------------
    def _target(self, ins, ops) -> tuple[Value, int | None]:
        """(value of the target register or memory, direct target address or None)."""
        if ops and ops[0].type == self._T["imm"]:
            return None, ops[0].imm & ~1 if self.arch.is_arm else ops[0].imm
        if not ops:
            return None, None
        op = ops[-1] if self.arch.kind == "mips" else ops[0]
        return self.operand_val(op, self.arch.word), None

    def _callee(self, v: Value, direct: int | None) -> str | None:
        if direct is not None:
            return self.plt_name(direct)
        if v is None:
            return None
        if v[0] == "got":
            return v[1]
        if v[0] == "c":
            return self.plt_name(v[1])
        return None

    def _call_args(self, callee: str | None) -> tuple:
        """The argument registers' values at a call: the arch's usual ones, and for a format API whose format
        argument lies past them, the further registers up to it (where the arch passes it in one)."""
        regs = self.arch.args
        slot = FORMAT_APIS.get(callee, -1) if callee is not None else -1
        if slot >= len(regs):
            regs = regs + self.arch.more_args[:slot + 1 - len(regs)]
        return tuple(self.regval(a) for a in regs)

    def _call(self, ins, ops) -> None:
        v, direct = self._target(ins, ops)
        callee = self._callee(v, direct)
        args = self._call_args(callee)
        tainted = frozenset(self.tainted)
        if self.summary_mode:
            self._note_for_summary(callee, args)
        self.calls.append({"addr": ins.address, "callee": callee, "args": args, "tail": False,
                           "frame_tainted": tainted})
        # one-level summary of an internal callee (only in block simulation, never inside a summary)
        summary = None
        if callee is None and direct is not None and self.summary_of is not None and not self.summary_mode:
            summary = self.summary_of(direct)
        if summary is not None:
            for i, api, slot in summary["sinks"]:
                synth = [None] * max(len(self.arch.args), slot + 1)
                synth[slot] = args[i] if i < len(args) else None
                self.calls.append({"addr": ins.address, "callee": api, "args": tuple(synth), "tail": False,
                                   "frame_tainted": tainted, "via": direct})
            for i in summary["fills"]:
                a = args[i] if i < len(args) else None
                if a is not None and a[0] == "frame":
                    self.tainted.add(a[1])
        self._taint(callee, args)
        # a call may write through any frame address it was given (or through an unknown pointer): forget the
        # stack model for the rest of the block
        if any(a is None or a[0] == "frame" for a in args):
            self.slots.clear()
        for r in self.arch.caller_saved:
            self.regs[r] = None
        if summary is not None and summary["returns"]:
            self.regs[self.arch.ret] = ("ret", summary["returns"])
        else:
            self.regs[self.arch.ret] = ("ret", callee)

    def _note_for_summary(self, callee: str | None, args: tuple) -> None:
        """Summary mode: which symbolic arguments reach an input fill or a sink."""
        for a in args:
            if a is not None and a[0] == "arg" and callee in INPUT_FILL:
                self.sum_fills.add(a[1])
        slot = None
        if callee in FORMAT_APIS:
            slot = FORMAT_APIS[callee]
        elif callee in EXEC_APIS:
            slot = EXEC_APIS[callee]
        elif callee in COPY_APIS:
            slot = 0
        if slot is not None and slot < len(args) and args[slot] is not None and args[slot][0] == "arg":
            self.sum_sinks.append((args[slot][1], callee, slot))

    def _taint(self, callee: str | None, args: tuple) -> None:
        """Frame buffers that input may have written: the buffer given to an input API, and a destination that a
        copy or format call fills from a non-literal source. Only these are later read as dynamic."""
        if callee is None:
            return
        frame_args = [a[1] for a in args if a is not None and a[0] == "frame"]
        if callee in INPUT_FILL:
            self.tainted.update(frame_args)
            return
        if callee in COPY_FILL and len(args) >= 2 and args[0] is not None and args[0][0] == "frame":
            src = args[1]
            if src is not None and (src[0] == "frame" and src[1] in self.tainted or
                                    src[0] in ("ret", "arith") or self._writable_src(src)):
                self.tainted.add(args[0][1])

    def _writable_src(self, v: Value) -> bool:
        """A source address in writable data (its content may be anything the program stored there)."""
        if v is None or v[0] != "c":
            return False
        s = self.elf.section_at(v[1])
        return s is not None and s.writable

    def _jump(self, ins, ops) -> None:
        if CS_GRP_RET in self._groups:
            if self.summary_mode and self.ret_name is None:
                r = self.regs.get(self.arch.ret)
                if r is not None and r[0] == "ret" and r[1] in INPUT_SOURCES:
                    self.ret_name = r[1]
            return
        v, direct = self._target(ins, ops)
        if direct is not None:
            callee = self.plt_name(direct)
            if callee is not None:
                args = self._call_args(callee)
                self.calls.append({"addr": ins.address, "callee": callee, "args": args, "tail": True,
                                   "frame_tainted": frozenset(self.tainted)})


_OP_TYPES = {
    "x86": {"reg": X86_OP_REG, "imm": X86_OP_IMM, "mem": X86_OP_MEM},
    "aarch64": {"reg": ARM64_OP_REG, "imm": ARM64_OP_IMM, "mem": ARM64_OP_MEM},
    "arm": {"reg": ARM_OP_REG, "imm": ARM_OP_IMM, "mem": ARM_OP_MEM},
    "mips": {"reg": MIPS_OP_REG, "imm": MIPS_OP_IMM, "mem": MIPS_OP_MEM},
}


def _disasm_block(elf: Elf, cs: Cs, start: int, end: int, arch: Arch | None = None) -> list:
    data = elf.vaddr_read(start, end - start)
    if not data:
        return []
    if arch is not None and arch.kind == "mips":
        # (round 13) rebuilt from the words' templates; None: this block is decoded by Capstone
        done = mipsview.block(cs, data, start, bool(arch.cs_mode & CS_MODE_BIG_ENDIAN))
        if done is not None:
            return done
    # (round 14) Capstone's own instruction objects over the decoder's result array, without a copy of each record and
    # its detail; both callers read integers and strings off an instruction and keep none past their loop iteration
    return disasm_chunk(cs, data, start)


@dataclass
class BinaryAnalysis:
    arch: str | None = None
    calls: list[dict[str, Any]] = field(default_factory=list)
    decoded_insns: int = 0
    simulated_insns: int = 0
    blocks_simulated: int = 0
    budget_exceeded: bool = False
    skipped: str | None = None


def _plt_namer(elf: Elf, arch: Arch, thumb: bool, cs: Cs,
               plt_ranges: list[tuple[int, int]]) -> Callable[[int], str | None]:
    """The function naming a PLT entry by the GOT slot its stub loads (None outside the PLT), with a cache."""
    name_cache: dict[int, str | None] = {}
    stub_cs_cache: list = []  # (round 14) one decoder for the stubs, made on the first PLT address

    def plt_name(addr: int) -> str | None:
        if addr in name_cache:
            return name_cache[addr]
        name = None
        if any(lo <= addr < hi for lo, hi in plt_ranges):
            # PLT stubs of ARM binaries are ARM code even when the caller is Thumb (reached by blx)
            stub_thumb = False if arch.is_arm else thumb
            if not stub_cs_cache:
                stub_cs_cache.append(_mkcs(arch, stub_thumb) if arch.is_arm else cs)
            stub_cs = stub_cs_cache[0]
            sim = Simulator(elf, arch, stub_thumb, lambda a: None, [MAX_PLT_SIM * 4])
            sim.enter()
            data = elf.vaddr_read(addr, 4 * 16) or b""
            try:
                for ins in stub_cs.disasm(data, addr, MAX_PLT_SIM):
                    sim._reg_name = ins.reg_name
                    sim.pc = _pc_of(ins, arch, stub_thumb)
                    hit = None
                    for op in ins.operands:
                        if op.type == sim._T["mem"]:
                            a = sim.mem_addr(op)
                            if a is not None and a[0] == "c" and a[1] in elf.got:
                                hit = elf.got[a[1]]
                    if hit is not None:
                        name = hit
                        break
                    sim.step(ins)  # run the stub's own arithmetic (adrp/add/ldr chains) before the next check
            except _Budget:
                name = None
        name_cache[addr] = name
        return name

    return plt_name


@dataclass
class _SweepTables:
    starts: set[int] = field(default_factory=set)
    calls: list[tuple[int, int | None]] = field(default_factory=list)
    pred_count: dict[int, int] = field(default_factory=dict)  # direct jumps and calls into each address
    cond_pred: dict[int, int] = field(default_factory=dict)  # the conditional branch that jumps to each address (last one seen)
    uncond_after: set[int] = field(default_factory=set)  # addresses that follow an unconditional transfer (no fall-through into them)
    regions: list[tuple[int, int]] = field(default_factory=list)


# (round 13) MIPS words are decoded one by one (4 bytes, aligned, no context), and the same word decodes the same at
# any address except for the operand that names a target. The pass-1 sweep reads only a word's group (call, jump,
# return), whether it never falls through, and its first operand when that is an immediate. So each distinct word is
# decoded once into (kind, unconditional, mode, value) and the sweep replays the record: kind 0 other, 1 call,
# 2 jump/return; mode -1 no direct target, 0 the target is ``value``, 1 the word's address plus ``value``, 2 the
# address's 256 MB region plus ``value``. A word that moves with its address another way keeps the instruction-by-
# instruction sweep (``_AddressDependent``), as does a section outside 0..4 GiB or off a 4-byte boundary. A word the
# decoder rejects is None.
_MIPS_SWEEP_NONE = (0, False, -1, 0)
_MIPS_SWEEP_MEMO: dict[bool, dict[int, tuple | None]] = {False: {}, True: {}}
_MIPS_SWEEP_LIMIT = 1 << 20


class _AddressDependent(Exception):
    pass


def _mips_sweep_record(ins) -> tuple:
    groups = ins.groups
    if CS_GRP_CALL in groups:
        kind, uncond = 1, False
    elif CS_GRP_JUMP in groups or CS_GRP_RET in groups:
        kind, uncond = 2, CS_GRP_RET in groups or _unconditional(ins)
    else:
        return _MIPS_SWEEP_NONE
    ops = ins.operands
    if ops and ops[0].type == MIPS_OP_IMM:
        return (kind, uncond, 0, ops[0].imm)
    return (kind, uncond, -1, 0)


def _mips_sweep_learn(cs: Cs, memo: dict, words: list[int], big: bool) -> None:
    """Decode the distinct ``words`` not in ``memo`` and record each; a word with an immediate target is decoded at
    two more addresses to tell an absolute target from one that moves with the address."""
    order = "big" if big else "little"
    # (the words sit far from 0 and from 4 GiB, so no target wraps; the three regions differ)
    b0 = 0x40000000
    recs = mips_decode(cs, words, order, b0, _mips_sweep_record)
    cand = [i for i, r in enumerate(recs) if r is not None and r[2] == 0]
    if cand:
        sub = [words[i] for i in cand]
        shifted = [(b, mips_decode(cs, sub, order, b, _mips_sweep_record)) for b in (0x50000040, 0x60000000)]
        for k, i in enumerate(cand):
            r0 = recs[i]
            v = r0[3]
            for _b, rs in shifted:
                r = rs[k]
                if r is None or r[:3] != r0[:3]:
                    raise _AddressDependent
            if all(rs[k][3] == v for _, rs in shifted):
                continue
            if all(rs[k][3] == v + b - b0 + 4 * (k - i) for b, rs in shifted):
                recs[i] = (r0[0], r0[1], 1, v - b0 - 4 * i)  # a branch target: the word's address and an offset
            elif all(rs[k][3] == (v & 0x0FFFFFFF) | ((b + 4 * k) & 0xF0000000) for b, rs in shifted):
                recs[i] = (r0[0], r0[1], 2, v & 0x0FFFFFFF)  # a jump target: the 256 MB region and 28 bits
            else:
                raise _AddressDependent
    for w, r in zip(words, recs):
        memo[w] = r


def _mips_sweep_records(cs: Cs, data: bytes, base: int, big: bool) -> list | None:
    """The record of every 4-byte word of ``data`` (None when the decoder rejects it); None overall when the
    section must be swept instruction by instruction."""
    n = len(data) >> 2
    if base < 0 or base & 3 or base + len(data) >= 1 << 32:
        return None
    words = struct.unpack((">%dI" if big else "<%dI") % n, data[:n << 2])
    memo = _MIPS_SWEEP_MEMO[big]
    if len(memo) > _MIPS_SWEEP_LIMIT:
        memo.clear()
    missing = sorted(set(words).difference(memo))
    if missing:
        try:
            _mips_sweep_learn(cs, memo, missing, big)
        except _AddressDependent:
            return None
    recs = [memo[w] for w in words]
    # a jump target in the last word of a 256 MB region may belong to the next region: sweep one by one
    first = ((0x0FFFFFFC - base) & 0x0FFFFFFF) >> 2
    if any(r is not None and r[2] == 2 for r in recs[first::1 << 26]):
        return None
    return recs


def _sweep_mips_section(sw: _SweepTables, recs: list, base: int, plt_ranges: list[tuple[int, int]],
                        out: BinaryAnalysis, budget: list[int], delay: int = 8, clear_low: bool = False,
                        limit: int = 1 << 32) -> bool:
    """The body of :func:`_sweep_text` for one MIPS (or, round 14, ARM-mode: ``delay`` 4, ``clear_low``) section, from
    its word records (False, with nothing changed, when a direct target would leave the 32-bit address space: sweep
    that section one by one)."""
    starts, calls, pred_count, cond_pred, uncond_after = (sw.starts, sw.calls, sw.pred_count, sw.cond_pred,
                                                          sw.uncond_after)
    items = []
    for i, r in enumerate(recs):
        if r is None or not r[0]:
            continue
        kind, uncond, mode, v = r
        addr = base + 4 * i
        tgt = None if mode < 0 else (v if mode == 0 else (addr + v if mode == 1 else v | (addr & 0xF0000000)))
        if tgt is not None and not 0 <= tgt < limit:
            return False
        items.append((addr, kind, uncond, tgt & ~1 if clear_low and tgt is not None else tgt))
    decoded = len(recs) - recs.count(None)
    if budget[0] - decoded < 0:
        out.decoded_insns += budget[0] + 1
        budget[0] = -1
        raise _Budget()
    out.decoded_insns += decoded
    budget[0] -= decoded
    for addr, kind, uncond, tgt in items:
        if kind == 1:
            calls.append((addr, tgt))
            if tgt is not None:
                pred_count[tgt] = pred_count.get(tgt, 0) + 1
            continue
        if tgt is not None:
            starts.add(tgt)
            pred_count[tgt] = pred_count.get(tgt, 0) + 1
            if not uncond:
                cond_pred[tgt] = addr
            if any(lo <= tgt < hi for lo, hi in plt_ranges):
                calls.append((addr, tgt))
        if uncond:
            starts.add(addr + delay)
            uncond_after.add(addr + delay)
    return True


def _sweep_text(elf: Elf, text: list, cs: Cs, arch: Arch, thumb: bool, plt_ranges: list[tuple[int, int]],
                out: BinaryAnalysis, budget: list[int]) -> _SweepTables:
    """Pass 1 of ``analyze``: a linear sweep of the code sections for block starts and call sites. Raises
    ``_Budget`` when the instruction budget runs out."""
    sw = _SweepTables()
    starts, calls, pred_count, cond_pred, uncond_after, regions = (sw.starts, sw.calls, sw.pred_count, sw.cond_pred,
                                                                   sw.uncond_after, sw.regions)
    for sec in text:
        data = elf.vaddr_read(sec.addr, sec.size) or b""
        regions.append((sec.addr, sec.addr + len(data)))
        if arch.kind == "mips":
            recs = _mips_sweep_records(cs, data, sec.addr, bool(arch.cs_mode & CS_MODE_BIG_ENDIAN))
            if recs is not None and _sweep_mips_section(sw, recs, sec.addr, plt_ranges, out, budget):
                continue
        elif arch.is_arm and not thumb:  # (round 14) ARM mode: the same, one word at a time
            recs = armsweep.records(cs, data, sec.addr)
            if recs is not None and _sweep_mips_section(sw, recs, sec.addr, plt_ranges, out, budget, 4, True, 1 << 31):
                continue
        for ins in _sweep(cs, data, sec.addr, _step(arch, thumb)):
            out.decoded_insns += 1
            budget[0] -= 1
            if budget[0] < 0:
                raise _Budget()
            delay = 8 if arch.kind == "mips" else ins.size
            groups = ins.groups  # (``ins.group(g)`` is ``g in ins.groups``, which builds the list on every call)
            if CS_GRP_CALL in groups:
                tgt = _direct(ins, arch)
                calls.append((ins.address, tgt))
                if tgt is not None:
                    pred_count[tgt] = pred_count.get(tgt, 0) + 1
            elif CS_GRP_JUMP in groups or CS_GRP_RET in groups:
                tgt = _direct(ins, arch)
                uncond = CS_GRP_RET in groups or _unconditional(ins)
                if tgt is not None:
                    starts.add(tgt)
                    pred_count[tgt] = pred_count.get(tgt, 0) + 1
                    if not uncond:
                        cond_pred[tgt] = ins.address
                    if any(lo <= tgt < hi for lo, hi in plt_ranges):
                        calls.append((ins.address, tgt))
                # state resets at a direct target (a join point) and after an unconditional transfer; a
                # conditional branch falls through with its state intact
                if uncond:
                    starts.add(ins.address + delay)
                    uncond_after.add(ins.address + delay)
    return sw


def _single_predecessors(arch: Arch, sw: _SweepTables) -> dict[int, int]:
    """Block start -> the conditional branch that is its only predecessor.

    A block whose start has exactly one predecessor, a conditional branch that falls through nowhere else, takes its
    entry state from the state just before that branch (recursively, to a fixed depth). Juliet's sink often sits at
    the taken target of a check; without this the value from the source is lost at the join. MIPS is excluded: its
    delay slot runs before the target, so the state before the branch is not the state at the target."""
    single: dict[int, int] = {}
    if arch.kind != "mips":
        region_starts = {lo for lo, _hi in sw.regions}
        for tgt, addr in sw.cond_pred.items():
            if sw.pred_count.get(tgt) == 1 and tgt not in sw.uncond_after and tgt not in region_starts:
                single[tgt] = addr
    return single


def analyze(elf: Elf, wanted: frozenset[str], budget_insns: int = DEFAULT_BUDGET_INSNS) -> BinaryAnalysis:
    """Find the calls to the names in ``wanted`` (and every indirect call) with their argument values."""
    out = BinaryAnalysis()
    arch = arch_for(elf)
    if arch is None:
        out.skipped = "architecture not analysed"
        return out
    out.arch = arch.name
    text = [s for s in elf.sections if s.executable and s.alloc and s.type != 8 and s.size]
    if sum(s.size for s in text) > MAX_TEXT_BYTES:
        out.skipped = "code larger than the analysis limit"
        return out
    thumb = _choose_arm_mode(elf, arch) if arch.is_arm else False
    cs = _mkcs(arch, thumb)
    plt_ranges = [(s.addr, s.addr + s.size) for s in elf.sections
                  if s.executable and (s.name.startswith(".plt") or s.name.startswith(".iplt")
                                       or s.name == ".MIPS.stubs")]
    budget = [budget_insns]
    plt_name = _plt_namer(elf, arch, thumb, cs, plt_ranges)

    # pass 1: linear sweep, block starts and call sites
    try:
        sw = _sweep_text(elf, text, cs, arch, thumb, plt_ranges, out, budget)
    except _Budget:
        out.budget_exceeded = True
        out.decoded_insns = budget_insns - budget[0]
        return out
    starts, calls, regions = sw.starts, sw.calls, sw.regions
    for lo, _hi in regions:
        starts.add(lo)
    order = sorted(starts)
    budget[0] = budget_insns - out.decoded_insns
    # pass 2: simulate only the blocks holding a call that can matter. A direct call matters when its target is
    # a PLT entry naming a wanted symbol; an indirect call cannot be filtered before simulation, so every block
    # that holds one is simulated.
    sum_cache: dict[int, dict[str, Any] | None] = {}
    # call sites of sink and input APIs, sorted: a callee can only have a useful summary when one lies in its window
    relevant = SINK_OR_INPUT
    interesting_sites = sorted(addr for addr, tgt in calls if tgt is not None and plt_name(tgt) in relevant)

    def summary_of(t: int) -> dict[str, Any] | None:
        """One-level summary of the internal function at ``t``: the symbolic arguments that reach a sink or an
        input fill, and whether it returns an input value. Simulated from its entry over one block (bounded by
        SUMMARY_BYTES and SUMMARY_INSNS), with its own budget that also draws on the binary's budget. A callee with
        no sink or input call in that window is not simulated at all."""
        if t in sum_cache:
            return sum_cache[t]
        sum_cache[t] = None
        if any(lo <= t < hi for lo, hi in plt_ranges):
            return None
        k = bisect.bisect_left(interesting_sites, t)
        if k >= len(interesting_sites) or interesting_sites[k] >= t + SUMMARY_BYTES:
            return None
        region_end = next((hi for lo, hi in regions if lo <= t < hi), None)
        if region_end is None or budget[0] <= 0:
            return None
        i = bisect.bisect_right(order, t)
        end = min(order[i] if i < len(order) else region_end, region_end, t + SUMMARY_BYTES)
        if end <= t:
            return None
        sb = [min(SUMMARY_INSNS, budget[0])]
        sim = Simulator(elf, arch, thumb, plt_name, sb, summary_mode=True)
        sim.enter()
        before = sb[0]
        try:
            for ins in _disasm_block(elf, cs, t, end, arch):
                if ins.address >= end:
                    break
                sim._reg_name = ins.reg_name
                sim.step(ins)
        except _Budget:
            pass
        used = before - sb[0]
        budget[0] -= used
        out.simulated_insns += used
        sinks = sorted(set(sim.sum_sinks))
        fills = sorted(sim.sum_fills)
        if not sinks and not fills and sim.ret_name is None:
            return None
        res = {"sinks": sinks, "fills": fills, "returns": sim.ret_name}
        sum_cache[t] = res
        return res

    need: set[int] = set()
    for addr, tgt in calls:
        if tgt is not None:
            name = plt_name(tgt)
            if name is None and summary_of(tgt) is None:
                continue
            if name is not None and name not in wanted:
                continue
        i = bisect.bisect_right(order, addr) - 1
        if i >= 0:
            need.add(order[i])
    single = _single_predecessors(arch, sw)
    found: dict[int, dict[str, Any]] = {}

    def block_end(start: int) -> int | None:
        i = bisect.bisect_right(order, start)
        region_end = next((hi for lo, hi in regions if lo <= start < hi), None)
        end = order[i] if i < len(order) else region_end
        if end is None:
            return None
        if region_end is not None and end > region_end:
            end = region_end
        return end

    def simulate(start: int, stop_at: int | None = None, depth: int = 0) -> Simulator | None:
        end = block_end(start)
        if end is None:
            return None
        sim = Simulator(elf, arch, thumb, plt_name, budget, summary_of=summary_of)
        sim.enter()
        if depth == 0:
            out.blocks_simulated += 1
        pred = single.get(start) if depth < MAX_CHAIN_DEPTH else None
        if pred is not None:
            pstart = order[bisect.bisect_right(order, pred) - 1]
            psim = simulate(pstart, stop_at=pred, depth=depth + 1)
            if psim is not None:
                sim.regs = dict(psim.regs)
                sim.slots = dict(psim.slots)
                sim.tainted = set(psim.tainted)
        before = budget[0]
        try:
            for ins in _disasm_block(elf, cs, start, end, arch):
                if ins.address >= end or (stop_at is not None and ins.address >= stop_at):
                    break
                sim._reg_name = ins.reg_name
                sim.step(ins)
        finally:
            out.simulated_insns += before - budget[0]
        for c in sim.calls:
            if c["callee"] is not None and c["callee"] in wanted:
                found.setdefault(c["addr"], c)
        return sim

    try:
        for start in sorted(need):
            simulate(start)
    except _Budget:
        out.budget_exceeded = True
    out.calls = sorted(found.values(), key=lambda c: c["addr"])
    return out


def _plus(addr: Value, n: int, mask: int) -> Value:
    if addr is None:
        return None
    if addr[0] == "c":
        return ("c", (addr[1] + n) & mask)
    if addr[0] == "frame":
        return ("frame", addr[1] + n)
    return None


_ARM_MODELLED = frozenset({"push", "pop", "mov", "movs", "movw", "movt", "add", "adds", "sub", "subs", "rsb", "rsbs",
                           "orr", "eor", "and", "lsl"})  # the mnemonics `Simulator._arm` has a case for, besides ldr*/str*


def _arm_models(mnemonic: str) -> bool:
    return mnemonic in _ARM_MODELLED or mnemonic.startswith(("ldr", "str"))


def _pc_of(ins, arch: Arch, thumb: bool) -> int:
    """The value a PC-relative operand sees at this instruction."""
    if arch.kind == "x86":
        return ins.address + ins.size
    if arch.kind == "arm":
        return ins.address + (4 if thumb else 8)
    return ins.address


INPUT_FILL = frozenset({"recv", "recvfrom", "read", "fgets", "gets", "fread", "getline", "scanf", "fscanf",
                        "sscanf", "__isoc99_scanf", "__isoc99_fscanf", "__isoc99_sscanf", "__isoc99_swscanf",
                        "fgetws", "wscanf"})
COPY_FILL = frozenset({"strcpy", "strncpy", "strcat", "strncat", "memcpy", "memmove"})
# sinks: the argument slot that must be a literal (format, command) or that bounds a copy destination
FORMAT_APIS = {"printf": 0, "fprintf": 1, "sprintf": 1, "snprintf": 2, "dprintf": 1, "syslog": 1,
               "asprintf": 1, "vprintf": 0, "vfprintf": 1, "vsprintf": 1, "vsnprintf": 2,
               "wprintf": 0, "fwprintf": 1, "swprintf": 2, "vwprintf": 0, "vfwprintf": 1, "vswprintf": 2,
               # _FORTIFY_SOURCE builds call these instead (glibc debug/*_chk.c prototypes): a flag argument
               # comes before the format, and for the s(n)printf family the buffer size(s) too
               "__printf_chk": 1,  # (int flag, const char *fmt, ...)
               "__vprintf_chk": 1,  # (int flag, fmt, va_list)
               "__fprintf_chk": 2,  # (FILE *, int flag, fmt, ...)
               "__vfprintf_chk": 2,  # (FILE *, int flag, fmt, va_list)
               "__dprintf_chk": 2,  # (int fd, int flag, fmt, ...)
               "__vdprintf_chk": 2,  # (int fd, int flag, fmt, va_list)
               "__syslog_chk": 2,  # (int pri, int flag, fmt, ...)
               "__vsyslog_chk": 2,  # (int pri, int flag, fmt, va_list)
               "__asprintf_chk": 2,  # (char **, int flag, fmt, ...)
               "__vasprintf_chk": 2,  # (char **, int flag, fmt, va_list)
               "__sprintf_chk": 3,  # (char *s, int flag, size_t slen, fmt, ...)
               "__vsprintf_chk": 3,  # (char *s, int flag, size_t slen, fmt, va_list)
               "__snprintf_chk": 4,  # (char *s, size_t maxlen, int flag, size_t slen, fmt, ...)
               "__vsnprintf_chk": 4,  # (char *s, size_t maxlen, int flag, size_t slen, fmt, va_list)
               "__wprintf_chk": 1, "__vwprintf_chk": 1, "__fwprintf_chk": 2, "__vfwprintf_chk": 2,
               "__swprintf_chk": 4, "__vswprintf_chk": 4}  # (wchar_t *s, size_t n, int flag, size_t slen, fmt, ...)
EXEC_APIS = {"system": 0, "popen": 0, "execl": 0, "execlp": 0, "execle": 0, "execv": 0, "execvp": 0,
             "execve": 0}
TEMP_APIS = frozenset({"tmpnam", "tempnam", "mktemp"})
COPY_APIS = frozenset({"gets", "strcpy", "strcat"})
ALLOC_ARGS = {"malloc": (0,), "calloc": (0, 1), "realloc": (1,)}
INPUT_SOURCES = frozenset({"getenv", "fgets", "gets", "read", "recv", "recvfrom", "fread", "getline", "malloc",
                           "calloc", "realloc", "strdup"})
SUMMARY_BYTES = 1024  # the first block of a callee, for its one-level summary
SUMMARY_INSNS = 400
MAX_CHAIN_DEPTH = 3
SINK_OR_INPUT = frozenset(FORMAT_APIS) | frozenset(EXEC_APIS) | COPY_APIS | INPUT_FILL | INPUT_SOURCES

_FRAME_POINTERS = {"x86": ("rbp",), "aarch64": ("x29",), "arm": ("fp",), "mips": ("fp",)}

_UNCONDITIONAL = frozenset({"jmp", "b", "b.w", "br", "bx", "j", "jr", "ljmp", "ret", "retq"})


def _unconditional(ins) -> bool:
    """A jump with no fall-through: unconditional branches by mnemonic (conditional forms carry a condition)."""
    return ins.mnemonic in _UNCONDITIONAL


def _direct(ins, arch: Arch) -> int | None:
    ops = ins.operands
    if not ops:
        return None
    op = ops[0]
    if op.type != _OP_TYPES[arch.kind]["imm"]:
        return None
    return op.imm & ~1 if arch.is_arm else op.imm
