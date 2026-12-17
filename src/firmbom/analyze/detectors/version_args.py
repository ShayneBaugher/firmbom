"""A release a library prints from immediate arguments.

Some libraries keep no release string and build it at run time from their version macros: cJSON_Version() is
sprintf(buf, "%i.%i.%i", CJSON_VERSION_MAJOR, CJSON_VERSION_MINOR, CJSON_VERSION_PATCH) and onig_version() is
snprintf(s, 12, "%d.%d.%d", ONIGURUMA_VERSION_MAJOR, ...). The release is then three small constants the compiler
loads into the call's arguments.

Where the project is already named in the same ELF file, each load of its release major into the major's argument
(found by its encoding) is the start of a straight-line simulation with capstone: from the function boundary before
it to the first call after it, constants and register copies are followed, any other write forgets a register, and
stack stores keep the arguments passed in memory (ARM, MIPS o32). The release is the three argument values at that
call, taken only when exactly one distinct triple is found in the file. x86-64, AArch64, ARM and Thumb, and MIPS in
either byte order are decoded; without capstone nothing is reported.
"""

from __future__ import annotations

import mmap
import re
import struct

from ...model import Candidate, Evidence
from ..rules.index import get_database
from ._util import item

try:  # a declared dependency; abstain rather than fail where it is missing
    import capstone as _cs
except ImportError:  # pragma: no cover - depends on the environment
    _cs = None

MAX_FILE = 64 << 20
MIN_FILE = 2048
BEFORE = 64   # bytes decoded before the major's load
AFTER = 64    # bytes after it in which the call must come
MAX_ANCHORS = 64

# project -> (format string it prints its release with, markers of which one must be in the file, release major,
#             index of the call argument that carries the major)
PROJECTS: dict[str, tuple[bytes, tuple[bytes, ...], int, int]] = {
    "cjson": (b"%i.%i.%i\0", (b"%1.15g\0", b"cJSON"), 1, 2),        # sprintf(buf, fmt, major, minor, patch)
    "oniguruma": (b"%d.%d.%d\0", (b"Oniguruma %d.%d.%d",), 6, 3),   # snprintf(s, n, fmt, major, minor, teeny)
}

Triple = tuple[int, int, int]


class _Target:
    """One instruction set: capstone mode, argument registers, the stack offset of the first memory argument, and
    the byte patterns of loading a small constant into a register (prefilter for the simulation)."""

    def __init__(self, name, arch, mode, args, stack_base, step, sp, zero=None):
        self.name, self.arch, self.mode, self.args = name, arch, mode, args
        self.stack_base, self.step, self.sp, self.zero = stack_base, step, sp, zero

    def anchors(self, buf, major: int, first: int):
        reg = self.args[first] if first < len(self.args) else None
        if self.name == "x86_64":
            if reg is None:
                return
            ops = {"rdi": b"\xbf", "rsi": b"\xbe", "rdx": b"\xba", "rcx": b"\xb9", "r8": b"\x41\xb8", "r9": b"\x41\xb9"}
            pat = re.escape(ops[reg] + struct.pack("<I", major))
        elif self.name == "aarch64":
            if reg is None:
                return
            pat = re.escape(struct.pack("<I", 0x52800000 | major << 5 | int(reg[1:])))
        elif self.name == "thumb":  # movs rd, #major
            pat = re.escape(bytes([major])) + (re.escape(bytes([0x20 | int(reg[1:])])) if reg else rb"[\x20-\x27]")
        elif self.name == "arm":  # mov rd, #major
            pat = re.escape(bytes([major])) + rb"[\x00\x10\x20\x30\x40\x50\x60\x70\x80\x90\xa0\xb0\xc0]\xa0\xe3"
        elif self.name == "mipsel":  # addiu rt, zero, major
            pat = re.escape(struct.pack("<H", major)) + rb"[\x00-\x1f]\x24"
        else:  # mips big-endian
            pat = rb"\x24[\x00-\x1f]" + re.escape(struct.pack(">H", major))
        for m in re.finditer(pat, buf):
            if m.start() % self.step == 0:
                yield m.start()


def _targets_for(buf) -> list[_Target]:
    if _cs is None or buf[:4] != b"\x7fELF":
        return []
    le = buf[5] == 1
    machine = struct.unpack_from("<H" if le else ">H", buf, 0x12)[0]
    if machine == 62 and buf[4] == 2:
        return [_Target("x86_64", _cs.CS_ARCH_X86, _cs.CS_MODE_64,
                        ["rdi", "rsi", "rdx", "rcx", "r8", "r9"], None, 1, "rsp")]
    if machine == 183:
        return [_Target("aarch64", _cs.CS_ARCH_ARM64, _cs.CS_MODE_ARM, [f"x{i}" for i in range(8)], None, 4, "sp")]
    if machine == 40 and le:
        a = [f"r{i}" for i in range(4)]
        return [_Target("thumb", _cs.CS_ARCH_ARM, _cs.CS_MODE_THUMB, a, 0, 2, "sp"),
                _Target("arm", _cs.CS_ARCH_ARM, _cs.CS_MODE_ARM, a, 0, 4, "sp")]
    if machine == 8:
        mode = _cs.CS_MODE_MIPS32 | (_cs.CS_MODE_LITTLE_ENDIAN if le else _cs.CS_MODE_BIG_ENDIAN)
        return [_Target("mipsel" if le else "mips", _cs.CS_ARCH_MIPS, mode, ["a0", "a1", "a2", "a3"], 16, 4, "sp",
                        zero="zero")]
    return []


_X86_ALIAS = {}
for _r64, _alts in {"rax": "eax ax al", "rbx": "ebx bx bl", "rcx": "ecx cx cl", "rdx": "edx dx dl",
                    "rsi": "esi si sil", "rdi": "edi di dil", "rbp": "ebp bp bpl", "rsp": "esp sp spl"}.items():
    for _a in _alts.split():
        _X86_ALIAS[_a] = _r64
for _i in range(8, 16):
    for _suf in ("d", "w", "b"):
        _X86_ALIAS[f"r{_i}{_suf}"] = f"r{_i}"


def _canon(t: _Target, name: str) -> str:
    if t.name == "x86_64":
        return _X86_ALIAS.get(name, name)
    if t.name == "aarch64" and name[:1] == "w" and name[1:].isdigit():
        return "x" + name[1:]
    if t.name in ("arm", "thumb"):
        return {"r13": "sp", "r14": "lr", "r15": "pc", "r12": "ip", "r11": "fp"}.get(name, name)
    return name.lstrip("$")


def _md(t: _Target):
    md = _cs.Cs(t.arch, t.mode)
    md.detail = True
    return md


def _boundary(ins) -> bool:
    """A return or an unconditional jump: the code before it is another function or path."""
    if ins.group(_cs.CS_GRP_RET):
        return True
    return ins.group(_cs.CS_GRP_JUMP) and ins.mnemonic in ("jmp", "b", "j", "br", "bx", "jr")


def _simulate(t: _Target, md, buf, anchor: int, first: int) -> Triple | None:
    insns = None
    for start in range(max(0, anchor - BEFORE), anchor + 1, t.step):
        seq = list(md.disasm(bytes(buf[start: anchor + AFTER]), start))
        if any(i.address == anchor for i in seq):
            insns = seq
            break
    if not insns:
        return None
    regs: dict[str, int] = {}
    stack: dict[int, int] = {}
    T = {"reg": 1, "imm": 2, "mem": 3}  # REG/IMM/MEM operand types: the same values in every capstone arch module
    mips = t.name.startswith("mips")
    calling = False  # MIPS: the call was seen; its delay slot runs before it

    def at_call() -> Triple | None:
        vals = []
        for k in (first, first + 1, first + 2):
            if k < len(t.args):
                vals.append(regs.get(t.args[k]))
            else:
                vals.append(stack.get(t.stack_base + 4 * (k - len(t.args))) if t.stack_base is not None else None)
        if None in vals:
            return None
        return vals[0], vals[1], vals[2]

    for ins in insns:
        is_call = ins.group(_cs.CS_GRP_CALL) or (mips and ins.mnemonic in ("jal", "jalr", "bal"))
        if ins.address < anchor and (_boundary(ins) or is_call):
            regs.clear()  # another function, path or call before the major's load
            stack.clear()
            continue
        if ins.address > anchor and is_call and not calling:
            if not mips:
                return at_call()
            calling = True
            continue
        if ins.address > anchor and not calling and (ins.group(_cs.CS_GRP_JUMP) or ins.group(_cs.CS_GRP_RET)):
            return None  # control flow between the loads and the call
        ops = ins.operands
        m = ins.mnemonic
        name = lambda op: _canon(t, ins.reg_name(op.reg))  # noqa: E731
        handled = False
        if m in ("mov", "movs", "movz", "movw", "li", "addiu", "move", "or", "orr", "addu", "daddiu") and ops and \
                ops[0].type == T["reg"]:
            dst = name(ops[0])
            src = ops[1:]
            if m in ("addiu", "or", "orr", "addu", "daddiu") and len(src) == 2 and src[0].type == T["reg"] and \
                    name(src[0]) in ("zero", "wzr", "xzr"):
                src = src[1:]
            if len(src) == 1 and src[0].type == T["imm"]:
                regs[dst] = src[0].imm & 0xFFFFFFFF
                handled = True
            elif len(src) == 1 and src[0].type == T["reg"]:
                s = name(src[0])
                if s in regs:
                    regs[dst] = regs[s]
                else:
                    regs.pop(dst, None)
                handled = True
        if not handled and m in ("str", "sw") and len(ops) == 2 and ops[1].type == T["mem"]:
            base = ins.reg_name(ops[1].mem.base) if ops[1].mem.base else ""
            if _canon(t, base) in ("sp",) and ops[0].type == T["reg"]:
                v = regs.get(name(ops[0]))
                off = ops[1].mem.disp
                if v is None:
                    stack.pop(off, None)
                else:
                    stack[off] = v
                handled = True
        if not handled:
            try:
                _read, written = ins.regs_access()
            except _cs.CsError:
                written = ()
            for r in written:
                regs.pop(_canon(t, ins.reg_name(r)), None)
        if calling:
            return at_call()  # the delay slot has run
    return None


def release_from_args(buf, major: int, first: int = 2) -> Triple | None:
    found: set[Triple] = set()
    for t in _targets_for(buf):
        md = _md(t)
        for n, anchor in enumerate(t.anchors(buf, major, first)):
            if n >= MAX_ANCHORS:
                break
            tri = _simulate(t, md, buf, anchor, first)
            if tri and tri[0] == major and tri[1] < 100 and tri[2] < 100:
                found.add(tri)
    return found.pop() if len(found) == 1 else None


def detect_version_args(view, facts) -> list[Candidate]:
    if _cs is None:
        return []
    db = get_database()
    out: list[Candidate] = []
    by_key: dict[tuple[str, str], Candidate] = {}
    for _sha, nodes in sorted(view.unique_leaf_files().items()):
        with item(facts, nodes[0].path):
            n = nodes[0]
            size = n.size or 0
            if n.fmt != "elf" or not MIN_FILE <= size <= MAX_FILE:
                continue
            hits = []
            try:
                with open(view.blob_path(n), "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                    for name, (fmt, markers, major, first) in PROJECTS.items():
                        at = mm.find(fmt)
                        if at < 0 or not any(mm.find(x) >= 0 for x in markers):
                            continue
                        rel = release_from_args(mm, major, first)
                        if rel:
                            hits.append((name, fmt, at, "%d.%d.%d" % rel))
            except (OSError, ValueError, struct.error):
                continue
            paths = sorted({x.path for x in nodes})
            for name, fmt, at, version in hits:
                ev = Evidence(method=f"binary:version-args:{name}",
                              detail=f"the one {fmt[:-1].decode()} release the file's code passes as immediate arguments",
                              location=f"{paths[0]}#0x{at:x}", quote=version, confidence=0.7)
                key = (name, version)
                if key in by_key:
                    by_key[key].files = sorted(set(by_key[key].files) | set(paths))
                    by_key[key].evidence.append(ev)
                    continue
                sig = db.signatures.get(name)
                cand = Candidate(name=sig.name if sig else name, version=version, type="library",
                                 supplier=sig.supplier if sig else None, origin="open-source",
                                 licenses=[sig.license] if sig and sig.license else [], purl_type="generic",
                                 cpe=sig.cpe if sig else None, files=paths, evidence=[ev],
                                 properties={"firmbom:version_basis": "version-call-immediates"},
                                 group_key=f"sig:{name}" if sig else f"code:{name}", description=None)
                by_key[key] = cand
                out.append(cand)
    return out


DETECTORS = [detect_version_args]
