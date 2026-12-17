"""Release strings the compiler wrote as immediate stores (x86-64).

GCC on x86-64 inlines a short constant copy (memcpy or strcpy of a literal into a buffer) as immediate stores: Mbed
TLS's mbedtls_version_get_string_full() becomes
    movabs rax, "Mbed TLS" ; mov [rdi], rax ; movabs rax, "S 3.6.4\\0" ; mov [rdi+7], rax
so "Mbed TLS 3.6.4" is never a string in the file. This replays such runs of immediate stores into the bytes they
build and runs the signatures over the rebuilt text, taking only hits that carry a release.
"""

from __future__ import annotations

import mmap
import re
import struct

from ...model import Candidate, Evidence
from ..rules.index import get_database, scan_strings
from ._util import item

MAX_FILE = 64 << 20
MIN_FILE = 2048
MIN_TEXT = 8
EM_X86_64 = 62

_MOVABS = re.compile(rb"[\x48\x49][\xb8-\xbf]", re.S)


def _modrm(buf, i: int) -> tuple[int, int, int, int] | None:
    """(reg field, base register, displacement, length) of a memory operand with a base and no index, or None."""
    if i >= len(buf):
        return None
    m = buf[i]
    mod, reg, rm = m >> 6, m >> 3 & 7, m & 7
    n = 1
    if mod == 3 or (mod == 0 and rm == 5):
        return None  # register operand or rip-relative
    if rm == 4:
        if i + 1 >= len(buf) or buf[i + 1] & 0x3F != 0x24:  # SIB with no index, base rsp/r12
            return None
        n = 2
    if mod == 1:
        if i + n >= len(buf):
            return None
        disp = struct.unpack_from("<b", buf, i + n)[0]
        n += 1
    elif mod == 2:
        if i + n + 4 > len(buf):
            return None
        disp = struct.unpack_from("<i", buf, i + n)[0]
        n += 4
    else:
        disp = 0
    return reg, rm, disp, n


def replay(buf, start: int, limit: int = 96) -> tuple[dict[int, dict[int, int]], int]:
    """Replay the run of register loads and immediate stores at ``start``: base -> {offset: byte}, end offset."""
    regs: dict[int, bytes] = {}
    mem: dict[int, dict[int, int]] = {}
    i, end = start, min(len(buf), start + limit)
    while i < end:
        b0 = buf[i]
        rex = 0
        if 0x40 <= b0 <= 0x4F:
            rex, i = b0, i + 1
            if i >= end:
                break
            b0 = buf[i]
        op16 = False
        if b0 == 0x66 and not rex:
            op16, i = True, i + 1
            if i < end and 0x40 <= buf[i] <= 0x4F:
                rex, i = buf[i], i + 1
            if i >= end:
                break
            b0 = buf[i]
        w, rb, rr = rex & 8, (rex & 1) << 3, (rex & 4) << 1
        if 0xB8 <= b0 <= 0xBF:  # mov r, imm
            n = 8 if w else (2 if op16 else 4)
            if i + 1 + n > len(buf):
                break
            regs[(b0 - 0xB8) | rb] = bytes(buf[i + 1: i + 1 + n]) + b"\0" * (8 - n)
            i += 1 + n
            continue
        if b0 == 0x89:  # mov [base+disp], r
            mr = _modrm(buf, i + 1)
            if not mr:
                break
            reg, base, disp, n = mr
            val = regs.get(reg | rr)
            if val is None:
                break
            width = 8 if w else (2 if op16 else 4)
            dst = mem.setdefault(base | rb, {})
            for k in range(width):
                dst[disp + k] = val[k]
            i += 1 + n
            continue
        if b0 in (0xC7, 0xC6):  # mov [base+disp], imm
            mr = _modrm(buf, i + 1)
            if not mr or mr[0] != 0:
                break
            _reg, base, disp, n = mr
            width = 1 if b0 == 0xC6 else (2 if op16 else 4)
            p = i + 1 + n
            if p + width > len(buf):
                break
            imm = bytes(buf[p: p + width])
            if w and width == 4:
                imm += (b"\xff" if imm[3] & 0x80 else b"\0") * 4
            dst = mem.setdefault(base | rb, {})
            for k, v in enumerate(imm):
                dst[disp + k] = v
            i = p + width
            continue
        break
    return mem, i


def _texts(mem: dict[int, dict[int, int]]) -> list[str]:
    out = []
    for cells in mem.values():
        if not cells:
            continue
        lo = min(cells)
        raw = bytearray()
        while lo + len(raw) in cells:
            raw.append(cells[lo + len(raw)])
        text = bytes(raw).split(b"\0", 1)[0]
        if len(text) >= MIN_TEXT and all(0x20 <= c < 0x7F for c in text):
            out.append(text.decode("ascii"))
    return out


def inline_strings(buf) -> list[tuple[int, str]]:
    """(offset, text) of the strings rebuilt from runs of immediate stores that start with a 64-bit load."""
    out: list[tuple[int, str]] = []
    done = 0
    for m in _MOVABS.finditer(buf):
        s = m.start()
        if s < done:
            continue
        mem, end = replay(buf, s)
        texts = _texts(mem)
        if texts:
            out.extend((s, t) for t in texts)
            done = end
    return out


def _is_x86_64_elf(mm) -> bool:
    return mm[:4] == b"\x7fELF" and mm[4] == 2 and struct.unpack_from("<H", mm, 0x12)[0] == EM_X86_64


def detect_inline_strings(view, facts) -> list[Candidate]:
    db = get_database()
    out: list[Candidate] = []
    by_key: dict[tuple[str, str], Candidate] = {}
    for _sha, nodes in sorted(view.unique_leaf_files().items()):
        with item(facts, nodes[0].path):
            n = nodes[0]
            if n.fmt != "elf" or not MIN_FILE <= (n.size or 0) <= MAX_FILE:
                continue
            try:
                with open(view.blob_path(n), "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                    if not _is_x86_64_elf(mm):
                        continue
                    rebuilt = inline_strings(mm)
            except (OSError, ValueError, struct.error):
                continue
            hits = [h for h in scan_strings(rebuilt) if h.version] if rebuilt else []
            paths = sorted({x.path for x in nodes})
            for h in hits:
                sig = db.signatures.get(h.sig)
                if sig is None:
                    continue
                ev = Evidence(method=f"binary:inline-string:{h.sig}",
                              detail="a release string the compiler wrote as immediate stores",
                              location=f"{paths[0]}#0x{h.offset:x}", quote=h.text[:200], confidence=0.75)
                key = (h.sig, h.version)
                if key in by_key:
                    by_key[key].files = sorted(set(by_key[key].files) | set(paths))
                    by_key[key].evidence.append(ev)
                    continue
                cand = Candidate(name=sig.name, version=h.version, type=sig.type or "library", supplier=sig.supplier,
                                 origin=sig.origin or "open-source", licenses=[sig.license] if sig.license else [],
                                 purl_type=sig.purl_type or "generic", cpe=sig.cpe, files=paths, evidence=[ev],
                                 properties={"firmbom:version_basis": "inline-string"},
                                 group_key=f"sig:{h.sig}", description=None)
                by_key[key] = cand
                out.append(cand)
    return out


DETECTORS = [detect_inline_strings]
