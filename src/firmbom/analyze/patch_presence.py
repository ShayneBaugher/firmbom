"""Patch presence: is the fix for a CVE in this binary? Decided from the machine code of the functions the fix changed.

A distribution's security update keeps the upstream version and changes a few functions. A vendored or rebuilt
library with no package record is matched by upstream version only, so a backported fix is invisible to that match.
This module reads the fix from the binary instead:

* a **fix pack** (``firmbom-patch-pack/1``, built by ``tools/build_patch_pack.py``) holds, per fix update, the
  functions that differ between the build before the update and the build after it. For each one it keeps a
  fingerprint of its code in both builds;
* the scanned file's machine code is swept (linear sweep, as ``code_features`` does) and every window of the sweep
  whose instruction sequence and constants equal a fingerprint is a sighting.

Decision for one fix update of one library (deterministic; no LLM):

* every changed function is found in its **after** form and in no **before** form: ``fix_present``;
* every changed function is found in its **before** form and in no **after** form: ``affected``;
* a function found in both forms, or some functions found before and others after: ``unknown`` (ambiguous, no claim);
* otherwise (some changed function found in neither form, for instance because a later update changed it again):
  ``possibly_affected``.

The fingerprint of a function is its instruction sequence with every number and address masked (the same compiler
output gives the same sequence wherever the code sits) and its distinct constants (``code_features.keep_value``). A
window matches only when both agree and the window spans exactly the function's bytes.

Nothing here names a package, a CVE or a binary: the pack carries the data, this module carries the mechanism.
"""

from __future__ import annotations

import bisect
import hashlib
import json
import lzma
import re
from dataclasses import dataclass
from typing import Iterable

from ..core.clean import utf8
from . import code_features as cf

FORMAT = "firmbom-patch-pack/1"
MIN_INSNS = 8  # a shorter function cannot be told from other code
MAX_SECTION_BYTES = 32 * 1024 * 1024  # executable bytes swept per file; larger files are not decided

FIX_PRESENT = "fix_present"
AFFECTED = "affected"
POSSIBLY = "possibly_affected"
UNKNOWN = "unknown"

_M = (1 << 61) - 1  # modulus of the sequence hash
_B = 1000003  # base of the sequence hash
_NUM = re.compile(r"-?(?:0x[0-9a-fA-F]+|\d+)")


def _tok_id(text: str) -> int:
    return int.from_bytes(hashlib.blake2b(utf8(text), digest_size=8).digest(), "big") % _M


def _seq_hash(ids: Iterable[int]) -> int:
    h = 0
    for x in ids:
        h = (h * _B + x) % _M
    return h


@dataclass(frozen=True)
class Fn:
    """One function's fingerprint in one build: the code mode (a Capstone key), instruction count, size in bytes,
    the hash of the masked instruction sequence and the distinct kept constants inside the function."""

    name: str
    mode: str
    insns: int
    size: int
    seq: int
    consts: tuple[int, ...]

    def to_dict(self) -> dict:
        return {"m": self.mode, "k": self.insns, "s": self.size, "h": format(self.seq, "x"),
                "v": list(self.consts)}

    @staticmethod
    def from_dict(name: str, d: dict) -> "Fn":
        return Fn(name=name, mode=str(d["m"]), insns=int(d["k"]), size=int(d["s"]), seq=int(d["h"], 16),
                  consts=tuple(sorted(int(x) for x in d["v"])))


@dataclass(frozen=True)
class Row:
    addr: int
    size: int
    tid: int


def _sweep(addr: int, data: bytes, mode: str) -> list[Row]:
    """Linear sweep of one section in one mode: a row per decoded instruction (address, length, masked-token id).
    An undecodable word is skipped one minimum instruction length at a time (as code_features does)."""
    if not cf.available():
        raise cf.CapstoneMissing("capstone is not installed")
    cs_mode, cs_arch = cf._cs_mode(mode)  # the same decoding modes as the constants
    md = cf._cs.Cs(cs_arch, cs_mode)
    out: list[Row] = []
    step = cf._STEP[mode]
    off = 0
    while off < len(data):
        end = min(len(data), off + cf.SWEEP_CHUNK)
        for insn in cf.disasm_chunk(md, data[off:end], addr + off):
            off = insn.address - addr + insn.size
            text = insn.mnemonic + " " + _NUM.sub("#", insn.op_str)
            out.append(Row(insn.address, insn.size, _tok_id(text)))
        if off < len(data):
            if end < len(data) and off > end - 16:
                continue  # an instruction cut by the chunk's end: decoded again from its own start
            off += step  # an undecodable word: skipped one minimum instruction length
    return out


def _arch_keys(elf) -> list[str]:
    return cf.arch_keys(elf.machine, elf.bits, elf.big_endian)


def _exec_sections(elf) -> list[tuple[str, int, bytes]]:
    out = []
    for s in elf.sections:
        if not s.executable or s.type == 8 or s.size == 0:  # 8 = SHT_NOBITS
            continue
        data = elf.data[s.offset:s.offset + s.size]
        if len(data) == s.size:
            out.append((s.name, s.addr, data))
    return out


def _symbols(elf) -> list[tuple[str, int, int, int, str]]:
    """(name, section index, value, size, symbol type) of every symbol of a relocatable or unstripped ELF file."""
    e = ">" if elf.big_endian else "<"
    import struct
    out = []
    for s in elf.sections:
        if s.type != 2:  # SHT_SYMTAB
            continue
        strs = elf.sections[s.link]
        raw = elf.data[s.offset:s.offset + s.size]
        strraw = elf.data[strs.offset:strs.offset + strs.size]
        if elf.bits == 64:
            fmt, sz = e + "IBBHQQ", 24
        else:
            fmt, sz = e + "IIIBBH", 16
        for i in range(len(raw) // sz):
            if elf.bits == 64:
                name_off, info, _o, shndx, value, size = struct.unpack_from(fmt, raw, i * sz)
            else:
                name_off, value, size, info, _o, shndx = struct.unpack_from(fmt, raw, i * sz)
            end = strraw.find(b"\0", name_off)
            name = strraw[name_off:end].decode("latin-1") if end > name_off else ""
            out.append((name, shndx, value, size, info & 0xF))
    return out


def build_id(elf) -> str | None:
    """The GNU build-id of an ELF file (hex), which links a stripped library to its debug file."""
    for s in elf.sections:
        if s.name != ".note.gnu.build-id" or s.type == 8:
            continue
        raw = elf.data[s.offset:s.offset + s.size]
        if len(raw) < 12:
            return None
        namesz = int.from_bytes(raw[0:4], "little" if not elf.big_endian else "big")
        descsz = int.from_bytes(raw[4:8], "little" if not elf.big_endian else "big")
        desc = raw[12 + ((namesz + 3) & ~3):12 + ((namesz + 3) & ~3) + descsz]
        return desc.hex() if desc else None
    return None


def functions(code_elf, sym_elf) -> tuple[dict[str, Fn], dict[str, str]]:
    """Fingerprints of the functions of one build: ``code_elf`` is the file that runs (its code bytes), ``sym_elf``
    the file that names them (its symbol table: the same build's debug file, or the file itself when unstripped).

    Returns (name -> Fn for every function whose name is unique and decodes exactly, name -> reason for the rest).
    A name held by two symbols (static helpers of one name) is not a claim: both are left out."""
    if not cf.available():
        raise cf.CapstoneMissing("capstone is not installed")
    keys = _arch_keys(code_elf)
    if not keys:
        raise ValueError("machine not supported by the code-level reader")
    bits = cf.word_bits(keys[0])
    secs = {name: (addr, data) for name, addr, data in _exec_sections(code_elf)}
    sec_names = [s.name for s in sym_elf.sections]
    count: dict[str, int] = {}
    cands: list[tuple[str, int, int, int, str]] = []
    for name, shndx, value, size, typ in _symbols(sym_elf):
        if typ != 2 or size == 0 or not name:  # STT_FUNC
            continue
        count[name] = count.get(name, 0) + 1
        if 0 < shndx < len(sec_names):
            cands.append((name, shndx, value, size, sec_names[shndx]))
    out: dict[str, Fn] = {}
    skipped: dict[str, str] = {}
    span = cf.image_span(code_elf)  # addresses of the image are not constants of the code (as in code_features)
    const_cache: dict[tuple[str, str], list[tuple[int, int]]] = {}
    for name, shndx, value, size, secname in cands:
        if count[name] > 1:
            skipped[name] = "name held by more than one symbol"
            continue
        if secname not in secs:
            skipped[name] = "not in an executable section of the code file"
            continue
        sec_addr, data = secs[secname]
        mode = keys[0]
        addr = value
        if "thumb" in keys and "arm" in keys:
            mode = "thumb" if value & 1 else "arm"
            addr = value & ~1
        off = addr - sec_addr
        if off < 0 or off + size > len(data):
            skipped[name] = "outside its section"
            continue
        rows = _sweep(addr, data[off:off + size], mode)
        if sum(r.size for r in rows) != size or not rows or rows[0].addr != addr:
            skipped[name] = "does not decode to its own size"
            continue
        if len(rows) < MIN_INSNS:
            skipped[name] = "too short to identify"
            continue
        key = (secname, mode)
        if key not in const_cache:
            sec = cf.Section(addr=sec_addr, data=data, loaded=True)
            const_cache[key] = [(a, v) for a, v in cf.section_constants(sec, mode)
                                if cf.keep_value(v, bits, span)]
        pts = const_cache[key]
        lo = bisect.bisect_left(pts, (addr, -1))
        hi = bisect.bisect_left(pts, (addr + size, -1))
        consts = tuple(sorted({v for _a, v in pts[lo:hi]}))
        out[name] = Fn(name=name, mode=mode, insns=len(rows), size=size, seq=_seq_hash(r.tid for r in rows),
                       consts=consts)
    return out, skipped


class Index:
    """The sweep of one scanned file, per decoding mode: rows, constants and window hashes (built on demand)."""

    def __init__(self, elf, *more):
        """The sweep of one file, or of several objects of one build (``more``): each object's addresses are moved
        to a region of their own, so no window can run from one object into the next."""
        self.modes: dict[str, tuple[list[Row], list[int], list[int]]] = {}
        self._windows: dict[tuple[str, int], dict[int, list[int]]] = {}
        self._asked: dict[tuple[str, int], set[int]] = {}
        self._prefix: dict[str, tuple[list[int], list[int]]] = {}
        files = (elf,) + more
        self.swept_bytes = sum(len(d) for e in files for _n, _a, d in _exec_sections(e))
        if self.swept_bytes > MAX_SECTION_BYTES or not cf.available():
            return
        keys = _arch_keys(elf)
        if not keys:
            return
        bits = cf.word_bits(keys[0])
        for mode in keys:
            rows: list[Row] = []
            pts: list[tuple[int, int]] = []
            for i, e in enumerate(files):
                base = i << 40
                span = cf.image_span(e)
                for _n, addr, data in _exec_sections(e):
                    rows += [Row(r.addr + base, r.size, r.tid) for r in _sweep(addr, data, mode)]
                    sec = cf.Section(addr=addr, data=data, loaded=True)
                    pts += [(a + base, v) for a, v in cf.section_constants(sec, mode) if cf.keep_value(v, bits, span)]
            pts.sort()
            self.modes[mode] = (rows, [a for a, _v in pts], [v for _a, v in pts])

    def _prefix_of(self, mode: str) -> tuple[list[int], list[int]]:
        if mode not in self._prefix:
            rows = self.modes[mode][0]
            ph = [0] * (len(rows) + 1)
            ps = [0] * (len(rows) + 1)
            for i, r in enumerate(rows):
                ph[i + 1] = (ph[i] * _B + r.tid) % _M
                ps[i + 1] = ps[i] + r.size
            self._prefix[mode] = (ph, ps)
        return self._prefix[mode]

    def prepare(self, fns: Iterable[Fn]) -> None:
        """Window positions of the given functions only, one pass per (mode, length): memory stays proportional to
        the functions asked for, not to the file (a whole library has a window per instruction and length)."""
        want: dict[tuple[str, int], set[int]] = {}
        for fn in fns:
            if fn.mode in self.modes and fn.seq not in self._asked.get((fn.mode, fn.insns), set()):
                want.setdefault((fn.mode, fn.insns), set()).add(fn.seq)
        for (mode, k), hs in want.items():
            ph, _ps = self._prefix_of(mode)
            pw = pow(_B, k, _M)
            table = self._windows.setdefault((mode, k), {})
            for i in range(len(ph) - k):
                h = (ph[i + k] - ph[i] * pw) % _M
                if h in hs:
                    table.setdefault(h, []).append(i)
            self._asked.setdefault((mode, k), set()).update(hs)

    def _window_table(self, mode: str, k: int) -> dict[int, list[int]]:
        return self._windows.setdefault((mode, k), {})

    def matches(self, fn: Fn) -> list[int]:
        """Addresses of the windows of the scanned file that are this function, exactly: same masked sequence,
        same size in bytes, same constants."""
        if fn.mode not in self.modes:
            return []
        if fn.seq not in self._asked.get((fn.mode, fn.insns), set()):
            self.prepare([fn])
        rows, c_addr, c_val = self.modes[fn.mode]
        _ph, ps = self._prefix_of(fn.mode)
        out = []
        for i in self._window_table(fn.mode, fn.insns).get(fn.seq, []):
            k = fn.insns
            if ps[i + k] - ps[i] != fn.size:
                continue
            a0 = rows[i].addr
            if rows[i + k - 1].addr + rows[i + k - 1].size - a0 != fn.size:
                continue
            lo = bisect.bisect_left(c_addr, a0)
            hi = bisect.bisect_left(c_addr, a0 + fn.size)
            if tuple(sorted(set(c_val[lo:hi]))) == fn.consts:
                out.append(a0)
        return out


def entry_pairs(entry: dict) -> list[tuple[str, Fn, list[Fn]]]:
    """(name, vulnerable form, [fixed forms]) of every changed function of a pack entry. The fixed forms are the
    fix build's form and the forms of the later builds that carry the fix (``later``), each one a fixed form."""
    return [(c["n"], Fn.from_dict(c["n"], c["b"]), [Fn.from_dict(c["n"], x) for x in [c["a"], *c.get("later", [])]])
            for c in entry["changed"]]


def judge(pairs: list[tuple[str, Fn, Fn | list[Fn]]], index: Index) -> dict:
    """The decision for one fix update from its changed functions: (name, vulnerable form, fixed form(s)) triples.
    A function is in its fixed form when the file matches any of its fixed forms."""
    if not pairs:
        return {"decision": UNKNOWN, "detail": "the update changed no function both builds share",
                "functions": []}
    states = []
    everything = []
    for _n, b, a in pairs:
        everything += [b] + (list(a) if isinstance(a, (list, tuple)) else [a])
    index.prepare(everything)
    for name, before, after in pairs:
        forms = list(after) if isinstance(after, (list, tuple)) else [after]
        mb = index.matches(before)
        ma = sorted({at for f in forms for at in index.matches(f)})
        if mb and ma:
            st = "ambiguous"
        elif ma:
            st = "after"
        elif mb:
            st = "before"
        else:
            st = "neither"
        states.append({"name": name, "state": st, "before": len(mb), "after": len(ma)})
    kinds = {s["state"] for s in states}
    if kinds & {"ambiguous"} or ({"after", "before"} <= kinds):
        dec = UNKNOWN
        why = "a changed function is found in both forms, or some are found before and others after"
    elif kinds == {"after"}:
        dec = FIX_PRESENT
        why = f"all {len(states)} changed functions are found in their fixed form"
    elif kinds == {"before"}:
        dec = AFFECTED
        why = f"all {len(states)} changed functions are found in their vulnerable form"
    else:
        dec = POSSIBLY
        missing = sorted(s["name"] for s in states if s["state"] == "neither")
        why = (f"{len(missing)} of {len(states)} changed functions match neither form "
               f"({', '.join(missing[:3])}{'...' if len(missing) > 3 else ''})")
    return {"decision": dec, "detail": why, "functions": states}


def sweepable(elf) -> bool:
    """True when the file's machine is one the reader decodes and its code fits the sweep budget."""
    return bool(_arch_keys(elf)) and sum(len(d) for _n, _a, d in _exec_sections(elf)) <= MAX_SECTION_BYTES


def encode(doc: dict) -> bytes:
    raw = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return lzma.compress(raw, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64, preset=9)


def load(path: str) -> dict:
    doc = json.loads(lzma.decompress(open(path, "rb").read()).decode("utf-8"))
    if doc.get("format") != FORMAT:
        raise ValueError(f"{path}: not a {FORMAT} pack")
    return doc
