"""Shared helpers for the test_cod_* files: the deterministic payload every codec fixture was built from, and a
one-call scan. (tests/fixtures/cod/README.md says how each fixture was made from this payload.)"""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path

FIX = Path(__file__).parent / "fixtures" / "cod"


class _Lcg:
    def __init__(self, seed: int):
        self.s = seed

    def next(self) -> int:
        self.s = (self.s * 6364136223846793005 + 1442695040888963407) & 0xFFFFFFFFFFFFFFFF
        return self.s >> 33


def payload(parts: str = "tbc") -> bytes:
    """t: 6 KB of word-salad text, b: 3 KB of pseudo-random bytes, c: code-like bytes (x86 CALLs, ARM64 BL, RISC-V JAL)."""
    r = _Lcg(7)
    out = bytearray()
    words = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "firmware", "kernel", "boot"]
    if "t" in parts:
        while len(out) < 6000:
            out += (" ".join(words[r.next() % len(words)] for _ in range(10)) + "\n").encode()
    if "b" in parts:
        out += bytes(r.next() & 0xFF for _ in range(3000))
    if "c" in parts:
        for i in range(400):  # x86 CALL rel32
            out += b"\xe8" + struct.pack("<i", (r.next() % 8000) - 4000) + bytes((0x55, 0x89, 0xE5)[r.next() % 3] for _ in range(2))
        for i in range(400):  # ARM64 BL
            out += struct.pack("<I", 0x94000000 | (r.next() & 0x03FFFFFF))
        for i in range(400):  # RISC-V JAL ra / AUIPC+JALR
            out += struct.pack("<I", 0x000000EF | ((r.next() & 0xFFFFF) << 12))
            out += struct.pack("<I", 0x00000017 | ((r.next() & 0xFFFFF) << 12) | (1 << 7))
    return bytes(out)


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def scan_bytes(tmp: Path, name: str, data: bytes):
    from firmbom.extract.engine import Extractor  # not at import: the fixture builder imports payload() without firmbom
    p = tmp / name
    p.write_bytes(data)
    w = tmp / ("w_" + name)
    w.mkdir(exist_ok=True)
    return Extractor(w).scan(p)


def shas(tree) -> set[str]:
    return {n.sha256 for n in tree.nodes if n.sha256 and n.kind == "file"}


def root_warnings(tree) -> list[str]:
    out: list[str] = []
    for n in tree.nodes:
        out += [str(x) for x in (n.meta.get("warnings") or [])]
    return out
