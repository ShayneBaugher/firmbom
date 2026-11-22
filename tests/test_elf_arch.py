"""Architectures of embedded ELF images: automotive and DSP machine values, PowerPC VLE."""

from __future__ import annotations

import struct
from pathlib import Path

from firmbom.analyze.elf import elf_facts


def _elf32_be(machine: int, sec_flags: int = 0x6) -> bytes:
    shstr = b"\x00.text\x00.shstrtab\x00"
    text = b"\x00" * 64
    off_text = 52
    off_shs = off_text + len(text)
    off_sh = off_shs + len(shstr)
    off_sh += (-off_sh) % 4
    ehdr = b"\x7fELF\x01\x02\x01" + bytes(9) + struct.pack(">HHIIIIIHHHHHH", 2, machine, 1, 0, 0, off_sh, 0, 52, 32,
                                                             0, 40, 3, 2)
    sh = bytes(40)
    sh += struct.pack(">10I", 1, 1, sec_flags, 0, off_text, len(text), 0, 0, 4, 0)
    sh += struct.pack(">10I", 7, 3, 0, 0, off_shs, len(shstr), 0, 0, 1, 0)
    body = ehdr + text + shstr
    return body + bytes(off_sh - len(body)) + sh


def _arch(tmp_path: Path, data: bytes) -> str:
    p = tmp_path / "x.elf"
    p.write_bytes(data)
    return elf_facts(p)["arch"]


def test_ppc_vle(tmp_path: Path):
    assert _arch(tmp_path, _elf32_be(20)) == "ppc"
    assert _arch(tmp_path, _elf32_be(20, 0x6 | 0x10000000)) == "ppc-vle"


def test_more_machines(tmp_path: Path):
    assert _arch(tmp_path, _elf32_be(141)) == "ti-c2000"
    assert _arch(tmp_path, _elf32_be(44)) == "tricore"
    assert _arch(tmp_path, _elf32_be(252)) == "csky"
    assert _arch(tmp_path, _elf32_be(173)) == "rx" and _arch(tmp_path, _elf32_be(197)) == "rl78"
    assert _arch(tmp_path, _elf32_be(87)) == "v850"  # V850 and RH850