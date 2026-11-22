"""Control-flow hardening from .note.gnu.property: Intel CET (IBT, SHSTK), Arm BTI and PAC."""

from __future__ import annotations

import struct
from pathlib import Path

from firmbom.analyze.elf import elf_facts


def _elf(machine: int, prop_type: int | None, bits: int) -> bytes:
    note = b""
    if prop_type is not None:
        desc = struct.pack("<III", prop_type, 4, bits) + bytes(4)  # one property, padded to 8
        note = struct.pack("<III", 4, len(desc), 5) + b"GNU\x00" + desc
    shstr = b"\x00.note.gnu.property\x00.shstrtab\x00"
    off_note = 64
    off_shs = off_note + len(note)
    off_sh = off_shs + len(shstr)
    off_sh += (-off_sh) % 8
    ehdr = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 3, machine, 1, 0, 0, off_sh, 0, 64,
                                                             56, 0, 64, 3, 2)
    sh = bytes(64)
    sh += struct.pack("<IIQQQQIIQQ", 1, 7, 2, 0, off_note, len(note), 0, 0, 8, 0)
    sh += struct.pack("<IIQQQQIIQQ", 20, 3, 0, 0, off_shs, len(shstr), 0, 0, 1, 0)
    body = ehdr + note + shstr
    body += bytes(off_sh - len(body))
    return body + sh + bytes(256)


def _h(tmp_path: Path, data: bytes) -> dict:
    p = tmp_path / "x.so"
    p.write_bytes(data)
    return elf_facts(p)["hardening"]


def test_aarch64_bti_pac(tmp_path: Path):
    h = _h(tmp_path, _elf(183, 0xC0000000, 3))
    assert h["bti"] is True and h["pac"] is True and "cet_ibt" not in h
    h = _h(tmp_path, _elf(183, None, 0))
    assert h["bti"] is False and h["pac"] is False


def test_x86_64_cet(tmp_path: Path):
    h = _h(tmp_path, _elf(62, 0xC0000002, 1))
    assert h["cet_ibt"] is True and h["cet_shstk"] is False and "bti" not in h


def test_other_arch_has_no_cf_keys(tmp_path: Path):
    h = _h(tmp_path, _elf(40, None, 0))
    assert not {"bti", "pac", "cet_ibt", "cet_shstk"} & set(h)


def test_insecure_rpath():
    from firmbom.analyze.elf import _insecure_search_path
    assert _insecure_search_path("/usr/lib:$ORIGIN/../lib:${ORIGIN}") == []
    assert _insecure_search_path("/opt/acme/lib::lib:/tmp/build/lib") == ["(empty)", "lib", "/tmp/build/lib"]
    assert _insecure_search_path("/home/ci/acme/out") == ["/home/ci/acme/out"]
    assert _insecure_search_path("") == []