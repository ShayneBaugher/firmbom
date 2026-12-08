"""Canary and FORTIFY from the symbols a binary uses, not the ones it provides; static programs; per-binary
hardening findings and the --require-hardening policy."""

from __future__ import annotations

import struct
from pathlib import Path

from firmbom.analyze.elf import elf_facts
from firmbom.scan import hardening_violations, mitigation_status

STB_LOCAL, STB_GLOBAL = 0, 1
STT_FUNC = 2


def _elf(etype: int, syms: list[tuple[str, int, bool]], table: str | None, dynamic: bool) -> bytes:
    """A minimal ELF64: one .text section, an optional symbol table ("symtab" or "dynsym") of (name, bind,
    defined) functions, and an optional empty .dynamic (a dynamically linked file)."""
    strtab = b"\x00"
    symbols = bytes(24)
    for name, bind, defined in syms:
        symbols += struct.pack("<IBBHQQ", len(strtab), (bind << 4) | STT_FUNC, 0, 1 if defined else 0, 0, 0)
        strtab += name.encode() + b"\x00"
    secs = [(".text", 1, b"\xc3" * 16, 0, 0)]
    if table:
        secs.append((".strtab" if table == "symtab" else ".dynstr", 3, strtab, 0, 0))
        secs.append(("." + table, 2 if table == "symtab" else 11, symbols, len(secs), 24))  # link: the strtab
    if dynamic:
        secs.append((".dynamic", 6, bytes(16), 0, 16))
    shstr = b"\x00" + b"".join(n.encode() + b"\x00" for n, *_ in secs) + b".shstrtab\x00"
    body = bytearray(64)
    offs = []
    for _n, _t, data, _l, _e in secs:
        body += bytes((-len(body)) % 8)
        offs.append(len(body))
        body += data
    shs_off = len(body)
    body += shstr
    body += bytes((-len(body)) % 8)
    sh_off = len(body)
    sh = bytes(64)
    name_off = 1
    for (n, t, data, link, ent), off in zip(secs, offs):
        sh += struct.pack("<IIQQQQIIQQ", name_off, t, 2, 0, off, len(data), link, 1 if t in (2, 11) else 0, 8, ent)
        name_off += len(n) + 1
    sh += struct.pack("<IIQQQQIIQQ", name_off, 3, 0, 0, shs_off, len(shstr), 0, 0, 1, 0)
    body[:64] = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack(
        "<HHIQQQIHHHHHH", etype, 62, 1, 0, 0, sh_off, 0, 64, 56, 0, 64, len(secs) + 2, len(secs) + 1)
    return bytes(body) + sh


def _h(tmp_path: Path, data: bytes) -> dict:
    p = tmp_path / "acme.bin"
    p.write_bytes(data)
    return elf_facts(p)["hardening"]


def test_imported_canary_and_fortify_count(tmp_path: Path):
    h = _h(tmp_path, _elf(3, [("__stack_chk_fail", STB_GLOBAL, False), ("__memcpy_chk", STB_GLOBAL, False)],
                          "dynsym", True))
    assert h["canary"] is True and h["fortify"] is True and h["static"] is False


def test_provided_symbols_are_not_use(tmp_path: Path):
    """A C library exports __stack_chk_fail and the _chk routines: that says nothing about its own build."""
    h = _h(tmp_path, _elf(3, [("__stack_chk_fail", STB_GLOBAL, True), ("__memcpy_chk", STB_GLOBAL, True),
                              ("acme_open", STB_GLOBAL, True)], "dynsym", True))
    assert h["canary"] is None and h["fortify"] is None
    h = _h(tmp_path, _elf(3, [("acme_open", STB_GLOBAL, True)], "dynsym", True))
    assert h["canary"] is False and h["fortify"] is False


def test_local_stack_chk_fail_local_is_use(tmp_path: Path):
    h = _h(tmp_path, _elf(3, [("__stack_chk_fail_local", STB_LOCAL, True)], "symtab", True))
    assert h["canary"] is True


def test_static_programs(tmp_path: Path):
    # unstripped static: the linker pulled the routine in because something called it
    h = _h(tmp_path, _elf(2, [("__stack_chk_fail", STB_GLOBAL, True), ("main", STB_GLOBAL, True)], "symtab", False))
    assert h["static"] is True and h["canary"] is True and h["fortify"] is False and h["pie"] is False
    # stripped static: the symbols are gone, so the answer is unknown, not "no canary"
    h = _h(tmp_path, _elf(2, [], None, False))
    assert h["static"] is True and h["canary"] is None and h["fortify"] is None


def test_mitigation_status_and_policy():
    weak = {"nx": False, "pie": False, "relro": "partial", "canary": None, "fortify": False, "textrel": True,
            "insecure_rpath": ["/tmp/acme"]}
    missing, unknown = mitigation_status(weak, True)
    assert missing == ["NX", "PIE", "full RELRO", "FORTIFY", "TEXTREL", "insecure RPATH"] and unknown == ["canary"]
    lib = {"nx": True, "pie": None, "relro": "none", "canary": True, "fortify": True, "textrel": False}
    assert mitigation_status(lib, False) == (["RELRO"], [])
    hard = {"binaries": [{"path": "bin/acme", "kind": "program", "component": "acmetool",
                          "missing": missing, "unknown": unknown},
                         {"path": "lib/libacme.so", "kind": "library", "component": None, "missing": ["RELRO"]}]}
    assert hardening_violations(hard, ["canary"]) == []  # unknown never fails the gate
    assert [b["path"] for b in hardening_violations(hard, ["full-relro"])] == ["bin/acme", "lib/libacme.so"]
    assert hardening_violations(hard, ["nx", "pie"]) == [{"path": "bin/acme", "component": "acmetool",
                                                          "missing": ["NX", "PIE"]}]


def test_require_hardening_exit_code(tmp_path: Path, capsys):
    from firmbom.cli import main
    root = tmp_path / "root"
    (root / "bin").mkdir(parents=True)
    (root / "bin" / "acmed").write_bytes(_elf(2, [("main", STB_GLOBAL, True)], "symtab", False))
    out = tmp_path / "out"
    assert main(["scan", str(root), "-o", str(out), "--no-isolate", "--require-hardening", "canary"]) == 3
    assert "lack a required mitigation" in capsys.readouterr().err
    assert main(["scan", str(root), "-o", str(out), "--no-isolate", "--require-hardening", "fortify"]) == 3
    assert main(["scan", str(root), "-o", str(out), "--no-isolate"]) == 0
