"""Binary weakness analysis (W2-W4): synthetic x86-64 ELF images built in this file.

The images are built at run time from invented ("Acme") names: a PLT with one stub per imported function, a GOT
slot per stub, a read-only string, and a few short code sequences. Nothing is read from disk or from a firmware
image. Layout: every section sits at file offset == virtual address, so the address arithmetic below is direct.
"""

from __future__ import annotations

import struct

import pytest

from firmbom.weakness.absint import analyze
from firmbom.weakness.elfmap import parse
from firmbom.weakness.rules import DEFAULT_RULES, RULES, WANTED, analyze_binary

PLT = 0x1000
TEXT = 0x1100
RODATA = 0x2000
GOT = 0x3000
DYNSYM = 0x400
DYNSTR = 0x500
RELA = 0x600
SHSTR = 0x4000
SHDR = 0x5000
FMT = RODATA  # the one string literal: "Acme %s\n"


def _plt_slot(names: list[str], name: str) -> tuple[int, int]:
    i = names.index(name)
    return PLT + 16 * i, GOT + 8 * i


class Asm:
    """Tiny x86-64 emitter for the handful of instructions the tests use."""

    def __init__(self, base: int):
        self.base = base
        self.buf = bytearray()

    @property
    def here(self) -> int:
        return self.base + len(self.buf)

    def raw(self, b: bytes) -> None:
        self.buf += b

    def call(self, target: int) -> None:
        self.raw(b"\xe8" + struct.pack("<i", target - (self.here + 5)))

    def lea_rip_rdi(self, target: int) -> None:  # lea rdi, [rip + disp32]
        self.raw(b"\x48\x8d\x3d" + struct.pack("<i", target - (self.here + 7)))


def build_elf(names: list[str], text: bytes, text_base: int = TEXT) -> bytes:
    """An ELF64 x86-64 image importing ``names``, with ``text`` as the code at ``text_base`` and one literal."""
    # dynamic string table and symbols
    dynstr = b"\0" + b"\0".join(n.encode() for n in names) + b"\0"
    offs = []
    pos = 1
    for n in names:
        offs.append(pos)
        pos += len(n) + 1
    dynsym = bytearray(24)
    for off in offs:
        dynsym += struct.pack("<IBBHQQ", off, 0x12, 0, 0, 0, 0)
    rela = bytearray()
    for i in range(len(names)):
        rela += struct.pack("<QQq", GOT + 8 * i, ((i + 1) << 32) | 7, 0)
    plt = bytearray()
    for i in range(len(names)):
        stub_at = PLT + 16 * i
        disp = GOT + 8 * i - (stub_at + 6)
        plt += b"\xff\x25" + struct.pack("<i", disp) + b"\xcc" * 10
    rodata = b"Acme %s\n\0"
    got = b"\0" * (8 * len(names))
    shstr = b"\0.dynsym\0.dynstr\0.rela.plt\0.plt\0.text\0.rodata\0.got.plt\0.shstrtab\0"

    def nm(s: bytes) -> int:
        return shstr.index(s + b"\0")

    # section table: (name, type, flags, addr, data, link, entsize)
    secs = [
        (0, 0, 0, 0, b"", 0, 0),
        (nm(b".dynsym"), 11, 2, DYNSYM, bytes(dynsym), 2, 24),
        (nm(b".dynstr"), 3, 2, DYNSTR, dynstr, 0, 0),
        (nm(b".rela.plt"), 4, 2, RELA, bytes(rela), 1, 24),
        (nm(b".plt"), 1, 6, PLT, bytes(plt), 0, 16),
        (nm(b".text"), 1, 6, text_base, text, 0, 0),
        (nm(b".rodata"), 1, 2, RODATA, rodata, 0, 0),
        (nm(b".got.plt"), 1, 3, GOT, got, 0, 8),
        (nm(b".shstrtab"), 3, 0, SHSTR, shstr, 0, 0),
    ]
    size = max(a + len(d) for _, _, _, a, d, _, _ in secs if a) + 0x100
    img = bytearray(max(size, SHDR))
    for _, _, _, addr, data, _, _ in secs:
        if addr:
            img[addr:addr + len(data)] = data
    shdrs = bytearray()
    for name, typ, flags, addr, data, link, entsize in secs:
        off = addr if addr else 0
        shdrs += struct.pack("<IIQQQQIIQQ", name, typ, flags, addr, off, len(data), link, 0, 1, entsize)
    img += b"\0" * (SHDR + len(shdrs) - len(img))
    img[SHDR:SHDR + len(shdrs)] = shdrs
    ehdr = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8
    ehdr += struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 0, SHDR, 0, 64, 0, 0, 64, len(secs), len(secs) - 1)
    img[0:len(ehdr)] = ehdr
    return bytes(img)


NAMES = ["printf", "recv", "getenv", "system", "tmpnam"]


def _code(build) -> bytes:
    asm = Asm(TEXT)
    build(asm)
    return bytes(asm.buf)


def _stub(name: str) -> int:
    return _plt_slot(NAMES, name)[0]


ALL_RULES = frozenset(RULES)


def _findings(text: bytes, enabled: frozenset = ALL_RULES) -> list[dict]:
    rec = analyze_binary(build_elf(NAMES, text), "rootfs.tar/usr/bin/acme-test", enabled=enabled)
    assert rec is not None
    return rec["findings"]


def test_parse_maps_plt_slots_to_names():
    elf = parse(build_elf(NAMES, b"\xc3"))
    assert elf is not None and elf.machine == 62 and elf.bits == 64
    assert elf.got[GOT] == "printf"
    assert elf.got[GOT + 8 * 3] == "system"


def test_literal_format_is_not_flagged():
    def build(a: Asm):
        a.lea_rip_rdi(FMT)
        a.raw(b"\x31\xc0")  # xor eax, eax
        a.call(_stub("printf"))
        a.raw(b"\xc3")

    text = _code(build)
    assert [f for f in _findings(text) if f["cwe"] == 134] == []


def test_format_from_input_buffer_is_flagged_cwe134():
    def build(a: Asm):
        a.raw(b"\x48\x81\xec\x80\x00\x00\x00")  # sub rsp, 0x80
        a.raw(b"\x48\x8d\x74\x24\x10")  # lea rsi, [rsp+0x10]
        a.raw(b"\x31\xff")  # xor edi, edi
        a.raw(b"\xba\x63\x00\x00\x00")  # mov edx, 0x63
        a.raw(b"\x31\xc9")  # xor ecx, ecx
        a.call(_stub("recv"))
        a.raw(b"\x48\x8d\x7c\x24\x10")  # lea rdi, [rsp+0x10]
        a.raw(b"\x31\xc0")  # xor eax, eax
        a.call(_stub("printf"))
        a.raw(b"\xc3")

    found = [f for f in _findings(_code(build)) if f["cwe"] == 134]
    assert len(found) == 1 and found[0]["api"] == "printf"


def test_system_with_getenv_result_is_flagged_cwe78():
    def build(a: Asm):
        a.call(_stub("getenv"))
        a.raw(b"\x48\x89\xc7")  # mov rdi, rax
        a.call(_stub("system"))
        a.raw(b"\xc3")

    assert [f["cwe"] for f in _findings(_code(build))] == [78]


def test_system_with_literal_is_not_flagged():
    def build(a: Asm):
        a.lea_rip_rdi(FMT)
        a.call(_stub("system"))
        a.raw(b"\xc3")

    assert [f for f in _findings(_code(build)) if f["cwe"] == 78] == []


def test_tmpnam_is_flagged_cwe377():
    def build(a: Asm):
        a.raw(b"\x31\xff")  # xor edi, edi
        a.call(_stub("tmpnam"))
        a.raw(b"\xc3")

    assert [f["cwe"] for f in _findings(_code(build))] == [377]


def test_inventory_counts_calls_and_nonliteral_formats():
    def build(a: Asm):
        a.lea_rip_rdi(FMT)
        a.raw(b"\x31\xc0")
        a.call(_stub("printf"))
        a.call(_stub("printf"))
        a.raw(b"\xc3")

    rec = analyze_binary(build_elf(NAMES, _code(build)), "rootfs.tar/usr/bin/acme-test")
    assert rec["inventory"]["apis"]["printf"] == {"imported": True, "calls": 2, "nonliteral": 0}
    assert "tmpnam" in rec["inventory"]["apis"]


def test_budget_overrun_is_reported_not_waited_on():
    def build(a: Asm):
        for _ in range(50):
            a.raw(b"\x90")
        a.call(_stub("system"))
        a.raw(b"\xc3")

    elf = parse(build_elf(NAMES, _code(build)))
    res = analyze(elf, WANTED, budget_insns=3)
    assert res.budget_exceeded is True


def test_analysis_is_deterministic():
    def build(a: Asm):
        a.raw(b"\x48\x81\xec\x80\x00\x00\x00")
        a.lea_rip_rdi(FMT)
        a.call(_stub("printf"))
        a.call(_stub("getenv"))
        a.raw(b"\x48\x89\xc7")
        a.call(_stub("system"))
        a.raw(b"\xc3")

    data = build_elf(NAMES, _code(build))
    first = analyze_binary(data, "rootfs.tar/usr/bin/acme-test")
    second = analyze_binary(data, "rootfs.tar/usr/bin/acme-test")
    assert first == second


def test_command_passed_to_helper_is_flagged_cwe78_one_level():
    # main: system input from getenv handed to a helper; the helper passes its argument to system()
    helper = TEXT + 14  # main is 14 bytes: call getenv (5), mov rdi, rax (3), call helper (5), ret (1)

    def build(a: Asm):
        a.call(_stub("getenv"))
        a.raw(b"\x48\x89\xc7")
        a.call(helper)
        a.raw(b"\xc3")
        assert a.here == helper
        a.call(_stub("system"))  # helper: rdi (its argument) goes straight to system()
        a.raw(b"\xc3")

    hits = [f for f in _findings(_code(build)) if f["cwe"] == 78]
    assert len(hits) == 1 and hits[0]["address"] == f"0x{helper - 6:x}" and hits[0]["via"] == f"0x{helper:x}"


def test_buffer_filled_by_helper_is_flagged_cwe134_one_level():
    # main: a frame buffer is passed to a helper that calls recv() on it, then printf() reads that buffer
    def build(a: Asm):
        a.raw(b"\x48\x81\xec\x80\x00\x00\x00")  # sub rsp, 0x80
        a.raw(b"\x48\x8d\x7c\x24\x10")  # lea rdi, [rsp+0x10]
        h = a.here + 5 + 5 + 2 + 5 + 1  # helper starts after: call helper, lea, xor eax, call printf, ret
        a.call(h)
        a.raw(b"\x48\x8d\x7c\x24\x10")  # lea rdi, [rsp+0x10]
        a.raw(b"\x31\xc0")  # xor eax, eax
        a.call(_stub("printf"))
        a.raw(b"\xc3")
        assert a.here == h
        a.raw(b"\x48\x89\xfe")  # mov rsi, rdi (the buffer)
        a.raw(b"\x31\xff")  # xor edi, edi
        a.raw(b"\xba\x63\x00\x00\x00")  # mov edx, 0x63
        a.raw(b"\x31\xc9")  # xor ecx, ecx
        a.call(_stub("recv"))
        a.raw(b"\xc3")

    hits = [f for f in _findings(_code(build)) if f["cwe"] == 134]
    assert len(hits) == 1 and hits[0]["api"] == "printf"


def test_opt_in_rules_are_off_by_default():
    def build(a: Asm):
        a.call(_stub("getenv"))
        a.raw(b"\x48\x89\xc7")
        a.call(_stub("system"))
        a.raw(b"\xc3")

    text = _code(build)
    assert DEFAULT_RULES == {"W4.CWE134.format", "W4.CWE377.temp-name"}
    assert [f for f in _findings(text, DEFAULT_RULES) if f["cwe"] == 78] == []
    assert [f["cwe"] for f in _findings(text)] == [78]


def test_non_elf_input_is_ignored():
    assert analyze_binary(b"Acme text file\n", "rootfs.tar/etc/acme.conf") is None


@pytest.mark.parametrize("name", ["printf", "system"])
def test_plt_slot_helper(name):
    plt, slot = _plt_slot(NAMES, name)
    assert plt == PLT + 16 * NAMES.index(name) and slot == GOT + 8 * NAMES.index(name)
