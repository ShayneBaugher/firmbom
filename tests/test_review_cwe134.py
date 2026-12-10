"""CWE-134 on _FORTIFY_SOURCE builds: printf-family calls become __printf_chk and friends, whose format argument
comes after a flag (and, for the s(n)printf family, buffer sizes). And a binary that imports no API an enabled rule
checks is not disassembled. Synthetic x86-64 ELF images from test_weakness."""

from __future__ import annotations

import struct

from test_weakness import FMT, TEXT, Asm, build_elf

from firmbom.weakness.absint import FORMAT_APIS
from firmbom.weakness.rules import DEFAULT_RULES, RULES, analyze_binary

NAMES = ["__printf_chk", "recv", "__snprintf_chk", "__fprintf_chk", "memcpy"]
PLT = 0x1000


def _stub(name: str) -> int:
    return PLT + 16 * NAMES.index(name)


def _code(build) -> bytes:
    a = Asm(TEXT)
    build(a)
    return bytes(a.buf)


def _recv_into_frame(a: Asm) -> None:
    a.raw(b"\x48\x81\xec\x80\x00\x00\x00")  # sub rsp, 0x80
    a.raw(b"\x48\x8d\x74\x24\x10")  # lea rsi, [rsp+0x10]
    a.raw(b"\x31\xff")  # xor edi, edi
    a.raw(b"\xba\x63\x00\x00\x00")  # mov edx, 0x63
    a.raw(b"\x31\xc9")  # xor ecx, ecx
    a.call(_stub("recv"))


def _cwe134(text: bytes, names=NAMES) -> list[dict]:
    rec = analyze_binary(build_elf(names, text), "rootfs.tar/usr/bin/acme-fortified", enabled=frozenset(RULES))
    return [f for f in rec["findings"] if f["cwe"] == 134]


def test_fortify_format_indexes_follow_glibc_prototypes():
    assert FORMAT_APIS["__printf_chk"] == 1 and FORMAT_APIS["__vprintf_chk"] == 1
    for n in ("__fprintf_chk", "__vfprintf_chk", "__syslog_chk", "__vsyslog_chk", "__dprintf_chk", "__vdprintf_chk",
              "__asprintf_chk", "__vasprintf_chk"):
        assert FORMAT_APIS[n] == 2, n
    assert FORMAT_APIS["__sprintf_chk"] == 3 and FORMAT_APIS["__vsprintf_chk"] == 3
    assert FORMAT_APIS["__snprintf_chk"] == 4 and FORMAT_APIS["__vsnprintf_chk"] == 4


def test_printf_chk_with_input_format_is_flagged():
    def build(a: Asm):
        _recv_into_frame(a)
        a.raw(b"\xbf\x01\x00\x00\x00")  # mov edi, 1 (the flag)
        a.raw(b"\x48\x8d\x74\x24\x10")  # lea rsi, [rsp+0x10] (the format)
        a.raw(b"\x31\xc0")  # xor eax, eax
        a.call(_stub("__printf_chk"))
        a.raw(b"\xc3")

    found = _cwe134(_code(build))
    assert len(found) == 1 and found[0]["api"] == "__printf_chk"


def test_printf_chk_with_literal_format_is_not_flagged():
    def build(a: Asm):
        _recv_into_frame(a)
        a.raw(b"\xbf\x01\x00\x00\x00")  # mov edi, 1
        a.raw(b"\x48\x8d\x35" + struct.pack("<i", FMT - (a.here + 7)))  # lea rsi, [rip -> "Acme %s\n"]
        a.raw(b"\x48\x8d\x54\x24\x10")  # lea rdx, [rsp+0x10]: the input is an argument, not the format
        a.call(_stub("__printf_chk"))
        a.raw(b"\xc3")

    assert _cwe134(_code(build)) == []


def test_snprintf_chk_format_is_the_fifth_argument():
    def build(a: Asm):
        _recv_into_frame(a)
        a.raw(b"\x48\x8d\x7c\x24\x40")  # lea rdi, [rsp+0x40] (destination)
        a.raw(b"\xbe\x20\x00\x00\x00")  # mov esi, 0x20 (maxlen)
        a.raw(b"\xba\x01\x00\x00\x00")  # mov edx, 1 (flag)
        a.raw(b"\xb9\x20\x00\x00\x00")  # mov ecx, 0x20 (slen)
        a.raw(b"\x4c\x8d\x44\x24\x10")  # lea r8, [rsp+0x10] (the format: received bytes)
        a.call(_stub("__snprintf_chk"))
        a.raw(b"\xc3")

    found = _cwe134(_code(build))
    assert len(found) == 1 and found[0]["api"] == "__snprintf_chk"


def test_fprintf_chk_flag_is_not_read_as_the_format():
    def build(a: Asm):
        _recv_into_frame(a)
        a.raw(b"\x48\x8d\x7c\x24\x10")  # lea rdi, [rsp+0x10] (stream slot: tainted frame, but not the format)
        a.raw(b"\xbe\x01\x00\x00\x00")  # mov esi, 1 (flag)
        a.raw(b"\x48\x8d\x15" + struct.pack("<i", FMT - (a.here + 7)))  # lea rdx, [rip -> literal format]
        a.call(_stub("__fprintf_chk"))
        a.raw(b"\xc3")

    assert _cwe134(_code(build)) == []


def test_binary_with_no_enabled_rule_api_is_not_disassembled():
    names = ["memcpy", "recv", "malloc"]  # inventory and opt-in rule APIs only
    rec = analyze_binary(build_elf(names, b"\xc3"), "rootfs.tar/usr/bin/acme-copy", enabled=DEFAULT_RULES)
    assert rec["examined"] is False and rec["instructions"] == 0
    assert rec["analysis"].startswith("not disassembled")
    assert sorted(rec["inventory"]["apis"]) == ["malloc", "memcpy", "recv"]
    # the same binary with the heap-size rule enabled is analysed
    rec = analyze_binary(build_elf(names, b"\xc3"), "rootfs.tar/usr/bin/acme-copy",
                         enabled=frozenset({"W4.CWE190.alloc-size"}))
    assert rec["examined"] is True
