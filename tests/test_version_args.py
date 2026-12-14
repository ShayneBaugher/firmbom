"""Releases a library prints from immediate arguments (cJSON_Version), and strings the compiler wrote as immediate
stores (Mbed TLS on x86-64)."""

from __future__ import annotations

import struct

from firmbom.analyze.detectors import inline_strings as ins
from firmbom.analyze.detectors import version_args as va
from firmbom.analyze.rules.index import scan_strings

PAD = b"\0" * 64
NOP = {62: b"\x90", 183: struct.pack("<I", 0xD503201F), 40: b"\x00\xbf", 8: b"\0\0\0\0"}


def _w(*words: int, end: str = "<") -> bytes:
    return b"".join(struct.pack(end + "I", w) for w in words)


def _elf(machine: int, code: bytes, big: bool = False) -> bytes:
    """An ELF header naming the machine, then the code between no-operation runs (the decoder reads the header for
    the instruction set and scans the whole file)."""
    end = ">" if big else "<"
    hdr = b"\x7fELF" + bytes([2 if machine in (62, 183) else 1, 2 if big else 1, 1]) + bytes(9)
    hdr += struct.pack(end + "HH", 2, machine) + bytes(64 - len(hdr) - 4)
    nop = NOP[machine]
    return hdr + nop * (64 // len(nop)) + code + nop * (64 // len(nop))


def test_x86_64_sprintf_arguments_give_the_release():
    # mov r8d, 18 ; xor eax, eax ; mov ecx, 7 ; mov edx, 1 ; lea rsi, [rip+x] ; call sprintf
    code = b"\x41\xb8\x12\0\0\0\x31\xc0\xb9\x07\0\0\0\xba\x01\0\0\0\x48\x8d\x35\0\0\0\0\xe8\0\0\0\0"
    assert va.release_from_args(_elf(62, code), 1) == (1, 7, 18)


def test_x86_64_loads_with_no_call_are_not_a_release():
    # cJSON's own UTF-8 encoder loads ecx=6, edx=1 and jumps
    code = b"\xb9\x06\0\0\0\xba\x01\0\0\0\xeb\xe0\x41\xb8\x01\0\0\0"
    assert va.release_from_args(_elf(62, code), 1) is None


def test_aarch64_thumb_and_mips_arguments_give_the_release():
    a64 = _w(0x52800244, 0x528000E3, 0x910003FD, 0x52800022, 0x94000000)  # w4=18, w3=7, w2=1, bl
    assert va.release_from_args(_elf(183, a64), 1) == (1, 7, 18)
    thumb = bytes.fromhex("1220 074c 82b0 0749 7c44 0723 0834 7944 0090 0122 2046 05f0 54fe")
    assert va.release_from_args(_elf(40, thumb), 1) == (1, 7, 18)
    mips = [0x24020012, 0x24070007, 0xAFB00020, 0x24060001, 0xAFA20010, 0x0411_29DB, 0]
    assert va.release_from_args(_elf(8, _w(*mips)), 1) == (1, 7, 18)
    assert va.release_from_args(_elf(8, _w(*mips, end=">"), big=True), 1) == (1, 7, 18)


def test_a_register_set_by_a_copy_is_followed_and_a_neighbours_constant_is_not():
    # onig_version on AArch64: mov w5, #9 ; mov w3, #6 ; ... ; mov w4, w5 ; ... ; bl snprintf — after a function
    # whose last instructions set w4 = 2
    neighbour = _w(0x52800044, 0xD65F03C0)  # mov w4, #2 ; ret
    body = _w(0x52800125, 0x528000C3, 0x910003FD, 0x2A0503E4, 0xAA1303E0, 0xD2800181, 0x94000000)
    assert va.release_from_args(_elf(183, neighbour + body), 6, 3) == (6, 9, 9)


def test_two_different_triples_abstain():
    a = _w(0x52800244, 0x528000E3, 0x52800022, 0x94000000)
    b = _w(0x52800204, 0x528000E3, 0x52800022, 0x94000000)
    assert va.release_from_args(_elf(183, a + PAD + b), 1) is None


def test_libunistring_hexversion():
    from firmbom.analyze.detectors.version_symbols import _hexversion
    assert _hexversion(struct.pack("<I", 0x010200), "<") == "1.2"
    assert _hexversion(struct.pack(">I", 0x00090A), ">") == "0.9.10"
    assert _hexversion(struct.pack("<I", 0x3B031B01), "<") is None  # not a version
    assert _hexversion(b"\0\0", "<") is None


def _loaded_elf(machine: int, code: bytes, text: bytes) -> tuple[bytes, int]:
    """A 64-bit little-endian ELF whose single PT_LOAD maps the file at address 0: header, program header, the code
    at 0x100, then ``text``. Returns the file and the text's address."""
    hdr = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 3, machine, 1, 0, 64, 0, 0, 64, 56, 1,
                                                           64, 0, 0)
    text_at = 0x100 + len(code) + 16
    size = text_at + len(text)
    ph = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, size, size, 0x1000)
    body = hdr + ph
    return body + bytes(0x100 - len(body)) + code + bytes(16) + text, text_at


def test_openldap_vendor_version_stored_beside_the_vendor_name():
    from firmbom.analyze.detectors.version_symbols import _ldap_vendor, vendor_version
    name = b"OpenLDAP\0"
    # lea rdi, [rip + name] ; call strdup ; mov dword ptr [rbx + 0x20], 20608 ; ret
    code = b"\x48\x8d\x3d" + bytes(4) + b"\xe8\0\0\0\0\xc7\x43\x20\x80\x50\0\0\xc3"
    buf, at = _loaded_elf(62, code, name)
    buf = buf[:0x103] + struct.pack("<i", at - 0x107) + buf[0x107:]
    assert vendor_version(buf, name, _ldap_vendor) == "2.6.8"
    # adrp x0, page ; add x0, x0, #lo12 ; bl strdup ; mov w1, #20608 ; str w1, [x19, #0x20] ; ret
    a64 = _w(0x90000000, 0x91000000, 0x94000000, 0x52800000 | 0x5080 << 5 | 1, 0xB9002261, 0xD65F03C0)
    buf, at = _loaded_elf(183, a64, name)
    buf = buf[:0x104] + struct.pack("<I", 0x91000000 | at << 10) + buf[0x108:]
    assert vendor_version(buf, name, _ldap_vendor) == "2.6.8"
    # the same immediate with no load of the vendor name before it is not a release
    buf, _at = _loaded_elf(62, b"\xc7\x43\x20\x80\x50\0\0\xc3", name)
    assert vendor_version(buf, name, _ldap_vendor) is None
    assert _ldap_vendor(3001) is None and _ldap_vendor(20459) == "2.4.59"


def test_mbedtls_full_version_string_rebuilt_from_immediate_stores():
    # movabs rax,"Mbed TLS" ; mov [rdi],rax ; movabs rax,"S 3.6.4\0" ; mov [rdi+7],rax ; ret
    code = b"\x48\xb8Mbed TLS\x48\x89\x07\x48\xb8S 3.6.4\0\x48\x89\x47\x07\xc3"
    texts = ins.inline_strings(PAD + code + PAD)
    assert [t for _o, t in texts] == ["Mbed TLS 3.6.4"]
    assert [(h.sig, h.version) for h in scan_strings(texts) if h.version] == [("mbedtls", "3.6.4")]


def test_short_or_unprintable_stores_are_not_strings():
    code = b"\x48\xb8\x01\x02\x03\x04\x05\x06\x07\x08\x48\x89\x07\xc3" + b"\x48\xb8abc\0\0\0\0\0\x48\x89\x07\xc3"
    assert ins.inline_strings(PAD + code + PAD) == []
