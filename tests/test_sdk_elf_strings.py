"""SDK maps on ELF inputs: only strings of the program itself count (loaded sections, symbols defined in a section).

Synthetic ELF files with invented Acme names."""

from __future__ import annotations

import struct

from firmbom.analyze import sdk_map as smap


def _elf32(loaded: list[bytes], debug: list[bytes], defined: list[str], undefined: list[str] = (),
           absolute: list[str] = ()) -> bytes:
    """A little-endian ELF32 with one loaded section (.rodata), one debug section, a .symtab and its .strtab."""
    rodata = b"\x00".join(loaded) + b"\x00"
    dbg = b"\x00".join(debug) + b"\x00"
    strtab = b"\x00"
    offs = {}
    for n in list(defined) + list(undefined) + list(absolute):
        offs[n] = len(strtab)
        strtab += n.encode() + b"\x00"
    syms = b"\x00" * 16
    for n in defined:  # st_name, st_value, st_size, st_info (GLOBAL FUNC), st_other, st_shndx
        syms += struct.pack("<IIIBBH", offs[n], 0x1000, 4, 0x12, 0, 1)
    for n in undefined:
        syms += struct.pack("<IIIBBH", offs[n], 0, 0, 0x12, 0, 0)
    for n in absolute:
        syms += struct.pack("<IIIBBH", offs[n], 0x40001234, 0, 0x12, 0, 0xFFF1)
    body = rodata + dbg + syms + strtab
    o_ro, o_dbg = 52, 52 + len(rodata)
    o_sym, o_str = o_dbg + len(dbg), o_dbg + len(dbg) + len(syms)
    shoff = 52 + len(body)
    ehdr = b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\x00" * 8
    ehdr += struct.pack("<HHIIIIIHHHHHH", 2, 94, 1, 0, 0, shoff, 0, 52, 0, 0, 40, 5, 0)
    sh = b"\x00" * 40
    sh += struct.pack("<IIIIIIIIII", 0, 1, 0x2, 0x3F400000, o_ro, len(rodata), 0, 0, 1, 0)   # loaded PROGBITS
    sh += struct.pack("<IIIIIIIIII", 0, 1, 0, 0, o_dbg, len(dbg), 0, 0, 1, 0)                 # debug: not loaded
    sh += struct.pack("<IIIIIIIIII", 0, 2, 0, 0, o_sym, len(syms), 4, 1, 4, 16)               # .symtab -> section 4
    sh += struct.pack("<IIIIIIIIII", 0, 3, 0, 0, o_str, len(strtab), 0, 0, 1, 0)              # .strtab
    return ehdr + body + sh


def test_only_loaded_strings_and_section_defined_symbols_count():
    data = _elf32(loaded=[b"acme_net: link up"], debug=[b"acme_thread_declared_only", b"enum acme_ble_state"],
                  defined=["acme_net_start"], undefined=["acme_missing_fn"], absolute=["acme_rom_fn"])
    got = smap._elf_loaded(data)
    assert got is not None
    assert b"acme_net: link up" in got and b"acme_net_start" in got
    # a header's declarations in the debug strings, an undefined symbol and a ROM address are not code in the image
    for absent in (b"acme_thread_declared_only", b"enum acme_ble_state", b"acme_missing_fn", b"acme_rom_fn"):
        assert absent not in got


def test_not_an_elf_or_no_section_headers_falls_back_to_every_string():
    assert smap._elf_loaded(b"\xe9\x05\x02\x20" + b"acme\x00" * 40) is None
    assert smap._elf_loaded(b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\x00" * 60) is None  # e_shoff 0


def test_the_result_is_exactly_the_loaded_strings_and_defined_names():
    le = _elf32(loaded=[b"acme loaded string"], debug=[b"acme debug string"], defined=["acme_fn_a"])
    assert smap._elf_loaded(le) == {b"acme loaded string", b"acme_fn_a"}
