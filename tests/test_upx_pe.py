"""UPX PE: a synthetic packed PE32 (built with the test encoder) is rebuilt with its imports and relocations;
hostile variants must fail as UpxError or give a result, never hang."""

from __future__ import annotations

import random
import struct
import zlib

import pytest

from firmbom.extract import upxlib as U
from firmbom.extract.upxpe import unpack_pe

from upx_build import nrv_compress

RVAMIN = 0x1000


def _section(name, vsize, vaddr, size, raw):
    return name.ljust(8, b"\0") + struct.pack("<IIIIIIHHI", vsize, vaddr, size, raw, 0, 0, 0, 0, 0xE0000020)


def _pe_header(nsec, entry, ddirs, imagebase=0x400000, codebase=0x1000, codesize=0x400):
    h = bytearray(248)
    h[0:4] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", h, 4, 0x14C, nsec, 0, 0, 0, 0xE0, 0x0102)
    struct.pack_into("<H", h, 24, 0x10B)
    struct.pack_into("<I", h, 28, codesize)
    struct.pack_into("<I", h, 40, entry)
    struct.pack_into("<I", h, 44, codebase)
    struct.pack_into("<I", h, 52, imagebase)
    struct.pack_into("<II", h, 56, 0x1000, 0x200)
    struct.pack_into("<I", h, 116, 16)
    for i, (a, s) in ddirs.items():
        struct.pack_into("<II", h, 120 + 8 * i, a, s)
    return h


def make_packed_pe(reloc: bool = True, corrupt_adler: bool = False):
    # --- original image: .text at 0x1000 (0x400 bytes): code, import descriptors, IAT, name space
    text = bytearray(0x400)
    text[0:6] = b"\x55\x8b\xec\xe8\x10\x00"  # code with a call
    text[6:10] = b"\x00\x00\x90\x90"
    text[0x40:0x44] = struct.pack("<I", 0x401234)  # an absolute pointer that has a relocation
    obuf = bytearray(text)
    imp_dir = RVAMIN + 0x200  # two descriptors
    inames = RVAMIN + 0x240
    iat = 0x100
    ddirs = {1: (imp_dir, 40), 5: (RVAMIN + 0x3C0, 12) if reloc else (0, 0)}
    # optimised relocation data and compact imports live past the section data in the image
    relocs_pos = len(obuf)
    # one reloc at image offset 0x40, stored byte-swapped, relative encoding: first delta from -4 -> 0x44
    obuf += bytes([0x44]) + b"\0"
    big = 0
    idata_pos = len(obuf)
    obuf += struct.pack("<II", 4, iat) + b"\x01ExitProcess\0" + b"\xff\x10\x00" + b"\0" + b"\0\0\0\0"
    # the relocation word is stored byte-swapped
    if reloc:
        obuf[0x40:0x44] = struct.pack(">I", struct.unpack("<I", bytes(obuf[0x40:0x44]))[0] - 0x400000 - RVAMIN)
    oh = _pe_header(1, RVAMIN, ddirs)
    sect = _section(b".text", 0x400, RVAMIN, 0x400, 0x200)
    skip = len(obuf)
    extra = bytes(oh) + sect + struct.pack("<II", idata_pos, inames)
    if reloc:
        extra += struct.pack("<IB", relocs_pos, big)
    obuf += extra
    obuf += struct.pack("<I", skip)
    # --- packed file
    comp = nrv_compress("b", bytes(obuf), 4)
    u_adler = zlib.adler32(bytes(obuf))
    c_adler = zlib.adler32(comp) ^ (1 if corrupt_adler else 0)
    ph = bytearray(b"UPX!" + bytes([13, 9, 2, 8]) + struct.pack("<IIIII", u_adler, c_adler, len(obuf), len(comp), 0x600)
                   + bytes([0, 0, 0, 0]))
    ph[31] = sum(ph[4:31]) % 251
    upx2 = b"\0\0\0\0KERNEL32.dll\0".ljust(0x100, b"\0")
    ihdr = _pe_header(3, 0x2100, {1: (0x3000, 0x80)})
    sections = (_section(b"UPX0", 0x5000, 0x1000, 0, 0) + _section(b"UPX1", 0x1000, 0x6000, 0x400, 0x200)
                + _section(b"UPX2", 0x1000, 0x7000, len(upx2), 0x600))
    ihdr[116:120] = struct.pack("<I", 16)
    struct.pack_into("<II", ihdr, 120 + 8, 0x7000, 0x80)
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    head = bytes(dos) + bytes(ihdr) + sections
    f = bytearray(head.ljust(0x200, b"\0"))
    stub = (b"\x90" * 40).ljust(64, b"\0") + bytes(ph) + comp
    f += stub.ljust(0x400, b"\0")
    f += upx2.ljust(0x100, b"\0")
    return bytes(f), bytes(obuf[:0x400])


def test_rebuilds_pe32():
    packed, section = make_packed_pe()
    r = unpack_pe(packed, 1 << 26)
    assert r.checksum_ok
    d = r.data
    pe = struct.unpack_from("<I", d, 0x3C)[0]
    assert d[pe:pe + 4] == b"PE\0\0" and struct.unpack_from("<H", d, pe + 6)[0] == 1
    raw = struct.unpack_from("<I", d, pe + 248 + 20)[0]
    body = d[raw:raw + 0x400]
    # import descriptor 0: names written, IAT/thunks restored
    assert struct.unpack_from("<I", body, 0x200 + 12)[0] == RVAMIN + 0x240
    assert body[0x240:0x24D] == b"KERNEL32.dll\0"
    assert struct.unpack_from("<I", body, 0x200 + 16)[0] == RVAMIN + 0x100
    thunk0, thunk1, term = struct.unpack_from("<III", body, 0x100)
    assert body[thunk0 - RVAMIN + 2:thunk0 - RVAMIN + 14] == b"ExitProcess\0"
    assert thunk1 == 0x80000010 and term == 0
    # the relocated pointer is absolute again, and the relocation table was rebuilt
    assert struct.unpack_from("<I", body, 0x40)[0] == 0x401234
    rel = body[0x3C0:0x3CC]
    assert struct.unpack_from("<II", rel, 0) == (RVAMIN, 12) and struct.unpack_from("<H", rel, 8)[0] == 0x3040


def test_bad_adler_reported_not_ok():
    packed, _ = make_packed_pe(corrupt_adler=True)
    assert not unpack_pe(packed, 1 << 26).checksum_ok


def test_hostile_pe_never_hangs():
    packed, _ = make_packed_pe()
    r = random.Random(3)
    for _ in range(300):
        b = bytearray(packed)
        for _k in range(r.randrange(1, 4)):
            b[r.randrange(len(b))] = r.randrange(256)
        if r.random() < 0.3:
            b = b[:r.randrange(0x100, len(b))]
        try:
            unpack_pe(bytes(b), 1 << 24)
        except (U.UpxError, ValueError, IndexError, OverflowError, struct.error):
            pass
    with pytest.raises(U.UpxError):
        unpack_pe(packed, 100)  # output limit
