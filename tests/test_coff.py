"""COFF identification: TI COFF executables and Microsoft COFF objects, nothing else."""

from __future__ import annotations

import os
import random
import struct

from firmbom.extract.identify import leaf_format


def ti_coff(target: int = 0x009D, names=(b".text", b".cinit", b".econst")) -> bytes:
    hdr = struct.pack("<HHiiiHHH", 0x00C2, len(names), 0, 0x400, 3, 28, 0x0103, target)
    opt = struct.pack("<hhiiiiii", 0x0108, 0, 0x100, 0x20, 0, 0x3F0000, 0x3F0000, 0x8000)  # 28 bytes
    secs = b"".join(n.ljust(8, b"\0") + bytes(40) for n in names)
    return hdr + opt + secs + bytes(256)


def ms_obj(machine: int = 0x8664) -> bytes:
    names = (b".text$mn", b".data", b".pdata")
    symptr = 20 + 40 * len(names) + 64
    hdr = struct.pack("<HHIIIHH", machine, len(names), 0x5F000000, symptr, 12, 0, 0)
    return hdr + b"".join(n.ljust(8, b"\0") + bytes(32) for n in names) + bytes(256)


def test_coff_identified():
    assert leaf_format(ti_coff()) == "coff"
    assert leaf_format(ti_coff(0x00A0)) == "coff"  # MSP430
    assert leaf_format(ms_obj()) == "coff"
    assert leaf_format(ms_obj(0x014C)) == "coff"


def test_coff_rejects_lookalikes():
    assert leaf_format(ti_coff(0x1234)) != "coff"  # unknown target
    assert leaf_format(ti_coff(names=(b".te\x01xt",))) != "coff"
    bad = bytearray(ms_obj())
    struct.pack_into("<I", bad, 8, 4)  # symbol table inside the section table
    assert leaf_format(bytes(bad)) != "coff"
    rng = random.Random(5)
    for _ in range(20000):  # random data that happens to start with a COFF machine / TI version word
        head = rng.choice((b"\x4c\x01", b"\x64\x86", b"\xc2\x00", b"\xc1\x00")) + os.urandom(510)
        assert leaf_format(head) != "coff"
