"""Dynamic symbols of a file without section headers (sstrip), found through the dynamic segment."""

from __future__ import annotations

import struct
from pathlib import Path

from firmbom.analyze.elf import elf_facts


def _sstripped(gnu: bool) -> bytes:
    base = 0x1000
    dynstr = b"\0acme_open\0acme_close\0puts\0libacme.so.1\0"
    names = [0, 1, 11, 22]  # "", acme_open, acme_close, puts (undefined)
    sym = b"".join(struct.pack("<IBBHQQ", n, 0x12 if n in (1, 11) else (0x12 if n else 0), 0,
                               7 if n in (1, 11) else 0, 0, 0) for n in names)
    if gnu:  # 1 bucket, symoffset 1, bloom of one word; the bucket starts at symbol 1, the chain ends at 3
        hashtab = struct.pack("<IIII", 1, 1, 1, 6) + bytes(8) + struct.pack("<I", 1) + struct.pack("<III", 2, 4, 7)
    else:  # nbucket 1, nchain 4
        hashtab = struct.pack("<II", 1, 4) + struct.pack("<I", 1) + struct.pack("<IIII", 0, 2, 3, 0)
    off_str = 64 + 2 * 56
    off_sym = off_str + len(dynstr)
    off_sym += (-off_sym) % 8
    off_hash = off_sym + len(sym)
    off_dyn = off_hash + len(hashtab)
    off_dyn += (-off_dyn) % 8
    dyn = struct.pack("<qQ", 1, 27)  # DT_NEEDED "libacme.so.1"
    dyn += struct.pack("<qQ", 5, base + off_str) + struct.pack("<qQ", 10, len(dynstr))
    dyn += struct.pack("<qQ", 6, base + off_sym) + struct.pack("<qQ", 11, 24)
    dyn += struct.pack("<qQ", 0x6FFFFEF5 if gnu else 4, base + off_hash) + struct.pack("<qQ", 0, 0)
    size = off_dyn + len(dyn)
    ehdr = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 64, 0, 0, 64, 56, 2, 64, 0, 0)
    ph = struct.pack("<IIQQQQQQ", 1, 6, 0, base, base, size, size, 0x1000)
    ph += struct.pack("<IIQQQQQQ", 2, 6, off_dyn, base + off_dyn, base + off_dyn, len(dyn), len(dyn), 8)
    body = bytearray(size)
    body[0:64] = ehdr
    body[64:176] = ph
    body[off_str:off_str + len(dynstr)] = dynstr
    body[off_sym:off_sym + len(sym)] = sym
    body[off_hash:off_hash + len(hashtab)] = hashtab
    body[off_dyn:off_dyn + len(dyn)] = dyn
    return bytes(body)


def test_exports_of_a_section_stripped_library(tmp_path: Path):
    for gnu in (False, True):
        p = tmp_path / ("gnu.so" if gnu else "sysv.so")
        p.write_bytes(_sstripped(gnu))
        d = elf_facts(p)
        assert d["defined_symbols"] == ["acme_close", "acme_open"], (gnu, d.get("errors"))
        assert d["exported"] == 2 and d["needed"] == ["libacme.so.1"]