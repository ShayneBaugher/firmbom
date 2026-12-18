"""Round 13 engine lane: a container behind an executable that states its own length is carved as a member."""

from __future__ import annotations

import io
import os
import struct
import tarfile
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.salvage import trailing


def elf64(payload: bytes = b"hello world " * 8, sht_last: bool = True) -> bytes:
    """A minimal relocatable ELF64: header, one .text section, a section header table (the last thing in the file)."""
    text_off = 64
    shoff = text_off + len(payload)
    shoff += (-shoff) % 8
    pad = b"\0" * (shoff - text_off - len(payload))
    hdr = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8
    hdr += struct.pack("<HHIQQQIHHHHHH", 1, 62, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 2, 0)
    null = b"\0" * 64
    text = struct.pack("<IIQQQQIIQQ", 0, 1, 6, 0, text_off, len(payload), 0, 0, 1, 0)
    return hdr + payload + pad + null + text


def tar_bytes() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as t:
        for n in ("a.txt", "b.txt"):
            data = (n * 40).encode()
            ti = tarfile.TarInfo(n)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def scan(tmp: Path, data: bytes):
    p = tmp / "in.bin"
    p.write_bytes(data)
    return Extractor(tmp / "w", isolate=False).scan(p)


def test_extent_of_a_minimal_elf_is_its_length(tmp_path):
    e = elf64()
    p = tmp_path / "e"
    p.write_bytes(e)
    with open(p, "rb") as f:
        assert trailing.extent(f, "elf", len(e)) == len(e)


def test_elf_then_elf_member(tmp_path):
    a, b = elf64(), elf64(b"second program " * 9)
    t = scan(tmp_path, a + b)
    kids = [n for n in t.nodes if n.parent == 0]
    assert t.nodes[0].fmt == "elf" and len(kids) == 1
    assert kids[0].fmt == "elf" and kids[0].size == len(b) and kids[0].meta["offset"] == len(a)
    assert t.nodes[0].meta["trailing_container"] == "elf"


def test_elf_padding_then_tar_member(tmp_path):
    a, tb = elf64(), tar_bytes()
    t = scan(tmp_path, a + b"\0" * 100 + tb)
    kids = [n for n in t.nodes if n.parent == 0]
    assert t.nodes[0].fmt == "elf"
    assert any(k.meta.get("format_hint") == "tar" and k.meta["offset"] == len(a) + 100 for k in kids)


def test_elf_then_noise_is_not_carved(tmp_path):
    t = scan(tmp_path, elf64() + os.urandom(4000))
    assert [n for n in t.nodes if n.parent == 0] == []


def test_elf_with_table_at_the_end_is_untouched(tmp_path):
    t = scan(tmp_path, elf64())
    assert len(t.nodes) == 1 and "trailing_container" not in t.nodes[0].meta


def test_truncated_elf_gives_no_extent(tmp_path):
    e = elf64()
    p = tmp_path / "e"
    p.write_bytes(e[:-40])
    with open(p, "rb") as f:
        assert trailing.extent(f, "elf", len(e) - 40) is None


def test_absurd_header_counts_are_refused(tmp_path):
    e = bytearray(elf64())
    struct.pack_into("<H", e, 0x3C, 65535)  # e_shnum
    p = tmp_path / "e"
    p.write_bytes(bytes(e) + b"x" * 100)
    with open(p, "rb") as f:
        assert trailing.extent(f, "elf", len(e) + 100) is None


def dtb_bytes() -> bytes:
    body = b"\0" * 16 + struct.pack(">IIII", 1, 0, 2, 9)  # reserve map, BEGIN_NODE "", END_NODE, END
    total = 40 + len(body)
    return struct.pack(">10I", 0xD00DFEED, total, 56, total, 40, 17, 16, 0, 0, 12) + body


def test_dtb_then_tar_member(tmp_path):
    a, tb = dtb_bytes(), tar_bytes()
    p = tmp_path / "d"
    p.write_bytes(a)
    with open(p, "rb") as f:
        assert trailing.extent(f, "dtb", len(a)) == len(a)
    t = scan(tmp_path, a + tb)
    assert t.nodes[0].fmt == "dtb"
    assert any(n.meta.get("format_hint") == "tar" and n.meta["offset"] == len(a) for n in t.nodes if n.parent == 0)


def test_dtb_then_noise_and_bad_totalsize(tmp_path):
    a = dtb_bytes()
    t = scan(tmp_path, a + os.urandom(3000))
    assert [n for n in t.nodes if n.parent == 0] == []
    bad = bytearray(a)
    struct.pack_into(">I", bad, 4, 1 << 30)
    p = tmp_path / "d"
    p.write_bytes(bytes(bad) + tar_bytes())
    with open(p, "rb") as f:
        assert trailing.extent(f, "dtb", p.stat().st_size) is None


def pe_bytes(payload: bytes = b"MZ code " * 20) -> bytes:
    """A minimal PE32+ image: DOS header, PE header, one section with raw data."""
    pe = 0x80
    dos = b"MZ" + b"\0" * 0x3A + struct.pack("<I", pe)
    dos += b"\0" * (pe - len(dos))
    opt = struct.pack("<H", 0x20B) + b"\0" * (240 - 2 - 0)
    opt = opt[:112 + 8 * 16 - 0].ljust(240, b"\0")
    coff = b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, len(opt), 0x22)
    raw_ptr = 0x200
    sec = b".text\0\0\0" + struct.pack("<IIIIIIHHI", len(payload), 0x1000, len(payload), raw_ptr, 0, 0, 0, 0, 0x60000020)
    head = dos + coff + opt + sec
    return head.ljust(raw_ptr, b"\0") + payload


def test_pe_then_tar_member(tmp_path):
    a, tb = pe_bytes(), tar_bytes()
    p = tmp_path / "p"
    p.write_bytes(a)
    with open(p, "rb") as f:
        assert trailing.extent(f, "pe", len(a)) == len(a)
    t = scan(tmp_path, a + tb)
    assert t.nodes[0].fmt == "pe"
    assert any(n.meta.get("format_hint") == "tar" and n.meta["offset"] == len(a) for n in t.nodes if n.parent == 0)
