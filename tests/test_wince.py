"""Windows CE B000FF ROM images."""

from __future__ import annotations

import struct
from pathlib import Path

from firmbom.extract.handlers.wince import records, rom_contents
from firmbom.scan import scan

BASE = 0x80200000
ZLIB = b" deflate 1.2.11 Copyright 1995-2017 Jean-loup Gailly and Mark Adler \0" + b"\0" * 64


def _rom(core: bool = False) -> bytes:
    rom = bytearray(0x4000)
    rom[0x40:0x44] = b"ECEC"
    hdr = 0x100
    nmods = 2 if core else 1
    struct.pack_into("<I", rom, 0x44, BASE + hdr)
    struct.pack_into("<I", rom, hdr + 16, nmods)  # nummods
    struct.pack_into("<I", rom, hdr + 48, 1)  # numfiles
    struct.pack_into("<H", rom, hdr + 68, 0x1C2)
    toc = hdr + 84
    names, e32, o32, sect, fdata = 0x800, 0x900, 0x980, 0x1000, 0x2000
    rom[names:names + 23] = b"zlibce.dll\0initobj.dat\0"
    rom[0x880:0x88C] = b"coredll.dll\0"
    struct.pack_into("<IQIIIII", rom, toc, 0, 0, len(ZLIB), BASE + names, BASE + e32, BASE + o32, 0)
    struct.pack_into("<H", rom, e32, 2)
    struct.pack_into("<6I", rom, o32, len(ZLIB), 0x1000, len(ZLIB), BASE + sect, 0, 0x60000020)
    struct.pack_into("<6I", rom, o32 + 24, 0x100, 0x2000, 0x80, BASE + 0x3000, 0, 0x2000)  # compressed
    rom[sect:sect + len(ZLIB)] = ZLIB
    body = b"[HKEY_LOCAL_MACHINE]\r\n"
    rom[fdata:fdata + len(body)] = body
    if core:  # an OS module with no stored sections (e32 object count 0 at 0x9F0)
        struct.pack_into("<IQIIIII", rom, toc + 32, 0, 0, 0x1000, BASE + 0x880, BASE + 0x9F0, BASE + 0x9F8, 0)
    struct.pack_into("<IQIIII", rom, toc + 32 * nmods, 0, 0, len(body), len(body), BASE + names + 11,
                     BASE + fdata)
    return bytes(rom)


def _b000ff(rom: bytes, chunk: int = 0x1000) -> bytes:
    out = b"B000FF\n" + struct.pack("<II", BASE, len(rom))
    for i in range(0, len(rom), chunk):
        d = rom[i:i + chunk]
        out += struct.pack("<III", BASE + i, len(d), sum(d)) + d
    return out + struct.pack("<III", 0, BASE + 0x1000, 0)


def test_records_and_rom(tmp_path: Path):
    p = tmp_path / "nk.bin"
    p.write_bytes(_b000ff(_rom()))
    with open(p, "rb") as f:
        start, ilen, recs, total = records(f, 0, p.stat().st_size)
    assert (start, ilen, len(recs), total) == (BASE, 0x4000, 4, p.stat().st_size)
    cpu, items = rom_contents(_rom(), BASE)
    assert cpu == "Thumb"
    (mod, data, meta), (fname, fbody, fmeta) = items
    assert mod == "zlibce.dll" and data == ZLIB and meta["wince_compressed_sections"] == 1
    assert fname == "initobj.dat" and fbody.startswith(b"[HKEY") and not fmeta["wince_compressed"]
    bad = bytearray(p.read_bytes())
    bad[15 + 12] ^= 1  # first record's checksum no longer holds
    p.write_bytes(bytes(bad))
    with open(p, "rb") as f:
        assert records(f, 0, len(bad)) is None


def test_scan_finds_component_in_module(tmp_path: Path):
    p = tmp_path / "nk.bin"
    p.write_bytes(_b000ff(_rom()))
    r = scan(p, tmp_path / "w", isolate=False)
    z = [c for c in r.components if c.name == "zlib"]
    assert z and z[0].version == "1.2.11"
    assert any(f.endswith("zlibce.dll") for c in z for f in c.files + sorted(getattr(c, "embedded_in", [])))
    assert not any(c.name == "windows-embedded-compact" for c in r.components)


def test_wince_os_component(tmp_path: Path):
    p = tmp_path / "nk.bin"
    p.write_bytes(_b000ff(_rom(core=True)))
    r = scan(p, tmp_path / "w", isolate=False)
    os_ = next(c for c in r.components if c.name == "windows-embedded-compact")
    assert os_.supplier == "Microsoft" and [f.rsplit("/", 1)[-1] for f in os_.files] == ["coredll.dll"]
    assert "windows-ce" in r.root.properties["firmbom:platforms"]
