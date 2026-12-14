"""Ubiquiti mkfwimage firmware (UBNT/PART/EXEC/END.) is split into its sections; inputs are built here."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

from firmbom.scan import scan

from test_build_paths import _tar


def _part(tag: bytes, name: str, data: bytes, index: int = 0, base: int = 0x9F000000) -> bytes:
    hdr = tag + name.encode().ljust(16, b"\0") + b"\0" * 12 + struct.pack(">6I", 0, index, base, 0, len(data),
                                                                            len(data))
    return hdr + data + struct.pack(">II", zlib.crc32(hdr + data), 0)


def _ubnt(sections: list[bytes], version: str = "XW.ar934x.v6.3.2.33267.200715.1627", magic: bytes = b"UBNT",
          trailer: bool = True) -> bytes:
    head = magic + version.encode().ljust(256, b"\0")
    head += struct.pack(">II", zlib.crc32(head), 0)
    body = head + b"".join(sections)
    if trailer:
        body += b"END." + struct.pack(">II", zlib.crc32(body), 0)
    return body


def test_ubnt_sections_split_and_rootfs_scanned(tmp_path: Path):
    inner = tmp_path / "inner.tar"
    _tar(inner, {"/etc/os-release": b"ID=ubntos\nVERSION_ID=6\n"})
    img = _ubnt([_part(b"PART", "u-boot", b"U-Boot 1.1.4 (Jan 1 2020)\0" * 4),
                 _part(b"PART", "rootfs", inner.read_bytes(), 2),
                 _part(b"EXEC", "script", b"#!/bin/sh\n")])
    p = tmp_path / "XW.bin"
    p.write_bytes(img)
    r = scan(p, tmp_path / "w", isolate=False)
    assert ("ubntos", "6") in {(c.name, c.version) for c in r.components}


def test_ubnt_metadata_and_section_names(tmp_path: Path):
    from firmbom.extract.handlers.ubnt_fw import UbntFirmware
    from firmbom.extract.base import BlobStore, ExtractContext, Limits
    img = _ubnt([_part(b"PART", "kernel", b"k" * 100, 1), _part(b"PART", "rootfs", b"r" * 50, 2)], magic=b"OPEN")
    p = tmp_path / "a.bin"
    p.write_bytes(img)
    h = UbntFirmware()
    with open(p, "rb") as f:
        m = h.probe(f, 0, len(img))
    assert m is not None and m.length == len(img)
    ctx = ExtractContext(BlobStore(tmp_path / "bs"), Limits(), tmp_path)
    h.extract(p, 0, m.length, ctx, m)
    assert {"kernel.bin", "rootfs.bin"} <= set(ctx.entries)
    assert ctx.meta["board"] == "XW" and ctx.meta["header_crc_ok"] and ctx.meta["image_crc_ok"]
    assert not ctx.warnings


def test_ubnt_crc_mismatch_is_a_warning_and_hostile_inputs_are_rejected(tmp_path: Path):
    from firmbom.extract.handlers.ubnt_fw import UbntFirmware
    from firmbom.extract.base import BlobStore, ExtractContext, Limits
    good = bytearray(_ubnt([_part(b"PART", "kernel", b"k" * 100, 1)]))
    good[0x10C + 56 + 5] ^= 0xFF  # corrupt section data
    p = tmp_path / "bad.bin"
    p.write_bytes(bytes(good))
    h = UbntFirmware()
    with open(p, "rb") as f:
        m = h.probe(f, 0, len(good))
    ctx = ExtractContext(BlobStore(tmp_path / "bs"), Limits(), tmp_path)
    h.extract(p, 0, m.length, ctx, m)
    assert any("CRC" in w for w in ctx.warnings)

    # truncated: the section claims more data than the file holds
    cut = bytes(good[:0x10C + 56 + 40])
    # no sections at all, and a non-printable version string
    for blob in (cut, b"UBNT" + b"\0" * 400, b"UBNT" + b"\xff" * 300, b"UBNT"):
        q = tmp_path / "h.bin"
        q.write_bytes(blob)
        with open(q, "rb") as f:
            assert h.probe(f, 0, len(blob)) is None
    # a section header with an absurd size does not run past the file
    huge = _ubnt([_part(b"PART", "x", b"d")], trailer=False)
    huge = bytearray(huge)
    struct.pack_into(">I", huge, 0x10C + 48, 0xFFFFFFF0)
    q = tmp_path / "huge.bin"
    q.write_bytes(bytes(huge))
    with open(q, "rb") as f:
        assert h.probe(f, 0, len(huge)) is None


def test_ubnt_section_name_cannot_traverse(tmp_path: Path):
    from firmbom.extract.handlers.ubnt_fw import UbntFirmware
    from firmbom.extract.base import BlobStore, ExtractContext, Limits
    img = _ubnt([_part(b"PART", "../../etc/x", b"abc", 1)])
    p = tmp_path / "t.bin"
    p.write_bytes(img)
    h = UbntFirmware()
    with open(p, "rb") as f:
        m = h.probe(f, 0, len(img))
    ctx = ExtractContext(BlobStore(tmp_path / "bs"), Limits(), tmp_path)
    h.extract(p, 0, m.length, ctx, m)
    assert ctx.entries and all("/" not in e and e not in (".", "..") for e in ctx.entries)
