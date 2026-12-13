"""A Cisco IOS style image: an ELF stub whose data holds a FEEDFACE header and a zip (PK) of the real image."""

from __future__ import annotations

import io
import struct
import zipfile
from pathlib import Path

from firmbom.extract.engine import Extractor


def _elf_stub(size: int = 4096) -> bytes:
    h = bytearray(b"\x7fELF\x01\x02\x01" + bytes(9))  # 32-bit big endian (PowerPC/MIPS IOS)
    h += struct.pack(">HHIIIIIHHHHHH", 2, 20, 1, 0x80008000, 52, 0, 0, 52, 32, 0, 40, 0, 0)
    return bytes(h).ljust(size, b"\0")


def test_ios_zip_payload_after_elf_is_carved(tmp_path: Path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("c2900-universalk9-mz.SPA", b"\x7fELF" + bytes(60) + b"IOS Software, Version 15.2(4)M")
        z.writestr("etc/os-release", b"ID=ios\nVERSION_ID=15\n")
    payload = struct.pack(">I", 0xFEEDFACE) + struct.pack(">IIII", 1, len(buf.getvalue()), 0, 0) + buf.getvalue()
    p = tmp_path / "c2900.bin"
    p.write_bytes(_elf_stub() + payload + bytes(512))
    tree = Extractor(tmp_path / "w").scan(p)
    paths = [n.path for n in tree.nodes if n.kind == "file"]
    assert any(x.endswith("etc/os-release") for x in paths), paths


def test_stray_pk_in_an_elf_is_not_an_ios_payload(tmp_path: Path):
    from firmbom.extract.handlers.cisco_ios import CiscoIosPayload
    blob = _elf_stub() + b"junk PK\x03\x04 not a zip" + bytes(1000) + b"PK\x03\x04" + bytes(200)
    p = tmp_path / "x.elf"
    p.write_bytes(blob)
    with open(p, "rb") as f:
        assert CiscoIosPayload().probe(f, 0, len(blob)) is None
