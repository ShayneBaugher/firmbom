"""Vendor headers are described, not interpreted (salvage item 2): length fields, checksums, header size."""

from __future__ import annotations

import io
import random
import struct
import zlib
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.salvage import header

FIX = Path(__file__).parent / "fixtures" / "salvage"


def _payload() -> bytes:
    return (FIX / "squashfs_small.img").read_bytes()


def _describe(blob: bytes, k: int, n: int | None = None):
    return header.describe(io.BytesIO(blob), len(blob), k, len(blob) - k if n is None else n, "squashfs")


def test_le_length_and_crc32():
    p = _payload()
    h = struct.pack("<4sHHII", b"ACMF", 3, 64, len(p), zlib.crc32(p)).ljust(64, b"\0")
    info = _describe(h + p, 64)
    assert info["header_size"] == 64
    assert info["length_field"] == {"offset": 8, "width": 4, "endian": "little", "means": "payload_length"}
    assert info["header_size_field"]["offset"] == 6 and info["header_size_field"]["width"] == 2
    assert info["checksum"]["type"] == "crc32" and info["checksum"]["offset"] == 12
    assert info["checksum"]["endian"] == "little" and info["verified"] is True


def test_big_endian_total_length_and_adler32():
    p = _payload()
    h = (b"ACME" + struct.pack(">II", 128 + len(p), zlib.adler32(p))).ljust(128, b"\xff")
    info = _describe(h + p, 128)
    assert info["length_field"]["means"] == "length_with_header" and info["length_field"]["endian"] == "big"
    assert info["checksum"]["type"] == "adler32" and info["checksum"]["endian"] == "big"
    assert info["verified"] is True


def test_checksum_in_a_trailer_and_32bit_sum():
    p = _payload()
    s = sum(p) & 0xFFFFFFFF
    blob = b"ACMEHDR!" + bytes(24) + p + struct.pack("<I", s)
    info = _describe(blob, 32, len(p))
    assert info["trailer_size"] == 4
    assert info["checksum"]["type"] == "sum32" and info["checksum"]["offset"] == 32 + len(p)
    assert info["verified"] is True


def test_sixteen_bit_checksum_is_weak():
    import binascii
    p = _payload()
    c = binascii.crc_hqx(p, 0)
    blob = (b"ACME" + struct.pack("<H", c)).ljust(32, b"\0") + p
    info = _describe(blob, 32)
    assert info["checksum"]["type"] == "crc16-xmodem" and info["checksum"]["strength"] == "weak"
    assert info["verified"] is False


def test_random_header_has_no_fields():
    p = _payload()
    info = _describe(random.Random(9).randbytes(256) + p, 256)
    assert "checksum" not in info and "length_field" not in info and info["verified"] is False


def test_no_header_or_huge_header_is_not_described():
    p = _payload()
    assert _describe(p, 0) is None
    assert header.describe(io.BytesIO(bytes(200_000)), 200_000, 100_000, 100_000, "x") is None


@pytest.mark.parametrize("hdr_size", [64, 512, 4096])
def test_engine_records_vendor_header_on_the_wrapper(tmp_path: Path, hdr_size: int):
    p = _payload()
    h = struct.pack("<4sHHII", b"ACMF", 3, hdr_size, len(p), zlib.crc32(p)).ljust(hdr_size, b"\0")
    img = tmp_path / "fw.bin"
    img.write_bytes(h + p)
    tree = Extractor(tmp_path / "w", isolate=False).scan(img)
    vh = tree.nodes[0].meta["vendor_header"]
    assert vh["header_size"] == hdr_size and vh["payload_format"] == "squashfs"
    assert vh["verified"] is True and vh["checksum"]["type"] == "crc32"
