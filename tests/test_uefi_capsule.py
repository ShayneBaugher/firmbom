"""UEFI capsule headers (FMP, Aptio, generic) are parsed and the volumes inside are reached; Brotli FFS sections."""

from __future__ import annotations

import struct
import uuid
from pathlib import Path

import pytest

from firmbom.extract.base import BlobStore, ExtractContext, Limits
from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.uefi import GUID_BROTLI, parse_sections

from test_uefi import PE, ffs, guided, section, ui, volume

FMP = "6DCBD5ED-E82D-4C44-BDA1-7194199AD92A"
EFI = "3B6686BD-0D76-4030-B70E-B5519E2FC5A0"
APTIO = "4A3CA68B-7723-48FB-803D-578CC1FEC44D"


def _fv() -> bytes:
    return volume([ffs("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE", 0x07, ui("CapsuleDxe") + section(0x10, PE))])


def _cap(guid: str, body: bytes, hsize: int = 28, flags: int = 0x50000, extra: bytes = b"") -> bytes:
    hdr = uuid.UUID(guid).bytes_le + struct.pack("<3I", hsize, flags, hsize + len(body)) + extra
    return hdr.ljust(hsize, b"\0") + body


def _fmp(images: list[tuple[str, bytes]], drivers: list[bytes] = (), mss: bool = True) -> bytes:
    n = len(drivers) + len(images)
    pos = 8 + 8 * n
    offs, blobs = [], b""
    for d in drivers:
        offs.append(pos + len(blobs))
        blobs += d
    for tid, img in images:
        if mss:
            img = struct.pack("<4I", 0x3153534D, 16, 0x0102, 0x0100) + img
        offs.append(pos + len(blobs))
        blobs += struct.pack("<I", 1) + uuid.UUID(tid).bytes_le + bytes([0, 0, 0, 0]) \
            + struct.pack("<II", len(img), 0) + img
    return struct.pack("<IHH", 1, len(drivers), len(images)) + struct.pack(f"<{n}Q", *offs) + blobs


def _scan(tmp_path: Path, blob: bytes):
    img = tmp_path / "cap.bin"
    img.write_bytes(blob)
    tree = Extractor(tmp_path / "w").scan(img)
    return tree, [n.path for n in tree.nodes if n.kind == "file"]


def test_fmp_capsule_reaches_volume(tmp_path: Path):
    tid = "11111111-2222-3333-4444-555555555555"
    cap = _cap(FMP, _fmp([(tid, b"\xff" * 64 + _fv())], drivers=[b"MZdriver" * 4]))
    _, paths = _scan(tmp_path, cap)
    assert any(p.endswith(f"image-0-{tid}.bin") for p in paths), paths
    assert any(p.endswith("driver-0.efi") for p in paths)
    assert any("CapsuleDxe" in p and p.endswith(".efi") for p in paths), paths


def test_fmp_mss1_header_recorded(tmp_path: Path):
    from firmbom.extract.handlers.uefi_capsule import UefiCapsule
    tid = "11111111-2222-3333-4444-555555555555"
    cap = _cap(FMP, _fmp([(tid, b"IMG" * 10)]))
    p = tmp_path / "c.cap"
    p.write_bytes(cap)
    h = UefiCapsule()
    with open(p, "rb") as f:
        m = h.probe(f, 0, len(cap))
    ctx = ExtractContext(BlobStore(tmp_path / "bs"), Limits(), tmp_path)
    h.extract(p, 0, m.length, ctx, m)
    e = ctx.entries[f"image-0-{tid}.bin"]
    assert e.size == 30 and e.meta["fw_version"] == 0x0102 and e.meta["lowest_supported_version"] == 0x0100
    assert ctx.meta["capsule_kind"] == "fmp" and "initiate-reset" in ctx.meta["capsule_flag_names"]


def test_aptio_capsule_uses_rom_image_offset(tmp_path: Path):
    cert = b"CERT" * 64
    rom_off = 0x20 + len(cert)
    cap = _cap(APTIO, cert + _fv(), hsize=0x20, extra=struct.pack("<HH", rom_off, 0))
    _, paths = _scan(tmp_path, cap)
    assert any(p.endswith("payload.bin") for p in paths)
    assert any("CapsuleDxe" in p for p in paths), paths


def test_generic_capsule_payload(tmp_path: Path):
    _, paths = _scan(tmp_path, _cap(EFI, _fv(), hsize=0x40))
    assert any("CapsuleDxe" in p for p in paths), paths


@pytest.mark.parametrize("mut", ["short", "hsize", "total", "fmp_count", "fmp_offset", "fmp_isize"])
def test_hostile_capsules_do_not_crash(tmp_path: Path, mut: str):
    tid = "11111111-2222-3333-4444-555555555555"
    cap = bytearray(_cap(FMP, _fmp([(tid, b"x" * 50)])))
    if mut == "short":
        cap = cap[:20]
    elif mut == "hsize":
        struct.pack_into("<I", cap, 16, 0xFFFFFFF0)
    elif mut == "total":
        struct.pack_into("<I", cap, 24, 0xFFFFFFF0)
    elif mut == "fmp_count":
        struct.pack_into("<H", cap, 28 + 6, 0xFFFF)
    elif mut == "fmp_offset":
        struct.pack_into("<Q", cap, 28 + 8, 0xFFFFFFFFFFFF)
    elif mut == "fmp_isize":
        struct.pack_into("<I", cap, 28 + 24 + 8 + 4 + 16 + 4 + 4, 0xFFFFFFF0) if len(cap) > 80 else None
    tree, _ = _scan(tmp_path, bytes(cap))
    assert tree is not None


def test_brotli_ffs_section(tmp_path: Path):
    brotli = pytest.importorskip("brotli")
    inner = ui("BrDxe") + section(0x10, PE)
    for skip in (b"", b"\x00"):  # without and with a scratch-size byte after the u64
        payload = struct.pack("<Q", len(inner)) + skip + brotli.compress(inner)
        out = parse_sections(guided(GUID_BROTLI, payload, attrs=1))
        assert [s["type"] for s in out] == [0x15, 0x10]


def test_brotli_ffs_section_wrong_size_is_error():
    brotli = pytest.importorskip("brotli")
    from firmbom.extract.handlers.uefi import UefiError
    inner = ui("BrDxe") + section(0x10, PE)
    payload = struct.pack("<Q", len(inner) + 5) + brotli.compress(inner)
    with pytest.raises(UefiError):
        parse_sections(guided(GUID_BROTLI, payload, attrs=1))
