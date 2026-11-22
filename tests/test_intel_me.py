"""Intel ME family firmware: $MN2 manifest versions, $CPD and $FPT partition names."""

from __future__ import annotations

import struct
from pathlib import Path

from firmbom.analyze.detectors.intel_me import parse_manifest, scan_me
from firmbom.scan import scan


def _manifest(major: int, minor: int, hotfix: int, build: int, date: int = 0x20210315, hlen: int = 0xA1) -> bytes:
    hdr = bytearray(0x80)
    struct.pack_into("<IIIIII", hdr, 0, 4, hlen, 0x10000, 0, 0x8086, date)
    hdr[0x1C:0x20] = b"$MN2"
    struct.pack_into("<HHHH", hdr, 0x24, major, minor, hotfix, build)
    return bytes(hdr)


def _cpd(name: bytes) -> bytes:
    hdr = bytearray(0x10)
    hdr[:4] = b"$CPD"
    struct.pack_into("<I", hdr, 4, 3)
    hdr[0xC:0x10] = name
    return bytes(hdr)


def _fpt(names: list[bytes]) -> bytes:
    hdr = bytearray(0x20 + 0x20 * len(names))
    hdr[:4] = b"$FPT"
    struct.pack_into("<I", hdr, 4, len(names))
    for i, nm in enumerate(names):
        hdr[0x20 + i * 0x20:0x24 + i * 0x20] = nm
    return bytes(hdr)


def _region(major=15, minor=0, hotfix=35, build=2039) -> bytes:
    pad = b"\xff" * 0x200
    return (b"\xff" * 0x10 + _fpt([b"FTPR", b"NFTP", b"MFS"]) + pad
            + _cpd(b"FTPR") + pad + _manifest(major, minor, hotfix, build) + pad
            + _cpd(b"NFTP") + pad + _manifest(major, minor, hotfix, build) + pad
            + _manifest(1, 2, 3, 4, hlen=0x55)  # not a valid header: ignored
            + b"\xff" * 0x1000)


def test_parse_manifest_and_scan():
    buf = _region()
    at = buf.find(b"$MN2")
    info = parse_manifest(buf, at)
    assert info["version"] == "15.0.35.2039" and info["date"] == "2021-03-15"
    me = scan_me(buf)
    assert me["version"] == "15.0.35.2039"
    assert me["manifests"] == 2
    assert me["cpd_partitions"] == ["FTPR", "NFTP"]
    assert me["fpt_partitions"] == ["FTPR", "MFS", "NFTP"]
    assert scan_me(b"\xff" * 4096) is None
    # a stray tag with a wrong vendor is not a manifest
    bad = bytearray(_manifest(15, 0, 1, 1))
    struct.pack_into("<I", bad, 0x10, 0x1022)
    assert parse_manifest(bytes(bad), 0x1C) is None


def test_majority_version_wins():
    buf = (_manifest(11, 8, 50, 3425) + b"\0" * 64) * 3 + _manifest(11, 0, 0, 1100)
    me = scan_me(buf)
    assert me["version"] == "11.8.50.3425"
    assert me["versions"] == ["11.0.0.1100", "11.8.50.3425"]


def test_spi_image_reports_csme(tmp_path: Path):
    img = tmp_path / "spi.bin"
    img.write_bytes(b"\x5a\xa5\xf0\x0f" + b"\xff" * 0x2000 + _region() + b"\xff" * 0x4000)
    res = scan(img, tmp_path / "w", isolate=False)
    me = [c for c in res.components if c.name == "intel-csme-firmware"]
    assert len(me) == 1, [(c.name, c.version) for c in res.components]
    c = me[0]
    assert c.version == "15.0.35.2039"
    assert c.origin == "proprietary" and c.supplier == "Intel Corporation"
    assert c.properties["firmbom:intel_me_partitions"] == "FTPR MFS NFTP"
    assert c.properties["firmbom:intel_me_build_date"] == "2021-03-15"


def test_old_major_is_me_family(tmp_path: Path):
    img = tmp_path / "bios.rom"
    img.write_bytes(b"\xff" * 0x1000 + _manifest(9, 5, 3, 1520) + b"\xff" * 0x2000)
    res = scan(img, tmp_path / "w", isolate=False)
    me = [c for c in res.components if c.name == "intel-me-firmware"]
    assert [c.version for c in me] == ["9.5.3.1520"]
