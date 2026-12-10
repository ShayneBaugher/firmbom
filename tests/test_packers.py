"""UPX-packed executables are reported as not inspected."""

from __future__ import annotations

from pathlib import Path

from firmbom.analyze.detectors.packers import _packer_of
from firmbom.scan import completeness_detail, scan


def test_marker_forms():
    assert _packer_of(b"\x7fELF" + bytes(60) + b"UPX!\x0d\x16") == "UPX"
    stub = b"$Info: This file is packed with the UPX executable packer http://upx.sf.net $\n$Id: UPX 3.96 Copyright"
    assert _packer_of(b"\x7fELF" + bytes(60) + stub) == "UPX 3.96"
    assert _packer_of(b"\x7fELF" + bytes(600)) is None


def test_scan_lists_a_packed_executable(tmp_path: Path):
    root = tmp_path / "root"
    (root / "usr/bin").mkdir(parents=True)
    elf = bytearray(b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x02\x00\x3e\x00\x01\x00\x00\x00" + bytes(40))
    (root / "usr/bin/packed").write_bytes(bytes(elf) + b"UPX!" + bytes(1024))
    (root / "usr/bin/plain").write_bytes(bytes(elf) + bytes(1024))
    res = scan(root, tmp_path / "w", isolate=False)
    assert [p["path"].rsplit("/", 1)[-1] for p in res.packed] == ["packed"]
    assert completeness_detail(res)["packed_executables"] == 1 and completeness_detail(res)["complete"] is False
