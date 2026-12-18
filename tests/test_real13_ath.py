"""Round 13, lane u13/real: Qualcomm Atheros firmware containers (ath10k firmware-N.bin, board-2.bin of ath10k/11k/12k)."""

from __future__ import annotations

import io
import os
import struct
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import real13_ath as a

FX = Path(__file__).parent / "fixtures" / "real13"


def _run(header, data: bytes):
    return header(io.BytesIO(data), len(data))


def _pad(b: bytes) -> bytes:
    return b + bytes(-len(b) & 3)


def _ie(ident: int, data: bytes, last: bool = False) -> bytes:
    return struct.pack("<II", ident, len(data)) + (data if last else _pad(data))


def _firmware(version: bytes = b"10.4-3.6-00140", images: int = 2) -> bytes:
    body = _ie(0, version + b"\0") + _ie(1, b"2026-01-01") + _ie(2, bytes(8))
    for i in range(images):
        body += _ie(3 if i == 0 else 4, bytes(range(256)) * 3 + b"xyz", last=i == images - 1)
    return _pad(b"QCA-ATH10K\0") + body


def test_real_ath11k_board():
    d = (FX / "ath11k-board-2.bin").read_bytes()
    r = _run(a.ath_board_header, d)
    assert r["family"] == "ath11k" and r["boards"] == 1 and "variant=Aliyun-AP8220" in r["first_names"][0]
    assert _run(a.ath10k_fw_header, d) is None


def test_built_firmware_with_and_without_final_padding():
    fw = _firmware()
    r = _run(a.ath10k_fw_header, fw)
    assert r == {"version": "10.4-3.6-00140", "elements": 5, "images": 2}
    assert _run(a.ath10k_fw_header, fw + b"\0\0") is None  # bytes after the last element's padding
    assert _run(a.ath10k_fw_header, _firmware(images=1)) is not None


def test_truncation_noise_and_wrong_ids():
    fw = _firmware()
    for cut in (1, 5, 40, len(fw) // 2):
        assert _run(a.ath10k_fw_header, fw[:-cut]) is None
    assert _run(a.ath10k_fw_header, os.urandom(4096)) is None
    assert _run(a.ath10k_fw_header, b"") is None
    bad = bytearray(fw)
    struct.pack_into("<I", bad, 12, 9)  # first element id outside the known set
    assert _run(a.ath10k_fw_header, bytes(bad)) is None
    big = bytearray(fw)
    struct.pack_into("<I", big, 16, 0x7FFFFFF0)  # a length far beyond the file
    assert _run(a.ath10k_fw_header, bytes(big)) is None


def test_board_checks_nested_chain():
    d = bytearray((FX / "ath11k-board-2.bin").read_bytes())
    for cut in (1, 3, 100, len(d) // 2):
        assert _run(a.ath_board_header, bytes(d[:-cut])) is None or cut in (1, 3)  # a cut inside the final padding may remain a whole chain
    x = bytearray(d)
    struct.pack_into("<I", x, 28, 0xFFFF)  # the nested name element grows past its board
    assert _run(a.ath_board_header, bytes(x)) is None
    x = bytearray(d)
    x[:17] = b"QCA-ATH99K-BOARD\0"
    assert _run(a.ath_board_header, bytes(x)) is None
    for i in range(0, 300):
        y = bytearray(d)
        y[i] ^= 0xFF
        _run(a.ath_board_header, bytes(y))


def test_amdgpu_ucode_header_must_agree_with_the_file():
    for name, ip in (("amdgpu-bonaire_rlc.bin", "7.1"), ("amdgpu-raven_gpu_info.bin", "9.0")):
        d = (FX / name).read_bytes()
        assert _run(a.amdgpu_header, d)["ip_version"] == ip
        assert _run(a.amdgpu_header, d[:-1]) is None and _run(a.amdgpu_header, d + b"\0") is None
        for pos in (0, 8, 20, 24):  # size_bytes, header version, array size, array offset
            x = bytearray(d)
            x[pos] ^= 1
            assert _run(a.amdgpu_header, bytes(x)) is None, (name, pos)
    assert _run(a.amdgpu_header, os.urandom(4096)) is None and _run(a.amdgpu_header, bytes(4096)) is None


def test_engine_names_the_leaves(tmp_path):
    for name, data, fmt in (("board-2.bin", (FX / "ath11k-board-2.bin").read_bytes(), "ath-board"),
                            ("firmware-5.bin", _firmware(), "ath10k-firmware"),
                            ("x.bin", (FX / "amdgpu-bonaire_rlc.bin").read_bytes(), "amdgpu-ucode")):
        p = tmp_path / name
        p.write_bytes(data)
        root = Extractor(tmp_path / ("w" + name), isolate=False).scan(p).nodes[0]
        assert root.fmt in (None, "data") and root.meta["named_leaf"]["format"] == fmt