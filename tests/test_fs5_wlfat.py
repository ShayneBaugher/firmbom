"""A raw wear-levelled FAT partition dump is identified and opened: handlers/fs5_wlfat.py. The partition is the one
ESP-IDF's wl_fatfsgen.py wrote (tests/fixtures/mcu/wl/README in tests/fixtures/mcu/README.md); rotation uses the model of
updateWL() in test_mcu_wl.py."""

from __future__ import annotations

import hashlib
import random
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import fs5_wlfat
from test_fs4_common import run_handler
from test_mcu_wl import _rotate, expected

FIX = Path(__file__).parent / "fixtures" / "mcu" / "wl"
SECTOR = 4096


def _scan(tmp_path, data: bytes):
    p = tmp_path / "dump.bin"
    p.write_bytes(data)
    return Extractor(tmp_path / "w").scan(p)


def _files(tree) -> dict:
    return {n.path.split("wl.files/", 1)[1]: hashlib.sha256(tree.blob_path(n).read_bytes()).hexdigest()
            for n in tree.nodes if n.kind == "file" and "wl.files/" in n.path}


def test_raw_partition_dump_opens_with_every_file(tmp_path):
    tree = _scan(tmp_path, (FIX / "wl_fat.img").read_bytes())
    assert tree.nodes[0].fmt == "wl-fat"
    assert _files(tree) == expected()
    assert any(n.path.endswith("wl.fat.img") for n in tree.nodes)


def test_rotated_dump_gives_the_same_files(tmp_path):
    tree = _scan(tmp_path, _rotate((FIX / "wl_fat.img").read_bytes(), 23))
    assert tree.nodes[0].fmt == "wl-fat" and _files(tree) == expected()


def test_damaged_or_foreign_data_does_not_match(tmp_path):
    h = fs5_wlfat.WearLevelledFat()
    data = bytearray((FIX / "wl_fat.img").read_bytes())
    assert run_handler(h, bytes(data), tmp_path) is not None
    bad = bytearray(data)
    bad[len(data) - SECTOR + 5] ^= 1  # configuration CRC
    assert run_handler(h, bytes(bad), tmp_path) is None
    assert run_handler(h, bytes(data[:-SECTOR]), tmp_path) is None  # not a whole number of the recorded size
    assert run_handler(h, bytes(data[:-1]), tmp_path) is None
    assert run_handler(h, random.Random(6).randbytes(len(data)), tmp_path) is None
    assert run_handler(h, bytes(len(data)), tmp_path) is None
    assert run_handler(h, b"\xff" * len(data), tmp_path) is None


def test_absurd_fields_and_damaged_volume_do_not_crash(tmp_path):
    h = fs5_wlfat.WearLevelledFat()
    data = (FIX / "wl_fat.img").read_bytes()
    plain = bytearray(data)
    plain[0:SECTOR * 3] = random.Random(7).randbytes(SECTOR * 3)  # the volume's boot sector is gone, WL structures intact
    ctx = run_handler(h, bytes(plain), tmp_path)
    assert ctx is not None and ctx.entries  # the unwrapped image is kept even when no FAT can be read
    for pos in (len(data) - SECTOR + 4, len(data) - SECTOR + 8):  # size and page fields
        bad = bytearray(data)
        bad[pos:pos + 4] = b"\xff\xff\xff\x7f"
        assert run_handler(h, bytes(bad), tmp_path) is None
