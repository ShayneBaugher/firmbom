"""FAT damage handling (handlers/fs3_fat.py, fs_b.Fat). Fixtures: tests/fixtures/fs3/README.md."""

from __future__ import annotations

import hashlib
import lzma
import random
import struct
import time
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import fs3_fat

FIX = Path(__file__).parent / "fixtures" / "fs3"


def _unpack(tmp_path, name) -> Path:
    out = tmp_path / name.removesuffix(".xz")
    out.write_bytes(lzma.decompress((FIX / name).read_bytes()))
    return out


def _entries(tree):
    got = {}
    for n in tree.nodes:
        if n.root is None or n.rel is None:
            continue
        rel = n.rel.lstrip("/")
        got[rel] = ("file", hashlib.sha256(tree.blob_path(n).read_bytes()).hexdigest()) if n.kind == "file" \
            else (n.kind, "-")
    return got


def _manifest():
    out = {}
    for line in (FIX / "fat_manifest.txt").read_text().splitlines():
        rel, kind, x = line.split(" ", 2)
        out[rel] = (kind, x)
    return out


def _warnings(tree):
    return " ".join(str(w) for w in (tree.nodes[0].meta or {}).get("warnings", []))


@pytest.mark.parametrize("name", ["fat_d_f12_fat1.img.xz", "fat_d_f16_fat1.img.xz", "fat_d_f32_fat1.img.xz"])
def test_zeroed_first_fat_copy_uses_the_second(tmp_path, name):
    tree = Extractor(tmp_path / "w").scan(_unpack(tmp_path, name))
    assert tree.nodes[0].fmt == "fat"
    assert _entries(tree) == _manifest()
    assert "allocation table copy 1 is damaged" in _warnings(tree)


def test_damaged_fat32_boot_sector_uses_the_backup(tmp_path):
    tree = Extractor(tmp_path / "w").scan(_unpack(tmp_path, "fat_d32_boot.img.xz"))
    assert _entries(tree) == _manifest()
    assert "backup boot sector at sector 6" in _warnings(tree)


def test_sanity_check_unit():
    fat16 = struct.pack("<HH", 0xFFF8, 0xFFFF) + struct.pack("<H", 0xFFFF) * 4
    assert fs3_fat.fat_looks_sane(fat16, "FAT16", 0xF8, 1000)
    assert not fs3_fat.fat_looks_sane(bytes(len(fat16)), "FAT16", 0xF8, 1000)
    wild = struct.pack("<HHHH", 0xFFF8, 0xFFFF, 0x7000, 0xFFFF)  # cluster 2 points beyond the volume
    assert not fs3_fat.fat_looks_sane(wild, "FAT16", 0xF8, 1000)


def test_fat32_boot_without_backup_is_not_a_crash(tmp_path):
    d = bytearray(_unpack(tmp_path, "fat_d32_boot.img.xz").read_bytes())
    d[6 * 512:7 * 512] = bytes(512)
    p = tmp_path / "nobackup.img"
    p.write_bytes(bytes(d))
    t0 = time.monotonic()
    tree = Extractor(tmp_path / "w").scan(p)
    assert time.monotonic() - t0 < 30
    assert not any(n.fmt == "fat" and n.kind == "file" and n.rel for n in tree.nodes)


def test_random_damage_never_hangs(tmp_path):
    base = _unpack(tmp_path, "fat_d_f12_fat1.img.xz").read_bytes()[:200000]
    rng = random.Random(3)
    for i in range(4):
        d = bytearray(base)
        for _ in range(30):
            d[rng.randrange(len(d))] ^= 1 << rng.randrange(8)
        p = tmp_path / f"r{i}.img"
        p.write_bytes(bytes(d))
        t0 = time.monotonic()
        Extractor(tmp_path / f"w{i}").scan(p)
        assert time.monotonic() - t0 < 30
