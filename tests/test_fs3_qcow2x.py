"""QCOW2 zstd clusters and extended L2 entries (handlers/fs3_qcow2x.py), images from qemu-img 8.2."""

from __future__ import annotations

import lzma
import random
import struct
import time
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import fs3_qcow2x

FIX = Path(__file__).parent / "fixtures" / "fs3"
RAW_SHA = (FIX / "sm_raw.sha256").read_text().split()[0]
NAMES = ["sm_zstd", "sm_ext_l2", "sm_ext_zstd"]


def _img(tmp_path, name) -> Path:
    p = tmp_path / f"{name}.qcow2"
    p.write_bytes(lzma.decompress((FIX / f"{name}.qcow2.xz").read_bytes()))
    return p


@pytest.mark.parametrize("name", NAMES)
def test_variant_rebuilds_the_source_disk(tmp_path, name):
    tree = Extractor(tmp_path / "w").scan(_img(tmp_path, name))
    assert tree.nodes[0].fmt == "qcow2"
    assert any(n.kind == "file" and n.sha256 == RAW_SHA for n in tree.nodes)
    assert any(n.rel and n.rel.endswith("/etc/hostname") for n in tree.nodes)


def test_plain_qcow2_is_not_taken(tmp_path):
    import io
    h = bytearray(112)
    h[:4] = b"QFI\xfb"
    struct.pack_into(">IQIIQIIQ", h, 4, 3, 0, 0, 16, 1 << 20, 0, 1, 0x30000)
    f = io.BytesIO(bytes(h) + bytes(0x40000))
    assert fs3_qcow2x.Qcow2Ext().probe(f, 0, 0x40000 + 112) is None


def test_damaged_tables_never_hang(tmp_path):
    base = (tmp_path / "x").write_bytes(b"") or lzma.decompress((FIX / "sm_ext_zstd.qcow2.xz").read_bytes())
    rng = random.Random(5)
    for i in range(4):
        d = bytearray(base)
        for _ in range(40):
            d[rng.randrange(len(d))] ^= 1 << rng.randrange(8)
        p = tmp_path / f"d{i}.qcow2"
        p.write_bytes(bytes(d))
        t0 = time.monotonic()
        Extractor(tmp_path / f"w{i}").scan(p)
        assert time.monotonic() - t0 < 30


def test_truncated_image_reads_what_is_there(tmp_path):
    d = lzma.decompress((FIX / "sm_ext_l2.qcow2.xz").read_bytes())
    p = tmp_path / "t.qcow2"
    p.write_bytes(d[: len(d) // 2])
    t0 = time.monotonic()
    Extractor(tmp_path / "w").scan(p)
    assert time.monotonic() - t0 < 30
