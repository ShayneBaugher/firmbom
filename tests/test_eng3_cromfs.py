"""NuttX CROMFS (``handlers/eng3_cromfs.py``) against the unblob project's inputs and outputs, plus damage."""

from __future__ import annotations

import io
import json
import random
import struct
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.registry import by_name

FIX = Path(__file__).parent / "fixtures" / "eng3" / "unblob"
EXPECTED = json.loads((FIX / "expected.json").read_text(encoding="utf-8"))


def scan_bytes(tmp: Path, data: bytes):
    src = tmp / "src"
    src.mkdir(parents=True, exist_ok=True)
    (src / "in.bin").write_bytes(data)
    return Extractor(tmp / "work", isolate=False).scan(src / "in.bin")


@pytest.mark.parametrize("name,order", [("cromfs_little.cromfs", "little"), ("cromfs_big.cromfs", "big")])
def test_cromfs_matches_unblob_output(tmp_path, name, order):
    tree = Extractor(tmp_path / "work", isolate=False).scan(FIX / name)
    root = tree.nodes[0]
    assert root.fmt == "cromfs" and root.extracted
    assert root.meta["format_info"]["cromfs"]["order"] == order
    got = {n.sha256 for n in tree.nodes if n.sha256}
    for rel, sha in EXPECTED[name].items():
        assert sha in got, rel
    names = {n.path.split("/", 1)[1] for n in tree.nodes if "/" in n.path}
    assert {"nested/message.txt", "raw.bin"} <= names


def test_cromfs_damage_is_not_opened(tmp_path):
    data = (FIX / "cromfs_little.cromfs").read_bytes()
    cases = {
        "cut": data[: len(data) // 2],
        "size": data[:12] + struct.pack("<I", len(data) + 100) + data[16:],
        "nodes": data[:4] + struct.pack("<H", 1) + data[6:],
        "root": data[:8] + struct.pack("<I", 4) + data[12:],
    }
    for label, blob in cases.items():
        tree = scan_bytes(tmp_path / label, blob)
        root = tree.nodes[0]
        assert root.fmt != "cromfs" or not root.extracted, label  # typed at most, with the reason recorded
        assert len(tree.nodes) == 1, label


def test_noise_never_matches():
    rnd = random.Random(3)
    h = by_name("cromfs")
    for _ in range(200):
        blob = rnd.choice([b"CROM", b"MORC"]) + bytes(rnd.randrange(256) for _ in range(rnd.choice([30, 300, 3000])))
        assert h.probe(io.BytesIO(blob), 0, len(blob)) is None
