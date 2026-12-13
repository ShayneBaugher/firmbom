"""LZFSE (FSE-coded bvx2 blocks) against real chunks from a ULFO .dmg, and the APFS reader on the dfvfs image."""

import base64
import gzip
import hashlib
import json
import random
import struct
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers._applecomp import AppleCompError, lzfse_decompress

FIX = Path(__file__).parent / "fixtures" / "disks"
CHUNKS = json.loads((FIX / "lzfse_blocks.json").read_text())["chunks"]


@pytest.mark.parametrize("c", CHUNKS)
def test_lzfse_real_chunks(c):
    data = base64.b64decode(c["b64"])
    out = lzfse_decompress(data, c["raw_len"])
    assert len(out) == c["raw_len"] and hashlib.sha256(out).hexdigest() == c["sha256"]


def test_lzfse_bounded_and_stored():
    data = base64.b64decode(CHUNKS[1]["b64"])
    assert len(lzfse_decompress(data, 1000)) <= 1000 + (1 << 20)  # the cap is honoured block-wise
    stored = b"bvx-" + struct.pack("<I", 5) + b"hello" + b"bvx$"
    assert lzfse_decompress(stored, 100) == b"hello"
    with pytest.raises(AppleCompError):
        lzfse_decompress(b"bvx?", 10)


def test_lzfse_damage_never_hangs_or_raises_other():
    base = base64.b64decode(CHUNKS[0]["b64"])
    rng = random.Random(3)
    for _ in range(300):
        x = bytearray(base)
        for _ in range(rng.randint(1, 6)):
            x[rng.randrange(len(x))] = rng.randrange(256)
        try:
            out = lzfse_decompress(bytes(x[:rng.randrange(40, len(x) + 1)]), 16384)
            assert len(out) <= 16384
        except AppleCompError:
            pass


def _scan(tmp_path, blob, name):
    tmp_path.mkdir(parents=True, exist_ok=True)
    p = tmp_path / name
    p.write_bytes(blob)
    tree = Extractor(tmp_path / "w").scan(p)
    return tree, {n.path.split(name + "/", 1)[1]: n for n in tree.nodes if name + "/" in n.path}


def test_apfs_real_image(tmp_path):
    tree, nodes = _scan(tmp_path, gzip.decompress((FIX / "apfs.raw.gz").read_bytes()), "apfs.raw")
    n = nodes["apfs_test/passwords.txt"]
    assert n.size == 116 and b"\n" in tree.blob_path(n).read_bytes()
    assert nodes["apfs_test/a_link"].kind == "symlink"
    assert nodes["apfs_test/a_directory/a_file"].size == 53


def test_apfs_damage_never_raises(tmp_path):
    img = gzip.decompress((FIX / "apfs.raw.gz").read_bytes())
    rng = random.Random(17)
    for i in range(25):
        x = bytearray(img)
        for _ in range(rng.randint(1, 12)):
            x[rng.randrange(0, 0x80000)] = rng.randrange(256)
        p = tmp_path / f"c{i}.raw"
        p.write_bytes(bytes(x))
        tree = Extractor(tmp_path / f"w{i}").scan(p)
        assert not [e for e in tree.stats.errors if not str(e.get("error", "")).startswith(("NotThisFormat", "not "))]
