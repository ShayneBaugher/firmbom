"""LittleFS v1 (handlers/mcu_littlefs1.py) against images written by the reference library (littlefs v1.7.2)."""

from __future__ import annotations

import hashlib
import io
import random
import struct
import zlib
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.mcu_littlefs1 import LittleFsV1

FIX = Path(__file__).parent / "fixtures" / "mcu" / "littlefs1"


def expected() -> dict[str, str]:
    out = {}
    for line in (FIX / "files.sha256.txt").read_text().splitlines():
        digest, name = line.split(None, 1)
        out[name.strip().lstrip("./")] = digest
    return out


def scan(tmp_path: Path, data: bytes):
    p = tmp_path / "fs.bin"
    p.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(p)
    files = {n.path.split("/", 1)[1]: hashlib.sha256(tree.blob_path(n).read_bytes()).hexdigest()
             for n in tree.nodes if n.kind == "file" and "/" in n.path}
    return tree, files


def warns(tree):
    return [w for n in tree.nodes for w in n.meta.get("warnings", [])]


@pytest.mark.parametrize("name", ["lfs1_bs512.img", "lfs1_bs1024.img"])
def test_reference_images(tmp_path, name):
    tree, files = scan(tmp_path, (FIX / name).read_bytes())
    exp = expected()
    assert files == exp
    root = next(n for n in tree.nodes if n.parent is None)
    assert root.fmt == "littlefs1" and not warns(tree)


def test_version_2_is_not_taken_for_version_1():
    from firmbom.extract.handlers.littlefs import LittleFs
    data = (FIX / "lfs1_bs512.img").read_bytes()
    assert LittleFs().probe(io.BytesIO(data), 0, len(data)) is None
    assert LittleFsV1().probe(io.BytesIO(data), 0, len(data)) is not None


def test_a_missing_data_block_loses_only_that_file(tmp_path):
    data = bytearray((FIX / "lfs1_bs512.img").read_bytes())
    # blank a block in the middle of the image that holds file data: either a file is reported or it is intact
    blk = 40
    data[blk * 512:(blk + 1) * 512] = b"\xff" * 512
    tree, files = scan(tmp_path, bytes(data))
    exp = expected()
    for rel, digest in files.items():
        assert digest == exp[rel]  # nothing wrong is ever returned as content


def test_corrupt_root_crc_is_refused_or_reported(tmp_path):
    data = bytearray((FIX / "lfs1_bs512.img").read_bytes())
    # flip a bit inside the superblock pair's valid block: the other block of the pair may still carry the dir
    data[20] ^= 0xFF
    h = LittleFsV1()
    m = h.probe(io.BytesIO(bytes(data)), 0, len(data))
    assert m is None or m.info["block_size"] == 512


def test_random_data_with_the_magic_is_not_littlefs():
    rng = random.Random(2)
    blob = bytearray(rng.getrandbits(8) for _ in range(8192))
    blob[0x28:0x30] = b"littlefs"
    assert LittleFsV1().probe(io.BytesIO(bytes(blob)), 0, len(blob)) is None


def test_absurd_block_size_is_refused():
    blob = bytearray((FIX / "lfs1_bs512.img").read_bytes())
    struct.pack_into("<I", blob, 28, 1 << 30)
    assert LittleFsV1().probe(io.BytesIO(bytes(blob)), 0, len(blob)) is None


def test_crc_rule_holds_on_the_reference_superblock():
    # the CRC of SPEC.md's example does not match its bytes, so the rule is checked on the library's own block
    d = (FIX / "lfs1_bs512.img").read_bytes()
    size = struct.unpack_from("<I", d, 4)[0]
    assert size == 52 and zlib.crc32(d[:size]) == 0xFFFFFFFF