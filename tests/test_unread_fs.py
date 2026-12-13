"""APFS, UDF-only and encrypted DMG are recognised and reported, not silently dropped."""

import gzip
from pathlib import Path

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "disks"


def _scan(tmp_path, blob, name):
    tmp_path.mkdir(parents=True, exist_ok=True)
    p = tmp_path / name
    p.write_bytes(blob)
    tree = Extractor(tmp_path / "w").scan(p)
    return tree, {n.path.split(name + "/", 1)[1]: n for n in tree.nodes if name + "/" in n.path}


def test_apfs_reported(tmp_path):
    tree, nodes = _scan(tmp_path, gzip.decompress((FIX / "apfs.raw.gz").read_bytes()), "apfs.raw")
    assert nodes["apfs-container"].kind == "other"
    assert tree.nodes[0].fmt == "apfs-unread"


def test_udf_only_reported(tmp_path):
    img = bytearray(40 * 2048)
    for i, tag in enumerate((b"BEA01", b"NSR03", b"TEA01")):
        img[0x8000 + i * 2048:0x8000 + i * 2048 + 6] = b"\0" + tag
    tree, nodes = _scan(tmp_path, bytes(img), "u.iso")
    assert nodes["udf-volume"].kind == "other"


def test_encrypted_dmg_reported(tmp_path):
    tree, nodes = _scan(tmp_path, b"encrcdsa" + bytes(2000), "e.dmg")
    assert nodes["encrypted.dmg"].kind == "other"
