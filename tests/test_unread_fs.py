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


def test_udf_only_reported(tmp_path):
    img = bytearray(40 * 2048)
    for i, tag in enumerate((b"BEA01", b"NSR03", b"TEA01")):
        img[0x8000 + i * 2048:0x8000 + i * 2048 + 6] = b"\0" + tag
    tree, nodes = _scan(tmp_path, bytes(img), "u.iso")
    assert nodes["udf-volume"].kind == "other"


def _encrcdsa_v2(total: int = 4096) -> bytes:
    """A version-2 encrypted image header (big-endian): magic, version 2, IV size 16, five words, UUID, block size
    4096, data size, data offset."""
    import struct
    head = (b"encrcdsa" + struct.pack(">II5I", 2, 16, 0, 0, 0, 0, 0) + bytes(range(16))
            + struct.pack(">IQQ", 4096, total - 1024, 1024))
    return head + bytes(total - len(head))


def test_encrypted_dmg_reported(tmp_path):
    tree, nodes = _scan(tmp_path, _encrcdsa_v2(), "e.dmg")
    assert nodes["encrypted.dmg"].kind == "other"


def test_encrypted_dmg_magic_without_a_plausible_header_is_not_one(tmp_path):
    """The magic alone is not an encrypted image: zeros behind it (no version), or a Zephyr image whose vector table a
    solved XOR key turned into "encrcdsa" (version, IV size and block size are then noise)."""
    import struct
    for i, blob in enumerate((b"encrcdsa" + bytes(2000),
                              b"encrcdsa" + struct.pack(">II", 0x0D7E3D00, 0xBD060000) + bytes(2000))):
        tree, nodes = _scan(tmp_path / str(i), blob, "e.bin")
        assert "encrypted.dmg" not in nodes, i
    # a version-1 image keeps its "cdsaencr" signature at the end, so one at the start is not a v1 image
    tree, nodes = _scan(tmp_path / "v1", b"cdsaencr" + bytes(2000), "e.bin")
    assert "encrypted.dmg" not in nodes
