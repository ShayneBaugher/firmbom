"""Formats whose magic was altered (salvage item 5): found by structure, validated by their own handler, and the
copy opened carries the standard magic back while the input file is untouched."""

from __future__ import annotations

import random
import struct
import zlib
from pathlib import Path

from firmbom.extract.engine import Extractor

FIXTURES = Path(__file__).parent / "fixtures"
SQ = (FIXTURES / "salvage" / "squashfs_small.img").read_bytes()
CRAMFS = (FIXTURES / "fs_a" / "cramfs.cramfs").read_bytes()
JFFS2 = (FIXTURES / "fs_b" / "jffs2_le.img").read_bytes()
UBI = (FIXTURES / "fs_b" / "ubi.img").read_bytes()
PEB = 1 << 16


def _scan(tmp_path: Path, data: bytes, name: str = "fw.bin"):
    img = tmp_path / name
    img.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(img)


def _hashes(tree) -> set[str]:
    return {n.sha256 for n in tree.nodes if n.sha256 and n.kind == "file"}


def _salvage(tree) -> dict:
    return next(n.meta["salvage"] for n in tree.nodes if n.meta.get("salvage", {}).get("method") == "altered_magic")


def _fresh(tmp_path: Path, name: str) -> Path:
    d = tmp_path / name
    d.mkdir()
    return d


def _uimage(payload: bytes, magic: bytes = b"\x27\x05\x19\x56", crc_with_magic: bool = True) -> bytes:
    hdr = bytearray(magic + bytes(4) + struct.pack(">IIII", 0x5F0000, len(payload), 0x80008000, 0x80008000))
    hdr += struct.pack(">I", zlib.crc32(payload)) + bytes([5, 2, 2, 0]) + b"acme-skate".ljust(32, b"\x00")
    hdr[4:8] = struct.pack(">I", zlib.crc32(bytes(hdr)))
    return bytes(hdr) + payload


def test_squashfs_with_one_byte_of_the_magic_changed(tmp_path: Path):
    want = _hashes(_scan(_fresh(tmp_path, "a"), SQ))
    assert len(want) > 1
    for k, bad in enumerate((b"Hsqs", b"shsq"[:0] + b"qqqq", b"\x00\x00\x00\x00")):
        data = bad + SQ[4:]
        d = _fresh(tmp_path, f"b{k}")
        tree = _scan(d, data)
        assert want <= _hashes(tree), bad
        info = _salvage(tree)["magic_patched"]
        assert info["format"] == "squashfs" and info["now"] == b"hsqs".hex() and info["was"] == bad.hex()
        assert (d / "fw.bin").read_bytes() == data  # the input is not altered


def test_squashfs_behind_a_header_with_an_altered_magic(tmp_path: Path):
    want = _hashes(_scan(_fresh(tmp_path, "a"), SQ))
    data = random.Random(4).randbytes(300) + b"ZZZZ" + SQ[4:]
    tree = _scan(_fresh(tmp_path, "b"), data)
    assert want <= _hashes(tree)
    assert _salvage(tree)["header_bytes"] == 300


def test_cramfs_with_an_altered_magic(tmp_path: Path):
    want = _hashes(_scan(_fresh(tmp_path, "a"), CRAMFS))
    tree = _scan(_fresh(tmp_path, "b"), b"\x00\x00\x00\x00" + CRAMFS[4:])
    assert want <= _hashes(tree)
    assert _salvage(tree)["magic_patched"]["format"] == "cramfs"


def test_jffs2_with_the_magic_overwritten_in_every_node(tmp_path: Path):
    want = _hashes(_scan(_fresh(tmp_path, "a"), JFFS2))
    data = bytearray(JFFS2)
    pos = 0
    n = 0
    while pos + 12 <= len(data) and data[pos:pos + 2] == b"\x85\x19":
        totlen = struct.unpack_from("<I", data, pos + 4)[0]
        data[pos:pos + 2] = b"\xaa\xaa"
        pos += (totlen + 3) & ~3
        n += 1
    assert n >= 4
    tree = _scan(_fresh(tmp_path, "b"), bytes(data))
    assert want <= _hashes(tree)
    assert _salvage(tree)["magic_patched"]["format"] == "jffs2"


def test_ubi_with_altered_magics(tmp_path: Path):
    want = _hashes(_scan(_fresh(tmp_path, "a"), UBI))
    data = bytearray(UBI)
    data[:4] = b"uBI#"  # only the first erase block's magic
    tree = _scan(_fresh(tmp_path, "b"), bytes(data))
    assert want <= _hashes(tree)
    assert _salvage(tree)["magic_patched"]["format"] == "ubi"


def test_uimage_with_an_altered_magic(tmp_path: Path):
    payload = b"acme kernel payload " * 40
    plain = _scan(_fresh(tmp_path, "a"), _uimage(payload))
    want = _hashes(plain)
    bad = bytearray(_uimage(payload))
    bad[0:4] = b"ACME"  # the CRC is the one of the original header: only the magic was overwritten
    tree = _scan(_fresh(tmp_path, "b"), bytes(bad))
    assert want <= _hashes(tree)


def test_random_and_compressed_data_find_nothing(tmp_path: Path):
    rng = random.Random(11)
    for k in range(12):
        d = _fresh(tmp_path, f"r{k}")
        data = rng.randbytes(200_000) if k % 2 else zlib.compress(rng.randbytes(60_000) * 2, 6) + rng.randbytes(90_000)
        tree = _scan(d, data)
        assert not any(n.meta.get("salvage", {}).get("method") == "altered_magic" for n in tree.nodes), k


def test_ordinary_files_are_not_patched(tmp_path: Path):
    tree = _scan(tmp_path, SQ)
    assert not any(n.meta.get("salvage", {}).get("method") == "altered_magic" for n in tree.nodes)
