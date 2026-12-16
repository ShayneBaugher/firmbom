"""Vendor containers and compression wrappers of the engine round-3 lane, checked against what the unblob project's own
test inputs extract to (MIT licence; fixtures/eng3/unblob/README.md): every file unblob wrote must be among the blobs
firmbom stored, byte for byte (sha256)."""

from __future__ import annotations

import json
import struct
import zlib
from pathlib import Path

import pytest

from firmbom.extract.base import Limits
from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "eng3" / "unblob"
EXPECTED = json.loads((FIX / "expected.json").read_text(encoding="utf-8"))


def scan_path(tmp: Path, p: Path, limits: Limits | None = None):
    ex = Extractor(tmp / "work", limits, isolate=False)
    return ex.scan(p)


def scan_bytes(tmp: Path, data: bytes, name: str = "in.bin"):
    src = tmp / "src"
    src.mkdir(parents=True, exist_ok=True)
    p = src / name
    p.write_bytes(data)
    return scan_path(tmp, p)


def hashes(tree) -> set[str]:
    return {n.sha256 for n in tree.nodes if n.sha256}


def formats(tree) -> set[str]:
    return {n.fmt for n in tree.nodes if n.fmt}


# input file -> format name the engine must give some node
OPENED = {
    "trx_v1.trx": "trx", "trx_v2.trx": "trx", "hdr1.bin": "xiaomi-hdr", "hdr2.bin": "xiaomi-hdr",
    "sample.bdl": "hp-bdl", "sample.ipkg": "hp-ipkg", "instar.pkg": "instar-hd", "lorem.qca_lzma": "qca-lzma",
}


@pytest.mark.parametrize("name", sorted(OPENED))
def test_vendor_container_matches_unblob_output(tmp_path, name):
    tree = scan_path(tmp_path, FIX / name)
    assert OPENED[name] in formats(tree), formats(tree)
    got = hashes(tree)
    want = EXPECTED[name]
    assert want, name
    missing = [rel for rel, sha in want.items() if sha not in got]
    assert not missing, missing


# ------------------------------------------------------------------------------------------------ hostile
def _flip(data: bytes, at: int) -> bytes:
    b = bytearray(data)
    b[at] ^= 0xFF
    return bytes(b)


@pytest.mark.parametrize("name,fmt", [("trx_v1.trx", "trx"), ("hdr1.bin", "xiaomi-hdr"), ("hdr2.bin", "xiaomi-hdr")])
def test_checksum_damage_is_not_opened(tmp_path, name, fmt):
    data = (FIX / name).read_bytes()
    tree = scan_bytes(tmp_path, _flip(data, len(data) // 2))
    assert fmt not in formats(tree)


def test_trx_both_crc_conventions(tmp_path):
    body = struct.pack("<HH3I", 0, 1, 28, 0, 0) + b"kernel part " * 20
    ln = 12 + len(body)
    plain = zlib.crc32(body)
    for conv, crc in (("plain", plain), ("inverted", plain ^ 0xFFFFFFFF)):
        data = b"HDR0" + struct.pack("<II", ln, crc) + body
        tree = scan_bytes(tmp_path / conv, data)
        assert "trx" in formats(tree)
        node = tree.nodes[0]
        assert node.meta["format_info"]["trx"]["crc"] == conv
    tree = scan_bytes(tmp_path / "bad", b"HDR0" + struct.pack("<II", ln, plain ^ 1) + body)
    assert "trx" not in formats(tree)


def test_truncated_and_absurd_headers_are_not_opened(tmp_path):
    cases = [
        (FIX / "trx_v2.trx", [100, 20, 3]),
        (FIX / "hdr1.bin", [900, 40]),
        (FIX / "sample.bdl", [2000, 500, 100]),
        (FIX / "sample.ipkg", [1000, 200]),
        (FIX / "instar.pkg", [120, 60]),
        (FIX / "lorem.qca_lzma", [2000, 140]),
    ]
    for p, cuts in cases:
        data = p.read_bytes()
        for cut in cuts:
            tree = scan_bytes(tmp_path / f"{p.name}-{cut}", data[:cut])
            assert not (formats(tree) & {"hp-bdl", "hp-ipkg", "instar-hd", "xiaomi-hdr", "trx", "qca-lzma"}), (p.name, cut)


def test_hp_bdl_entry_past_the_file_is_rejected(tmp_path):
    data = bytearray((FIX / "sample.bdl").read_bytes())
    toc = struct.unpack_from("<I", data, 8)[0]
    struct.pack_into("<Q", data, toc + 8, 1 << 40)  # first entry's size
    tree = scan_bytes(tmp_path, bytes(data))
    assert "hp-bdl" not in formats(tree)


def test_hp_ipkg_wrong_crc_is_reported(tmp_path):
    data = bytearray((FIX / "sample.ipkg").read_bytes())
    toc = struct.unpack_from("<I", data, 8)[0]
    off = struct.unpack_from("<Q", data, toc + 256)[0]
    data[off] ^= 0xFF
    tree = scan_bytes(tmp_path, bytes(data))
    root = tree.nodes[0]
    assert root.fmt == "hp-ipkg"
    assert any("CRC-32" in w for w in root.meta.get("warnings", []))


def test_qca_lzma_wrong_size_is_not_opened(tmp_path):
    data = bytearray((FIX / "lorem.qca_lzma").read_bytes())
    # header of the stream is at 0x84; the stated decompressed size is the last u32 of it
    at = data.find(bytes.fromhex("0300020000100000"))
    struct.pack_into("<I", data, at + 12, struct.unpack_from("<I", data, at + 12)[0] + 1)
    tree = scan_bytes(tmp_path, bytes(data))
    assert not any(n.sha256 in EXPECTED["lorem.qca_lzma"].values() for n in tree.nodes if n.fmt == "text")


def test_noise_never_matches_the_vendor_handlers():
    import io
    import random

    from firmbom.extract.registry import by_name
    rnd = random.Random(11)
    names = ["trx-crc", "xiaomi-hdr", "hp-bdl", "hp-ipkg", "instar-hd", "qca-lzma"]
    magics = [b"HDR0", b"HDR1", b"HDR2", b"ibdl\x01\x00\x01\x00", b"ipkg\x01\x00\x03\x00", b"PK\x03\x07",
              bytes.fromhex("0300020000100000")]
    for n in range(200):
        blob = bytes(rnd.randrange(256) for _ in range(rnd.choice([40, 200, 3000])))
        blob = rnd.choice(magics) + blob
        for name in names:
            assert by_name(name).probe(io.BytesIO(blob), 0, len(blob)) is None, (name, n)
