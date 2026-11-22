"""Cryptographic algorithm constant tables -> CycloneDX algorithm assets."""

from __future__ import annotations

import json
import struct
from pathlib import Path

from firmbom.analyze.detectors.crypto_algorithms import find_algorithms
from firmbom.scan import scan

from test_build_paths import _elf, _tar

AES_SBOX = bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")
MD5_LE = struct.pack("<4I", 0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE)
P256_B_LE = bytes.fromhex("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b")[::-1]


def test_find_algorithms():
    blob = b"\0" * 100 + AES_SBOX + b"\x11" * 50 + MD5_LE + P256_B_LE + b"expand 32-byte k"
    assert sorted(find_algorithms(blob)) == ["AES", "ChaCha20/Salsa20", "ECC P-256", "MD5"]
    assert find_algorithms(b"\0" * 4096 + bytes(range(256))) == {}


def test_algorithm_assets(tmp_path: Path):
    img = tmp_path / "fs.tar"
    lib = _elf(b"\0" * 64 + AES_SBOX + MD5_LE + b"\0" * 64)
    _tar(img, {"/usr/lib/libcrypto-ish.so": lib, "/usr/share/data.bin": AES_SBOX * 400})
    comps = {c.name: c for c in scan(img, tmp_path / "w", isolate=False).components if c.type == "cryptographic-asset"}
    assert set(comps) >= {"AES", "MD5"}
    aes = comps["AES"]
    assert len(aes.files) == 1 and aes.files[0].endswith("/usr/lib/libcrypto-ish.so")  # data files are not scanned
    props = json.loads(aes.properties["firmbom:crypto_properties"])
    assert props["assetType"] == "algorithm" and props["algorithmProperties"]["primitive"] == "block-cipher"
    assert comps["MD5"].properties["firmbom:crypto_weakness"] == "MD5 is collision-broken"
