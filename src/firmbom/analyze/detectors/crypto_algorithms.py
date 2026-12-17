"""Cryptographic algorithms compiled into binaries, found by their constant tables (CBOM).

Implementations carry fixed tables: the AES S-box and T-tables, SHA-2 round constants, MD5's sine table,
Keccak round constants, the DES S/SP-boxes, Blowfish's pi-derived P-array, ChaCha/Salsa's
"expand 32-byte k", elliptic-curve domain parameters, the NTT twiddle factors of ML-KEM/ML-DSA. Each
table is searched in both byte orders (and, for curve parameters, as big-endian bytes and reversed
little-endian limbs). One ``cryptographic-asset`` (CycloneDX assetType algorithm) is reported per
algorithm, listing the files that contain it; MD5, SHA-1, DES and Blowfish are flagged as weak.
Constants held as instruction immediates rather than tables are not found.
"""

from __future__ import annotations

import json
import mmap
import struct

from ...model import Candidate, Evidence
from ._util import item

MAX_FILE = 64 << 20
MAX_FILES_LISTED = 500
SCAN_FORMATS = {"elf", "pe", "mz", "macho", "coff", "data", None}


def _words(fmt: str, *vals: int) -> list[bytes]:
    """Both byte orders of a table of fixed-size words."""
    return [struct.pack("<" + fmt * len(vals), *vals), struct.pack(">" + fmt * len(vals), *vals)]


def _number(hexstr: str) -> list[bytes]:
    b = bytes.fromhex(hexstr)
    return [b, b[::-1]]


# name -> (patterns, primitive, oid, extra algorithmProperties, weakness)
ALGORITHMS: dict[str, tuple[list[bytes], str, str | None, dict, str | None]] = {
    "AES": ([bytes.fromhex("637c777bf26b6fc53001672bfed7ab76"), bytes.fromhex("52096ad53036a538bf40a39e81f3d7fb"),
             *_words("I", 0xC66363A5, 0xF87C7C84, 0xEE777799, 0xF67B7B8D),
             *_words("I", 0xA56363C6, 0x847C7CF8, 0x997777EE, 0x8D7B7BF6)],
            "block-cipher", "2.16.840.1.101.3.4.1", {}, None),
    "SHA-256": (_words("I", 0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5),
                "hash", "2.16.840.1.101.3.4.2.1", {}, None),
    "SHA-512": (_words("Q", 0x428A2F98D728AE22, 0x7137449123EF65CD), "hash", "2.16.840.1.101.3.4.2.3", {}, None),
    "SHA-1": (_words("I", 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0),
              "hash", "1.3.14.3.2.26", {}, "SHA-1 is collision-broken"),
    "MD5": (_words("I", 0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE),
            "hash", "1.2.840.113549.2.5", {}, "MD5 is collision-broken"),
    "Keccak/SHA-3": (_words("Q", 0x1, 0x8082, 0x800000000000808A, 0x8000000080008000), "hash", None, {}, None),
    "ChaCha20/Salsa20": ([b"expand 32-byte k"], "stream-cipher", None, {}, None),
    "DES": ([bytes.fromhex("0e040d01020f0b08030a060c05090007"),
             *_words("I", 0x01010400, 0x00000000, 0x00010000, 0x01010404),
             *_words("I", 0x02080800, 0x00080000, 0x02000002, 0x02080802)],
            "block-cipher", "1.3.14.3.2.7", {}, "DES/3DES: 56-bit keys and 64-bit blocks"),
    "Blowfish": (_words("I", 0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344, 0xA4093822, 0x299F31D0),
                 "block-cipher", None, {}, "Blowfish: 64-bit block"),
    "SM4": ([bytes.fromhex("d690e9fecce13db716b614c228fb2c05")], "block-cipher", "1.2.156.10197.1.104", {}, None),
    "ECC P-256": (_number("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b")
                  + _number("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"),
                  "other", "1.2.840.10045.3.1.7", {"curve": "secp256r1"}, None),
    "ECC P-384": (_number("b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef")
                  + _number("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"),
                  "other", "1.3.132.0.34", {"curve": "secp384r1"}, None),
    "ECC secp256k1": (_number("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
                      "other", "1.3.132.0.10", {"curve": "secp256k1"}, None),
    "Ed25519": (_number("52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3"),
                "signature", "1.3.101.112", {"curve": "Ed25519"}, None),
    "ML-KEM (Kyber)": ([struct.pack("<8h", 2285, 2571, 2970, 1812, 1493, 1422, 287, 202),
                        struct.pack("<8h", -1044, -758, -359, -1517, 1493, 1422, 287, 202)],
                       "kem", None, {"nistQuantumSecurityLevel": 1}, None),
    "ML-DSA (Dilithium)": ([struct.pack("<8i", 0, 25847, -2608894, -518909, 237124, -777960, -876248, 466468)],
                           "signature", None, {}, None),
}


def find_algorithms(buf) -> dict[str, int]:
    """algorithm -> offset of the first matching table."""
    out: dict[str, int] = {}
    for name, (pats, *_rest) in ALGORITHMS.items():
        best = -1
        for p in pats:
            i = buf.find(p)
            if i >= 0 and (best < 0 or i < best):
                best = i
        if best >= 0:
            out[name] = best
    return out


def detect_crypto_algorithms(view, facts) -> list[Candidate]:
    found: dict[str, list[tuple[str, int]]] = {}
    for _sha, nodes in sorted(view.unique_leaf_files().items()):
        with item(facts, nodes[0].path):
            n = nodes[0]
            size = n.size or 0
            if n.fmt not in SCAN_FORMATS or not 64 <= size <= MAX_FILE:
                continue
            if n.fmt in (None, "data") and (size < 4096 or n.root is not None):
                continue  # data files: only raw firmware blobs, not every asset inside a filesystem
            try:
                with open(view.blob_path(n), "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                    hits = find_algorithms(mm)
            except (OSError, ValueError):
                continue
            for alg, off in hits.items():
                for node in nodes:
                    found.setdefault(alg, []).append((node.path, off))
    out: list[Candidate] = []
    for alg in sorted(found):
        pats, primitive, oid, extra, weak = ALGORITHMS[alg]
        locs = sorted(found[alg])
        crypto = {"assetType": "algorithm", "algorithmProperties": {"primitive": primitive, **extra}}
        if oid:
            crypto["oid"] = oid
        props = {"firmbom:crypto_properties": json.dumps(crypto, sort_keys=True),
                 "firmbom:crypto_detection": "constant tables", "firmbom:crypto_files": str(len(locs))}
        if weak:
            props["firmbom:crypto_weakness"] = weak
        p0, o0 = locs[0]
        out.append(Candidate(
            name=alg, version=None, type="cryptographic-asset", origin="unknown",
            files=[p for p, _ in locs[:MAX_FILES_LISTED]], group_key=f"crypto-alg:{alg}", owns_files=False,
            properties=props, description=f"{alg} implementation compiled into the image",
            evidence=[Evidence("crypto:constants", f"{alg} constant table", f"{p0}#0x{o0:x}",
                               f"{len(locs)} file(s)", 0.85)]))
    return out


DETECTORS = [detect_crypto_algorithms]
