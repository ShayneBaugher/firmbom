"""APK / APEX signer certificates.

APK Signature Scheme v2/v3/v3.1 (Android 7+): an "APK Signing Block" sits right before the ZIP central
directory: {u64 size, pairs {u64 length, u32 id, value}, u64 size, "APK Sig Block 42"}. The v2 (0x7109871a),
v3 (0xf05368c0) and v3.1 (0x1b93ad61) values are length-prefixed sequences of signers; a signer starts with
its length-prefixed signed data, whose second field (after the digests) is the length-prefixed sequence of
length-prefixed DER certificates. The first certificate of the first signer is the signing certificate.
v1 (JAR) signing keeps a PKCS#7 bundle in META-INF/*.RSA|DSA|EC.

The AOSP sample keys in build/target/product/security (testkey, platform, shared, media, ...) all carry the
subject below; a device image whose apps are signed with them can be re-signed by anyone, since the private
keys are published.
"""

from __future__ import annotations

import hashlib
import struct
from typing import BinaryIO

MAGIC = b"APK Sig Block 42"
SCHEMES = {0x1B93AD61: "v3.1", 0xF05368C0: "v3", 0x7109871A: "v2"}
MAX_BLOCK = 16 << 20
AOSP_TEST_SUBJECT = {("C", "US"), ("ST", "California"), ("L", "Mountain View"), ("O", "Android"),
                     ("OU", "Android"), ("CN", "Android")}


def _lp(b: bytes, i: int) -> tuple[bytes, int]:
    n = struct.unpack_from("<I", b, i)[0]
    if i + 4 + n > len(b):
        raise ValueError("length prefix past the end")
    return b[i + 4:i + 4 + n], i + 4 + n


def _eocd_cd_offset(f: BinaryIO, size: int) -> int | None:
    tail_len = min(size, 0x10000 + 22)
    f.seek(size - tail_len)
    tail = f.read(tail_len)
    i = tail.rfind(b"PK\x05\x06")
    if i < 0 or i + 22 > len(tail):
        return None
    return struct.unpack_from("<I", tail, i + 16)[0]


def signing_block_cert(f: BinaryIO, size: int) -> tuple[str, bytes] | None:
    """(scheme, DER certificate) from the APK Signing Block, or None."""
    cd = _eocd_cd_offset(f, size)
    if cd is None or not 32 <= cd <= size:
        return None
    f.seek(cd - 24)
    foot = f.read(24)
    if foot[8:] != MAGIC:
        return None
    bsize = struct.unpack_from("<Q", foot, 0)[0]
    if not 24 < bsize <= MAX_BLOCK or cd - bsize - 8 < 0:
        return None
    f.seek(cd - bsize - 8)
    block = f.read(bsize + 8)
    if struct.unpack_from("<Q", block, 0)[0] != bsize:
        return None
    pairs: dict[int, bytes] = {}
    i = 8
    while i + 12 <= len(block) - 24:
        n, pid = struct.unpack_from("<QI", block, i)
        if n < 4 or i + 8 + n > len(block) - 24:
            break
        pairs[pid] = block[i + 12:i + 8 + n]
        i += 8 + n
    for pid, scheme in SCHEMES.items():
        if pid not in pairs:
            continue
        try:
            signers, _ = _lp(pairs[pid], 0)
            signer, _ = _lp(signers, 0)
            signed, _ = _lp(signer, 0)
            _digests, j = _lp(signed, 0)
            certs, _ = _lp(signed, j)
            cert, _ = _lp(certs, 0)
        except (ValueError, struct.error):
            continue
        if cert:
            return scheme, cert
    return None


def cert_facts(der: bytes) -> dict[str, str] | None:
    from cryptography import x509
    try:
        c = x509.load_der_x509_certificate(der)
    except ValueError:
        return None
    attrs = {(a.rfc4514_attribute_name, str(a.value)) for a in c.subject}
    from cryptography.x509.oid import NameOID
    subject = c.subject.rfc4514_string({NameOID.EMAIL_ADDRESS: "emailAddress"})  # not the bare OID
    out = {"subject": subject, "sha256": hashlib.sha256(der).hexdigest()}
    if AOSP_TEST_SUBJECT <= attrs:
        out["aosp_test_key"] = "true"
    return out


def pkcs7_first_cert(der: bytes) -> bytes | None:
    import warnings

    from cryptography.hazmat.primitives.serialization import Encoding, pkcs7
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            certs = pkcs7.load_der_pkcs7_certificates(der)
    except ValueError:
        return None
    return certs[0].public_bytes(Encoding.DER) if certs else None
