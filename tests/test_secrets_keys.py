"""Private key containers besides PEM (firmbom.analyze.keyformats) as read by crypto_material.scan_blob.

Keys are generated here with the cryptography package; the names and identities are invented (Acme).
"""

import base64
import datetime
import struct

import pytest

cryptography = pytest.importorskip("cryptography")
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: E402
from cryptography.hazmat.primitives.serialization import pkcs12  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from firmbom.analyze.detectors import crypto_material as cm  # noqa: E402
from firmbom.analyze.keyformats import whole_file_keys  # noqa: E402


@pytest.fixture(scope="module")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _write(tmp_path, name, data: bytes):
    p = tmp_path / name
    p.write_bytes(data)
    return p


def _keys(tmp_path, name, data: bytes):
    _, keys = cm.scan_blob(_write(tmp_path, name, data), name)
    return keys


def test_der_pkcs1_and_pkcs8_keys(tmp_path, rsa_key):
    pkcs1 = rsa_key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.TraditionalOpenSSL,
                                  serialization.NoEncryption())
    pkcs8 = rsa_key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption())
    for name, data in (("acme-rsa.der", pkcs1), ("acme-rsa-pk8.key", pkcs8)):
        (k,) = _keys(tmp_path, name, data)
        assert k["format"] == "DER" and k["key_alg"] == "RSA" and k["key_size"] == 2048
        assert k["encrypted"] is False and len(k["public_fingerprint"]) == 64


def test_der_sec1_ec_key(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    sec1 = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.TraditionalOpenSSL,
                             serialization.NoEncryption())
    (k,) = _keys(tmp_path, "acme-ec.bin", sec1)
    assert k["format"] == "DER" and k["key_alg"] == "EC-secp256r1" and k["key_size"] == 256


def test_encrypted_der_pkcs8_is_marked_encrypted(tmp_path, rsa_key):
    enc = rsa_key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                serialization.BestAvailableEncryption(b"acme-passphrase"))
    (k,) = _keys(tmp_path, "acme-enc.der", enc)
    assert k["encrypted"] is True and k["key_alg"] == "encrypted"


def test_der_public_key_is_not_a_private_key(tmp_path, rsa_key):
    pub = rsa_key.public_key().public_bytes(serialization.Encoding.DER,
                                            serialization.PublicFormat.SubjectPublicKeyInfo)
    assert _keys(tmp_path, "acme-pub.der", pub) == []


def _self_signed(key):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "acme.example.test")])
    now = datetime.datetime(2024, 1, 1, tzinfo=datetime.timezone.utc)
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=365))
            .sign(key, hashes.SHA256()))


def test_pkcs12_with_key_and_passwordless(tmp_path, rsa_key):
    cert = _self_signed(rsa_key)
    data = pkcs12.serialize_key_and_certificates(b"acme", rsa_key, cert, None, serialization.NoEncryption())
    (k,) = _keys(tmp_path, "acme.p12", data)
    assert k["format"] == "PKCS#12" and k["key_alg"] == "RSA" and k["key_size"] == 2048


def test_pkcs12_with_password_is_an_encrypted_container(tmp_path, rsa_key):
    cert = _self_signed(rsa_key)
    data = pkcs12.serialize_key_and_certificates(b"acme", rsa_key, cert, None,
                                                 serialization.BestAvailableEncryption(b"acme-pfx-pass"))
    (k,) = _keys(tmp_path, "acme.pfx", data)
    assert k["format"] == "PKCS#12" and k["encrypted"] is True


def test_pkcs12_certificate_only_is_not_a_key(tmp_path, rsa_key):
    cert = _self_signed(rsa_key)
    data = pkcs12.serialize_key_and_certificates(b"acme", None, cert, None, serialization.NoEncryption())
    assert _keys(tmp_path, "acme-trust.p12", data) == []


def _utf(s: bytes) -> bytes:
    return struct.pack(">H", len(s)) + s


def _blob(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def _jks(entries: list[bytes]) -> bytes:
    return struct.pack(">III", 0xFEEDFEED, 2, len(entries)) + b"".join(entries) + b"\x00" * 20


def test_jks_private_key_entry(tmp_path):
    enc = b"\x30\x82" + b"\x11" * 60  # stands for the protected PKCS#8 blob; contents are not parsed
    entry = struct.pack(">I", 1) + _utf(b"acme-tls") + struct.pack(">Q", 0) + _blob(enc) + struct.pack(">I", 0)
    (k,) = _keys(tmp_path, "acme.jks", _jks([entry]))
    assert k["format"] == "JKS" and k["label"] == "JKS KEYSTORE" and "1 private key entry" in k["key_alg"]


def test_jks_trusted_certificates_only_is_not_a_key(tmp_path):
    cert = b"\x30\x82" + b"\x22" * 40
    entry = struct.pack(">I", 2) + _utf(b"acme-ca") + struct.pack(">Q", 0) + _utf(b"X.509") + _blob(cert)
    assert _keys(tmp_path, "acme-trust.jks", _jks([entry])) == []


def test_jceks_private_key_entry(tmp_path):
    enc = b"\x55" * 48
    entry = struct.pack(">I", 1) + _utf(b"acme") + struct.pack(">Q", 0) + _blob(enc) + struct.pack(">I", 0)
    data = struct.pack(">III", 0xCECECECE, 2, 1) + entry + b"\x00" * 20
    (k,) = _keys(tmp_path, "acme.jceks", data)
    assert k["format"] == "JCEKS"


def test_dropbear_host_key(tmp_path):
    fields = [b"\x80" + b"\x01" * 255, b"\x01\x00\x01", b"\x7f" + b"\x02" * 127, b"\x40" + b"\x03" * 63,
              b"\x41" + b"\x04" * 63]
    data = struct.pack(">I", 1) + b"".join(_blob(f) for f in fields)
    (k,) = _keys(tmp_path, "acme_host_key", data)
    assert k["format"] == "dropbear" and k["key_alg"] == "RSA" and k["key_size"] == 2048


def test_putty_ppk_private_key(tmp_path):
    text = (b"PuTTY-User-Key-File-2: ssh-ed25519\r\nEncryption: none\r\nComment: acme\r\nPublic-Lines: 2\r\n"
            b"AAAAC3NzaC1lZDI1NTE5AAAAIAcmV\r\nPrivate-Lines: 1\r\nAAAAIGz0bWl\r\nPrivate-MAC: 00\r\n")
    (k,) = _keys(tmp_path, "acme.ppk", text)
    assert k["format"] == "PuTTY" and k["key_alg"] == "ssh-ed25519" and k["encrypted"] is False


def test_putty_public_only_is_not_a_key(tmp_path):
    text = b"PuTTY-User-Key-File-2: ssh-rsa\r\nEncryption: none\r\nPublic-Lines: 1\r\nAAAA\r\nPrivate-Lines: 0\r\n"
    assert _keys(tmp_path, "acme-pub.ppk", text) == []


def _mpi(b: bytes) -> bytes:
    bits = int.from_bytes(b, "big").bit_length()
    return struct.pack(">H", bits) + b


def _packet(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 192:
        return bytes([0xC0 | tag, n]) + body
    n -= 192
    return bytes([0xC0 | tag, (n >> 8) + 192, n & 0xFF]) + body


def _pgp_rsa_secret(usage: int) -> bytes:
    n = b"\x80" + b"\x01" * 255
    body = (bytes([4]) + struct.pack(">I", 1700000000) + bytes([1]) + _mpi(n) + _mpi(b"\x01\x00\x01")
            + bytes([usage]) + _mpi(b"\x12\x34") + _mpi(b"\x56\x78") + _mpi(b"\x9a") + _mpi(b"\xbc") + b"\x00\x00")
    return body


def test_pgp_binary_secret_key(tmp_path):
    (k,) = _keys(tmp_path, "acme-signing.gpg", _packet(5, _pgp_rsa_secret(0)))
    assert k["format"] == "OpenPGP" and k["key_alg"] == "RSA" and k["key_size"] == 2048 and k["encrypted"] is False


def test_pgp_protected_secret_key_is_encrypted(tmp_path):
    (k,) = _keys(tmp_path, "acme-protected.gpg", _packet(5, _pgp_rsa_secret(254)))
    assert k["encrypted"] is True


def test_pgp_public_key_packet_is_not_a_key(tmp_path):
    assert _keys(tmp_path, "acme-public.gpg", _packet(6, _pgp_rsa_secret(0))) == []


def test_pgp_armoured_secret_key(tmp_path):
    raw = _packet(5, _pgp_rsa_secret(0))
    b64 = base64.b64encode(raw).decode()
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    text = ("-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: AcmeTool 1.0\n\n" + "\n".join(lines)
            + "\n=abcd\n-----END PGP PRIVATE KEY BLOCK-----\n")
    (k,) = _keys(tmp_path, "acme-armored.asc", text.encode())
    assert k["format"] == "OpenPGP armored" and k["key_alg"] == "RSA"


def test_whole_file_keys_ignores_random_bytes():
    assert whole_file_keys(bytes(range(256)) * 4, "x.bin") == []
    assert whole_file_keys(b"", "empty") == []


def test_key_reports_carry_no_key_material(tmp_path, rsa_key):
    der = rsa_key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    (k,) = _keys(tmp_path, "acme-leak.der", der)
    text = repr(k)
    assert "\x30\x82" not in text
    priv = rsa_key.private_numbers().d
    assert str(priv)[:12] not in text
    assert all(len(str(v)) < 64 for kk, v in k.items() if isinstance(v, str) and kk != "public_fingerprint")
