"""Authenticode signer of PE files: the code-signing end-entity certificate, not the CA or timestamp authority."""

from __future__ import annotations

import datetime
import struct
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, pkcs7
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from firmbom.analyze.pe import authenticode_signer, pe_facts
from firmbom.scan import scan

from test_build_paths import _tar

T0 = datetime.datetime(2024, 1, 1, tzinfo=datetime.timezone.utc)


def _name(cn: str, org: str | None = None) -> x509.Name:
    attrs = [x509.NameAttribute(NameOID.COMMON_NAME, cn)]
    if org:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, org))
    return x509.Name(attrs)


def _cert(subject, issuer, key, signer_key, eku=None, ca=False, serial=1):
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
         .serial_number(serial).not_valid_before(T0).not_valid_after(T0 + datetime.timedelta(days=3650))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if eku:
        b = b.add_extension(x509.ExtendedKeyUsage(eku), critical=False)
    return b.sign(signer_key, hashes.SHA256())


def _table() -> bytes:
    ca_key, leaf_key, tsa_key = (ec.generate_private_key(ec.SECP256R1()) for _ in range(3))
    ca = _cert(_name("Acme Root CA", "Acme Trust"), _name("Acme Root CA", "Acme Trust"), ca_key, ca_key, ca=True)
    tsa = _cert(_name("Acme Timestamping", "Acme Trust"), ca.subject, tsa_key, ca_key,
                [ExtendedKeyUsageOID.TIME_STAMPING], serial=2)
    leaf = _cert(_name("Widget Works Release", "Widget Works GmbH"), ca.subject, leaf_key, ca_key,
                 [ExtendedKeyUsageOID.CODE_SIGNING], serial=0x1234)
    der = (pkcs7.PKCS7SignatureBuilder().set_data(b"digest").add_signer(leaf, leaf_key, hashes.SHA256())
           .add_certificate(tsa).add_certificate(ca)
           .sign(Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature]))
    body = struct.pack("<IHH", 8 + len(der), 0x200, 2) + der
    return body + b"\0" * (-len(body) % 8)


def _signed_pe(table: bytes) -> bytes:
    raw = 0x200
    pe = bytearray(raw)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x40)
    pe[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", pe, 0x44, 0x14C, 1, 0, 0, 0, 224, 0x0102)
    opt = 0x58
    struct.pack_into("<H", pe, opt, 0x10B)
    struct.pack_into("<I", pe, opt + 92, 16)
    section = b"\xc3" + b"\0" * 0x1FF
    struct.pack_into("<II", pe, opt + 96 + 8 * 4, raw + len(section), len(table))  # file offset, size
    sec = opt + 224
    pe[sec:sec + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", pe, sec + 8, len(section), 0x1000, len(section), raw)
    return bytes(pe) + section + table


def test_signer_is_code_signing_leaf(tmp_path: Path):
    t = _table()
    s = authenticode_signer(t)
    assert s == {"subject_cn": "Widget Works Release", "subject_o": "Widget Works GmbH",
                 "issuer_cn": "Acme Root CA", "serial": "1234"}
    p = tmp_path / "w.exe"
    p.write_bytes(_signed_pe(t))
    assert pe_facts(p)["signer"]["subject_o"] == "Widget Works GmbH"
    assert authenticode_signer(struct.pack("<IHH", 16, 0x200, 1) + bytes(8)) is None  # X.509 type: not PKCS#7


def test_unattributed_group_supplier_from_signer(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/Program Files/WidgetSuite/widget.exe": _signed_pe(_table())})
    r = scan(img, tmp_path / "w", isolate=False)
    c = next(c for c in r.components if any(f.endswith("widget.exe") for f in c.files))
    assert c.supplier == "Widget Works GmbH" and c.properties["firmbom:code_signers"] == "Widget Works GmbH"
