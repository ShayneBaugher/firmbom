"""APK signer certificates (APK Signature Scheme v2 block) and AOSP sample-key detection."""

from __future__ import annotations

import datetime
import io
import struct
import zipfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

from firmbom.analyze.apk_signing import cert_facts, signing_block_cert

AOSP = [("C", "US"), ("ST", "California"), ("L", "Mountain View"), ("O", "Android"), ("OU", "Android"),
        ("CN", "Android")]
OIDS = {"C": NameOID.COUNTRY_NAME, "ST": NameOID.STATE_OR_PROVINCE_NAME, "L": NameOID.LOCALITY_NAME,
        "O": NameOID.ORGANIZATION_NAME, "OU": NameOID.ORGANIZATIONAL_UNIT_NAME, "CN": NameOID.COMMON_NAME, "E": NameOID.EMAIL_ADDRESS}


def _cert(subject) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(OIDS[k], v) for k, v in subject])
    t0 = datetime.datetime(2024, 1, 1, tzinfo=datetime.timezone.utc)
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(t0).not_valid_after(t0 + datetime.timedelta(days=9000))
            .sign(key, hashes.SHA256()).public_bytes(Encoding.DER))


def _lp(b: bytes) -> bytes:
    return struct.pack("<I", len(b)) + b


def signed_apk(cert: bytes, scheme_id: int = 0x7109871A, manifest: bytes = b"\x03\x00\x08\x00") -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as z:
        z.writestr("AndroidManifest.xml", manifest)
        z.writestr("classes.dex", b"dex\n035\x00")
    data = raw.getvalue()
    eocd = data.rfind(b"PK\x05\x06")
    cd = struct.unpack_from("<I", data, eocd + 16)[0]
    signed_data = _lp(b"") + _lp(_lp(cert)) + _lp(b"")  # digests, certificates, additional attributes
    signer = _lp(signed_data) + _lp(b"") + _lp(b"")  # signed data, signatures, public key
    value = _lp(_lp(signer))
    pair = struct.pack("<QI", 4 + len(value), scheme_id) + value
    size = len(pair) + 8 + 16
    block = struct.pack("<Q", size) + pair + struct.pack("<Q", size) + b"APK Sig Block 42"
    out = bytearray(data[:cd] + block + data[cd:])
    eocd2 = out.rfind(b"PK\x05\x06")
    struct.pack_into("<I", out, eocd2 + 16, cd + len(block))
    return bytes(out)


def test_v2_signer_and_aosp_test_key():
    cert = _cert(AOSP)
    apk = signed_apk(cert)
    scheme, der = signing_block_cert(io.BytesIO(apk), len(apk))
    assert scheme == "v2" and der == cert
    f = cert_facts(der)
    assert f["aosp_test_key"] == "true" and "CN=Android" in f["subject"]
    own = cert_facts(_cert([("O", "Acme Devices"), ("CN", "Acme release")]))
    assert "aosp_test_key" not in own
    mail = cert_facts(_cert(AOSP + [("E", "android@android.com")]))
    assert "emailAddress=android@android.com" in mail["subject"] and mail["aosp_test_key"] == "true"
    apk3 = signed_apk(cert, 0xF05368C0)
    assert signing_block_cert(io.BytesIO(apk3), len(apk3))[0] == "v3"


def test_unsigned_or_damaged():
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as z:
        z.writestr("a", b"b")
    plain = raw.getvalue()
    assert signing_block_cert(io.BytesIO(plain), len(plain)) is None
    bad = bytearray(signed_apk(_cert(AOSP)))
    i = bad.find(b"APK Sig Block 42")
    struct.pack_into("<Q", bad, i - 8, 10 ** 9)  # footer size no longer matches
    assert signing_block_cert(io.BytesIO(bytes(bad)), len(bad)) is None


def test_apk_component_carries_signer(tmp_path):
    from firmbom.analyze.detectors import android_meta
    from test_pkgdb import manifest_axml, run, scan_dir
    apk = signed_apk(_cert(AOSP), manifest=manifest_axml("com.acme.settings", "1.0", 1, "Settings"))
    c = run(android_meta, scan_dir(tmp_path, {"system/priv-app/Settings/Settings.apk": apk}))
    app = next(x for x in c if x.group_key == "apk:com.acme.settings")
    assert app.properties["firmbom:apk_signing_scheme"] == "v2"
    assert app.properties["firmbom:apk_signer_finding"].startswith("signed with an AOSP sample key")