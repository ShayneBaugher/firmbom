"""Certificates and private keys found in an image become CycloneDX cryptographic assets."""

from __future__ import annotations

import datetime as dt
import io
import json
import tarfile
from pathlib import Path

import pytest

x509 = pytest.importorskip("cryptography.x509")
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from firmbom.output.cyclonedx import component_json  # noqa: E402
from firmbom.scan import scan  # noqa: E402

T0 = dt.datetime(2020, 1, 1, tzinfo=dt.timezone.utc)


def _cert(cn: str, key, days: int = 3650, sig=hashes.SHA256()) -> bytes:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
         .serial_number(0x1234 + len(cn)).not_valid_before(T0).not_valid_after(T0 + dt.timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(key, sig))
    return c.public_bytes(serialization.Encoding.PEM)


def _tar(path: Path, files: dict[str, bytes]) -> None:
    with tarfile.open(path, "w") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name.lstrip("/"))
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))


@pytest.fixture(scope="module")
def keys():
    return rsa.generate_private_key(public_exponent=65537, key_size=1024), ec.generate_private_key(ec.SECP256R1())


def test_certificates_and_keys(tmp_path, keys):
    rsa_key, ec_key = keys
    server = _cert("device.local", rsa_key)
    pem_key = rsa_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                    serialization.NoEncryption())
    bundle = b"".join(_cert(f"Root CA {i}", ec_key) for i in range(12))
    binary = b"\x7fELF" + b"\x00" * 500 + server + b"\x00" * 500
    img = tmp_path / "fw.tar"
    _tar(img, {"/etc/ssl/server.pem": server, "/etc/ssl/server.key": pem_key, "/usr/bin/agent": binary,
               "/etc/ssl/certs/ca-certificates.crt": bundle})
    res = scan(img, tmp_path / "w", isolate=False)
    crypto = [c for c in res.components if c.type == "cryptographic-asset"]
    certs = [c for c in crypto if c.properties.get("firmbom:cert_fingerprint_sha256")]
    assert len(certs) == 1  # the same certificate in two files is one asset
    cert = certs[0]
    assert sorted(f.rsplit("/", 1)[-1] for f in cert.files) == ["agent", "server.pem"]
    assert cert.properties["firmbom:cert_key"] == "RSA 1024"
    assert "RSA-1024 key" in cert.properties["firmbom:crypto_weakness"]
    cj = component_json(cert)
    assert cj["cryptoProperties"]["assetType"] == "certificate"
    assert cj["cryptoProperties"]["certificateProperties"]["notValidAfter"] == "2029-12-29T00:00:00Z"
    assert "purl" not in cj
    keys_found = [c for c in crypto if c.properties.get("firmbom:key_encrypted")]
    assert len(keys_found) == 1 and keys_found[0].properties["firmbom:key_encrypted"] == "false"
    assert keys_found[0].properties["firmbom:crypto_weakness"] == (
        "unencrypted private key in image; private key shipped beside its certificate")
    assert keys_found[0].properties["firmbom:key_matches_certificate"] == "same directory"
    out = json.dumps([component_json(c) for c in crypto])
    body = pem_key.split(b"\n")[1:-2]
    assert body and not any(line.decode()[:40] in out for line in body)  # no key material is ever written
    bundles = [c for c in crypto if c.properties.get("firmbom:bundle_certificates")]
    assert len(bundles) == 1 and bundles[0].properties["firmbom:bundle_certificates"] == "12"


def test_malformed_material_never_raises(tmp_path):
    from firmbom.analyze.detectors.crypto_material import scan_blob
    from firmbom.analyze.detectors.kernel_config import find_ikconfig
    junk = (b"-----BEGIN CERTIFICATE-----\n" + b"QUJD" * 30 + b"\n-----END CERTIFICATE-----\n"
            b"-----BEGIN RSA PRIVATE KEY-----\n" + b"%%%%" * 20 + b"\n-----END RSA PRIVATE KEY-----\n"
            b"-----BEGIN OPENSSH PRIVATE KEY-----\n" + b"b3BlbnNzaC1rZXktdjE=" * 5 + b"\n-----END OPENSSH PRIVATE KEY-----\n"
            b"-----BEGIN CERTIFICATE-----\nMIIB" + b"A" * 5000)  # unterminated
    p = tmp_path / "junk.pem"
    p.write_bytes(junk)
    certs, keys = scan_blob(p, "junk.pem")
    assert certs == [] and all(k.get("key_alg") in ("unparsable", "OpenSSH", None) or k["encrypted"] for k in keys)
    der = tmp_path / "x.crt"
    der.write_bytes(b"\x30\x82\xff\xff" + b"\x00" * 100)
    assert scan_blob(der, "x.crt") == ([], [])
    k = tmp_path / "Image"
    k.write_bytes(b"IKCFG_ST\x1f\x8b" + b"\x00" * 64 + b"IKCFG_ED")
    assert find_ikconfig(k) == []
