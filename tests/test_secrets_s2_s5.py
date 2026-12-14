"""Token rules with format checksums, default-password verification of hashes, TPM-wrapped keys, certificate
validity and weak EC curves. Every credential here is invented ("Acme") and generated at run time; keys and
certificates come from the cryptography package. No value may appear in any finding."""

import base64
import datetime as dt
import hashlib
import json
import types
import zlib

import pytest

from firmbom.audit import credentials as cr
from firmbom.audit import secrets as sec
from firmbom.analyze.detectors import crypto_material as cm

ALNUM = "aB3dE7fG9hJ2kL5mN8pQ1rS4tU6vW0"


def _b62(n: int, width: int) -> str:
    return sec._base62(n, width)


def _gh_token(prefix: str = "ghp_") -> str:
    body = (ALNUM * 2)[:30]
    return prefix + body + _b62(zlib.crc32(body.encode()), 6)


def _find(text: str):
    return sec.scan_content(text.encode("latin-1"), "acme.env")


# ---- S2: token rules -----------------------------------------------------------------------------------------

def test_github_checksum_marks_new_format_tokens_verified():
    good = _gh_token()
    legacy = "ghp_" + (ALNUM * 2)[:36]  # same length, no checksum: kept, not marked
    out = _find(f"GITHUB_TOKEN={good}\nOLD={legacy}\n")
    descs = {f["fingerprint"]: f["description"] for f in out if f["kind"] == "api_token"}
    assert descs[hashlib.sha256(good.encode()).hexdigest()[:12]] == "GitHub token (format checksum verified)"
    assert descs[hashlib.sha256(legacy.encode()).hexdigest()[:12]] == "GitHub token"


def test_new_token_rules_find_their_formats_and_keep_values_out():
    tokens = {
        "dop_v1_" + "a1" * 32: "DigitalOcean personal access token",
        "shpat_" + "0f" * 16: "Shopify access token",
        "SK" + "3c" * 16: "Twilio API key SID",
        "pypi-AgEIcHlwaS5vcmc" + "Qx9" * 20: "PyPI API token",
        "https://hooks.slack.com/services/T0ACME123/B0ACME456/" + "Zk3" * 8: "Slack incoming webhook URL",
    }
    text = "\n".join(tokens) + "\n"
    out = _find(text)
    found = {f["description"] for f in out}
    for desc in tokens.values():
        assert desc in found, desc
    dumped = json.dumps(out)
    for v in tokens:
        assert v not in dumped and v[:8] not in dumped


def test_azure_storage_account_key_in_connection_string():
    key = (ALNUM * 3)[:86] + "=="
    out = _find(f"DefaultEndpointsProtocol=https;AccountName=acme;AccountKey={key};EndpointSuffix=core.windows.net\n")
    assert any("Azure storage account key" in f["description"] for f in out)
    assert key not in json.dumps(out)


def test_rule_table_cites_sources():
    assert sec.TOKEN_RULES and all(r.get("source") for r in sec.TOKEN_RULES)


# ---- S4: default credentials verified against the hash ------------------------------------------------------

def test_crypt_vectors_match_the_published_specification():
    assert cr.sha_crypt(b"Hello world!", b"saltstring", 5000, True) == (
        "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1")
    assert cr.sha_crypt(b"Hello world!", b"saltstring", 5000, False) == (
        "$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5")
    assert cr.md5_crypt(b"Hello world!", b"saltstring") == "$1$saltstri$YMyguxXMBpd2TEZ.vS/3q1"


def test_default_password_hashes_are_verified_without_keeping_them():
    shadow = "\n".join([
        f"root:{cr.md5_crypt(b'admin', b'Xq9rT2ab')}:19000:0:99999:7:::",
        f"acmeadmin:{cr.sha_crypt(b'Zed-9-Quux', b'Ab3dEf12')}:19000::::::",
        f"acmeop:{cr.sha_crypt(b'toor', b'Mn45Pq67', 5000, True)}:19000::::::",
    ]) + "\n"
    passwd = "root:x:0:0:root:/root:/bin/sh\nacmeadmin:x:1000:1000::/home:/bin/sh\nacmeop:x:1001:1001::/home:/bin/sh\n"
    out = cr.analyze([("fw/rootfs/etc/passwd", lambda: passwd.encode()),
                      ("fw/rootfs/etc/shadow", lambda: shadow.encode())])
    issues = {(f["user"], f["issue"]) for f in out["findings"]}
    assert ("root", "preset password, well-known default (verified), weak md5-crypt hash") in issues
    assert ("acmeop", "preset password, well-known default (verified), sha512-crypt hash") in issues
    # a non-default preset password keeps the generic finding, never the well-known-default one
    assert ("acmeadmin", "preset password (sha512-crypt hash) shipped in the image") in issues
    assert not any(u == "acmeadmin" and "well-known" in i for u, i in issues)
    dumped = json.dumps(out)
    assert "Xq9rT2ab" not in dumped and "$1$" not in dumped and "Zed-9-Quux" not in dumped


def test_htpasswd_default_entries_are_reported():
    sha1 = "{SHA}" + base64.b64encode(hashlib.sha1(b"password").digest()).decode()
    text = f"# web admin\nacmeweb:{sha1}\nacmeguest:{cr.sha_crypt(b'Q7-x', b'Rr2', 5000, True)}\n"
    out = cr.analyze([("fw/rootfs/etc/lighttpd/.htpasswd", lambda: text.encode()),
                      ("fw/rootfs/etc/passwd", lambda: b"x:x:0:0::/:/bin/sh\n")])
    assert ("acmeweb", "preset password, well-known default (verified), htpasswd entry") in {
        (f["user"], f["issue"]) for f in out["findings"]}
    assert out["htpasswd"][0]["accounts"][0]["password"] == "htpasswd-sha1"
    assert sha1 not in json.dumps(out)


def test_empty_shell_field_is_a_login_account():
    out = cr.accounts("svc:x:500:500::/srv:\n", "svc:$6$Mn45Pq67$" + "a" * 86 + ":19000::::::\n")
    assert out[0]["shell"] == "/bin/sh" and out[0]["login"]


# ---- S1: TPM-wrapped keys ------------------------------------------------------------------------------------

def test_tss2_pem_block_is_a_tpm_protected_private_key(tmp_path):
    body = base64.b64encode(b"\x80\x01" + bytes(range(64))).decode()
    p = tmp_path / "tpm.pem"
    p.write_text(f"-----BEGIN TSS2 PRIVATE KEY-----\n{body}\n-----END TSS2 PRIVATE KEY-----\n")
    _certs, keys = cm.scan_blob(str(p), "tpm.pem")
    assert keys and keys[0]["key_alg"] == "TPM-protected" and keys[0]["encrypted"] is True
    assert keys[0]["format"] == "TSS2"


# ---- S5: certificate verdicts --------------------------------------------------------------------------------

def _self_signed(curve=None, days_valid=3650, start=dt.datetime(2026, 1, 1), key=None):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.x509.oid import NameOID
    k = key or (ec.generate_private_key(curve) if curve else rsa.generate_private_key(65537, 2048))
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "acme-device")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
            .serial_number(0x5A17).not_valid_before(start)
            .not_valid_after(start + dt.timedelta(days=days_valid)).sign(k, hashes.SHA256()))
    return cert, k


def _pem(cert, key=None):
    from cryptography.hazmat.primitives import serialization
    out = cert.public_bytes(serialization.Encoding.PEM)
    if key is not None:
        out += key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption())
    return out


def test_certificate_validity_is_judged_against_the_reference_time(tmp_path):
    cert, _ = _self_signed(days_valid=100, start=dt.datetime(2026, 1, 1))
    p = tmp_path / "srv.pem"
    p.write_bytes(_pem(cert))
    certs, _ = cm.scan_blob(str(p), "srv.pem")
    comp = cm._cert_candidate(certs[0], ["etc/srv.pem"])
    shape = types.SimpleNamespace(type="cryptographic-asset", properties=dict(comp.properties))
    past_end = int(dt.datetime(2026, 9, 1, tzinfo=dt.timezone.utc).timestamp())
    soon = int(dt.datetime(2026, 3, 1, tzinfo=dt.timezone.utc).timestamp())
    early = int(dt.datetime(2025, 6, 1, tzinfo=dt.timezone.utc).timestamp())
    for ref, verdict in ((past_end, "expired"), (soon, "expires-within-90-days"), (early, "not-yet-valid"),
                         (0, None)):
        s = types.SimpleNamespace(type="cryptographic-asset", properties=dict(shape.properties))
        cm.certificate_verdicts([s], ref)
        assert s.properties.get("firmbom:cert_validity") == verdict
        assert ("expired certificate" in s.properties.get("firmbom:crypto_weakness", "")) == (verdict == "expired")


def test_small_ec_curve_is_weak_and_public_key_fingerprint_is_stable(tmp_path):
    from cryptography.hazmat.primitives.asymmetric import ec
    cert, key = _self_signed(curve=ec.SECP192R1())
    p = tmp_path / "old.pem"
    p.write_bytes(_pem(cert, key))
    certs, keys = cm.scan_blob(str(p), "old.pem")
    comp = cm._cert_candidate(certs[0], ["etc/old.pem"])
    assert "EC-secp192r1 key (192 bits, below 224)" in comp.properties["firmbom:crypto_weakness"]
    assert len(comp.properties["firmbom:cert_public_key_sha256"]) == 64
    assert keys[0]["public_fingerprint"] == certs[0]["public_fingerprint"]


class _View:
    """The two view methods the detector uses, over real files on disk."""

    def __init__(self, files):
        self.files = files  # image path -> file on disk

    def unique_leaf_files(self):
        return {p: [types.SimpleNamespace(path=p)] for p in self.files}

    def blob_path(self, node):
        return self.files[node.path]


def test_private_key_next_to_its_certificate_is_flagged(tmp_path):
    cert, key = _self_signed()
    d = tmp_path / "etc" / "ssl"
    d.mkdir(parents=True)
    (d / "device.pem").write_bytes(_pem(cert))
    (d / "device.key").write_bytes(_pem(cert, key))
    other = tmp_path / "usr" / "share"
    other.mkdir(parents=True)
    (other / "copy.key").write_bytes(_pem(cert, key))  # the same key elsewhere in the image
    view = _View({"etc/ssl/device.pem": str(d / "device.pem"), "etc/ssl/device.key": str(d / "device.key"),
                  "usr/share/copy.key": str(other / "copy.key")})
    cands = cm.detect_crypto_material(view, None)
    keys = {c.name: c for c in cands if c.name.startswith("private-key-")}
    assert len(keys) == 1
    (k,) = keys.values()
    assert k.properties["firmbom:key_matches_certificate"] == "same directory"
    assert "private key shipped beside its certificate" in k.properties["firmbom:crypto_weakness"]


def test_three_field_alias_lines_are_not_ppp_secrets():
    alias = "alias parport_lowlevel parport_pc\nalias char-major-10-144 nvram\nalias binfmt-0064 binfmt_aout\n"
    assert _find(alias) == []  # modprobe.d aliases: the file name does not say PPP secrets
    chap = "acmeuser acmeserver Hunter-2x-Acme *\n"
    out = sec.scan_content(chap.encode(), "chap-secrets")
    assert any(f["kind"] == "password" for f in out)


@pytest.mark.parametrize("pat", ["expired certificate"])
def test_weakness_text_uses_the_verdict(pat):
    props = {"firmbom:crypto_properties": json.dumps({"certificateProperties": {
        "notValidBefore": "2020-01-01T00:00:00Z", "notValidAfter": "2021-01-01T00:00:00Z"}}),
        "firmbom:cert_fingerprint_sha256": "ab"}
    s = types.SimpleNamespace(type="cryptographic-asset", properties=props)
    cm.certificate_verdicts([s], int(dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc).timestamp()))
    assert pat in s.properties["firmbom:crypto_weakness"]
