"""Cryptographic material: X.509 certificates and private keys (CycloneDX ``cryptographic-asset``).

PEM blocks are found anywhere, including inside executables (hard-coded certificates and keys); DER
certificates by file name. Certificates report subject, issuer, validity, key algorithm/size, signature
hash and SHA-256 fingerprint; identical certificates in several files are one asset. Private keys report
type, size, whether they are encrypted and the SHA-256 of their public key; key material is never output.
Large CA bundles are one asset with counts, not one component per root certificate.

Output is deterministic: no wall-clock comparisons ("expired" is judged against the image's own
document time by consumers, the validity dates are reported as they are).
"""

from __future__ import annotations

import base64
import calendar
import hashlib
import json
import mmap
import re
import time
import warnings

from ...core.clean import utf8
from ...model import Candidate, Evidence
from ..keyformats import pgp_armored, whole_file_keys
from ._util import item

try:  # optional at import time: without it the detector reports nothing
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
except Exception:  # noqa: BLE001
    x509 = None  # type: ignore[assignment]

MAX_FILE = 64 << 20
WHOLE_FILE_KEY_MAX = 16 << 20
MAX_BLOCKS = 400
BUNDLE = 10
# (a body never holds "-----": without that, every unterminated BEGIN line scans the next 64 KiB again)
PEM_RE = re.compile(rb"-----BEGIN ([A-Z0-9 ]{3,40})-----\r?\n"
                    rb"((?:(?!-----)[A-Za-z0-9+/=\r\n:,\- ]){40,65536}?)-----END \1-----")
PGP_ARMOR_RE = re.compile(rb"-----BEGIN PGP PRIVATE KEY BLOCK-----\r?\n((?:(?!-----).){1,65536}?)"
                          rb"-----END PGP PRIVATE KEY BLOCK-----", re.S)
DER_EXT = re.compile(r"\.(?:der|cer|crt|cert)$", re.I)
KEY_LABELS = {"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY", "ENCRYPTED PRIVATE KEY",
              "OPENSSH PRIVATE KEY", "TSS2 PRIVATE KEY"}
EXPIRING_SOON = 90 * 86400  # seconds: a certificate that expires within this many days of the reference time
SMALL_EC_BITS = 224  # EC keys below this size are not accepted by current guidance (NIST SP 800-57 / SP 800-186)
SKIP_EXT = re.compile(r"\.(?:mp4|mkv|mov|mp3|ogg|jpe?g|png|gif|ttf|otf|woff2?|pdf)$", re.I)


def _name(n) -> str:
    try:
        from cryptography.x509.oid import NameOID
        return n.rfc4514_string({NameOID.EMAIL_ADDRESS: "emailAddress", NameOID.SERIAL_NUMBER: "serialNumber",
                                 NameOID.ORGANIZATION_IDENTIFIER: "organizationIdentifier"})
    except Exception:  # noqa: BLE001
        return str(n)


def _key_info(pub) -> tuple[str, int | None]:
    if isinstance(pub, rsa.RSAPublicKey):
        return "RSA", pub.key_size
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return f"EC-{pub.curve.name}", pub.curve.key_size
    if isinstance(pub, dsa.DSAPublicKey):
        return "DSA", pub.key_size
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448", 456
    return type(pub).__name__, None


def _pub_fingerprint(pub) -> str:
    der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def _cert(der: bytes) -> dict | None:
    # Firmware is full of certificates that break RFC 5280 (zero or negative serial numbers); cryptography
    # warns on every access to them. They are reported as they are, without the noise.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            return _cert_fields(der)
        except Exception:  # noqa: BLE001 - a certificate whose fields do not decode costs that certificate only
            return None


def _cert_fields(der: bytes) -> dict | None:
    try:
        c = x509.load_der_x509_certificate(der)
    except Exception:  # noqa: BLE001
        return None
    try:
        alg, size = _key_info(c.public_key())
        pub_fp = _pub_fingerprint(c.public_key())  # SHA-256 of the SubjectPublicKeyInfo: stable across images
    except Exception:  # noqa: BLE001
        alg, size, pub_fp = "unknown", None, None
    try:
        sig = c.signature_hash_algorithm.name if c.signature_hash_algorithm else None
    except Exception:  # noqa: BLE001
        sig = None
    try:
        nb, na = c.not_valid_before_utc, c.not_valid_after_utc
    except AttributeError:  # cryptography < 42
        nb, na = c.not_valid_before, c.not_valid_after
    subject, issuer = _name(c.subject), _name(c.issuer)
    try:
        bc = c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except Exception:  # noqa: BLE001
        bc = None
    return {"fingerprint": hashlib.sha256(der).hexdigest(), "subject": subject, "issuer": issuer,
            "not_before": nb.strftime("%Y-%m-%dT%H:%M:%SZ"), "not_after": na.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "key_alg": alg, "key_size": size, "sig_hash": sig, "self_signed": subject == issuer, "ca": bc,
            "serial": format(c.serial_number, "x"), "public_fingerprint": pub_fp}


def _private_key(label: str, block: bytes) -> dict:
    if label == "TSS2 PRIVATE KEY":  # a TPM-wrapped key (tpm2-tools / tpm2-pkcs11): usable only inside the TPM
        return {"label": label, "encrypted": True, "key_alg": "TPM-protected", "key_size": None, "format": "TSS2"}
    info: dict = {"label": label, "encrypted": label == "ENCRYPTED PRIVATE KEY" or b"ENCRYPTED" in block[:200]}
    if label == "OPENSSH PRIVATE KEY" or info["encrypted"]:
        info["key_alg"] = "OpenSSH" if label == "OPENSSH PRIVATE KEY" else "encrypted"
        if label == "OPENSSH PRIVATE KEY":
            try:
                k = serialization.load_ssh_private_key(block, password=None)
                alg, size = _key_info(k.public_key())
                info.update(key_alg=alg, key_size=size, public_fingerprint=_pub_fingerprint(k.public_key()))
            except Exception:  # noqa: BLE001  (passphrase-protected or unsupported)
                info["encrypted"] = True
        return info
    try:
        k = serialization.load_pem_private_key(block, password=None)
        alg, size = _key_info(k.public_key())
        info.update(key_alg=alg, key_size=size, public_fingerprint=_pub_fingerprint(k.public_key()))
    except TypeError:  # needs a password
        info["encrypted"] = True
    except Exception:  # noqa: BLE001
        info["key_alg"] = "unparsable"
    return info


def scan_blob(path, name: str) -> tuple[list[dict], list[dict]]:
    """(certificates, private keys) found in one file."""
    certs: list[dict] = []
    keys: list[dict] = []
    try:
        with open(path, "rb") as f:
            size = f.seek(0, 2)
            if size == 0 or size > MAX_FILE:
                return certs, keys
            f.seek(0)
            with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                if mm.find(b"-----BEGIN ") >= 0:
                    for m in PEM_RE.finditer(mm):
                        if len(certs) + len(keys) >= MAX_BLOCKS:
                            break
                        label = m.group(1).decode()
                        if label in ("CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"):
                            body = re.sub(rb"[^A-Za-z0-9+/=]", b"", m.group(2))
                            try:
                                c = _cert(base64.b64decode(body))
                            except ValueError:
                                c = None
                            if c:
                                certs.append(c)
                        elif label in KEY_LABELS:
                            keys.append(_private_key(label, m.group(0)))
                    for m in PGP_ARMOR_RE.finditer(mm):  # armour headers (Version: GnuPG v2.0) may hold dots
                        k = pgp_armored(m.group(1))
                        if k:
                            keys.append(k)
                elif DER_EXT.search(name) and size < (64 << 10) and mm[:1] == b"\x30":
                    c = _cert(mm[:])
                    if c:
                        certs.append(c)
                # whole-file key containers (DER, PKCS#12, JKS/JCEKS, dropbear, PuTTY, binary OpenPGP); the
                # first byte narrows the candidates so that ordinary binaries are not read again
                head = mm[:1]
                if size <= WHOLE_FILE_KEY_MAX and (head in (b"\x30", b"\x00", b"P", b"\xfe", b"\xce") or head >= b"\x80"):
                    keys.extend(whole_file_keys(mm[:], name))
    except (OSError, ValueError):
        pass
    return certs, keys


def _cert_candidate(c: dict, files: list[str]) -> Candidate:
    def attr(key: str) -> str | None:
        m = re.search(rf"(?:^|(?<=[^\\],)){key}=((?:\\.|[^,])+)", c["subject"])
        return m.group(1).replace("\\", "") if m else None
    # the subject's CN; without one, the organizational unit / organization (RFC 4514 lists RDNs last-first)
    name = attr("CN") or ", ".join(x for x in (attr("OU"), attr("O")) if x) or attr("emailAddress") or c["subject"]
    name = name[:120] or "certificate"
    crypto = {"assetType": "certificate", "certificateProperties": {
        "subjectName": c["subject"], "issuerName": c["issuer"], "notValidBefore": c["not_before"],
        "notValidAfter": c["not_after"], "certificateFormat": "X.509"}}
    props = {"firmbom:crypto_properties": json.dumps(crypto, sort_keys=True),
             "firmbom:cert_fingerprint_sha256": c["fingerprint"], "firmbom:cert_key": f"{c['key_alg']} {c['key_size'] or ''}".strip(),
             "firmbom:cert_serial": c["serial"], "firmbom:cert_self_signed": str(c["self_signed"]).lower()}
    if c["sig_hash"]:
        props["firmbom:cert_signature_hash"] = c["sig_hash"]
    if c["ca"] is not None:
        props["firmbom:cert_ca"] = str(c["ca"]).lower()
    if c.get("public_fingerprint"):  # the same key in two images is one fingerprint
        props["firmbom:cert_public_key_sha256"] = c["public_fingerprint"]
    weak = []
    if c["sig_hash"] in ("md5", "sha1"):
        weak.append(f"{c['sig_hash']} signature")
    if c["key_alg"] in ("RSA", "DSA") and (c["key_size"] or 0) < 2048:
        weak.append(f"{c['key_alg']}-{c['key_size']} key")
    if c["key_alg"].startswith("EC-") and (c["key_size"] or 0) < SMALL_EC_BITS:
        weak.append(f"{c['key_alg']} key ({c['key_size']} bits, below {SMALL_EC_BITS})")
    if weak:
        props["firmbom:crypto_weakness"] = ", ".join(weak)
    return Candidate(name=name, version=None, type="cryptographic-asset", origin="unknown", files=files,
                     group_key=f"cert:{c['fingerprint']}", owns_files=False, properties=props,
                     description=f"X.509 certificate, subject {c['subject'][:200]}",
                     evidence=[Evidence("crypto:certificate", "X.509 certificate", files[0],
                                        f"subject={c['subject'][:120]}; notAfter={c['not_after']}", 0.95)])


def _key_candidate(k: dict, files: list[str]) -> Candidate:
    ident = k.get("public_fingerprint") or hashlib.sha256(utf8(files[0] + k["label"])).hexdigest()
    crypto = {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {
        "type": "private-key", "format": k.get("format", "PEM")}}
    if k["encrypted"]:  # CycloneDX 1.6 securedBy; an unencrypted key has none (firmbom:key_encrypted says so)
        crypto["relatedCryptoMaterialProperties"]["securedBy"] = {"mechanism": "PEM password-based encryption"}
    if k.get("key_size"):
        crypto["relatedCryptoMaterialProperties"]["size"] = k["key_size"]
    props = {"firmbom:crypto_properties": json.dumps(crypto, sort_keys=True),
             "firmbom:key_algorithm": f"{k.get('key_alg', 'unknown')} {k.get('key_size') or ''}".strip(),
             "firmbom:key_encrypted": str(bool(k["encrypted"])).lower()}
    if k.get("public_fingerprint"):
        props["firmbom:key_public_fingerprint_sha256"] = k["public_fingerprint"]
    weak: list[str] = []
    if not k["encrypted"]:
        weak.append("unencrypted private key in image")
    if k.get("certificate_match"):  # the certificate of this key is in the image (same public key)
        props["firmbom:key_matches_certificate"] = k["certificate_match"]
        if k["certificate_match"] == "same directory":
            weak.append("private key shipped beside its certificate")
    if weak:
        props["firmbom:crypto_weakness"] = "; ".join(weak)
    return Candidate(name=f"private-key-{ident[:12]}", version=None, type="cryptographic-asset", origin="unknown",
                     files=files, group_key=f"key:{ident}", owns_files=False, properties=props,
                     description=f"{k['label'].title()} ({props['firmbom:key_algorithm']})",
                     evidence=[Evidence("crypto:private-key", f"{k.get('format', 'PEM')} {k['label']}", files[0],
                                        None, 0.95)])


def _dir(path: str) -> str:
    return path.rsplit("/", 1)[0] if "/" in path else ""


def _epoch(stamp: str) -> int | None:
    try:
        return calendar.timegm(time.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ"))
    except (TypeError, ValueError):
        return None


def certificate_verdicts(components, reference: int) -> None:
    """Validity verdict of each certificate against the reference time (the document time: SOURCE_DATE_EPOCH or
    the input's modification time, so the output is reproducible). Sets ``firmbom:cert_validity`` to ``expired``,
    ``not-yet-valid``, ``expires-within-90-days`` or ``valid``; an expired certificate is also a weakness. Changes
    the components' properties in place."""
    for c in components:
        props = c.properties
        if c.type != "cryptographic-asset" or "firmbom:cert_fingerprint_sha256" not in props:
            continue
        try:
            cp = json.loads(props.get("firmbom:crypto_properties") or "{}").get("certificateProperties") or {}
        except (ValueError, AttributeError):
            continue
        nb, na = _epoch(cp.get("notValidBefore")), _epoch(cp.get("notValidAfter"))
        if na is None or nb is None or not reference:
            continue
        if na < reference:
            verdict = "expired"
        elif nb > reference:
            verdict = "not-yet-valid"
        elif na - reference < EXPIRING_SOON:
            verdict = "expires-within-90-days"
        else:
            verdict = "valid"
        props["firmbom:cert_validity"] = verdict
        if verdict == "expired":
            props["firmbom:crypto_weakness"] = ", ".join(
                x for x in (props.get("firmbom:crypto_weakness", ""), "expired certificate") if x)


def detect_crypto_material(view, facts) -> list[Candidate]:
    if x509 is None:
        return []
    certs: dict[str, tuple[dict, set[str]]] = {}
    keys: dict[str, tuple[dict, set[str]]] = {}
    bundles: list[Candidate] = []
    for sha, nodes in sorted(view.unique_leaf_files().items()):
        node = nodes[0]
        if SKIP_EXT.search(node.path):
            continue
        with item(facts, node.path):
            paths = sorted(n.path for n in nodes)
            cs, ks = scan_blob(view.blob_path(node), node.path.rsplit("/", 1)[-1])
            if len(cs) > BUNDLE:
                expiry = sorted(c["not_after"] for c in cs)
                weak = sum(1 for c in cs if c["sig_hash"] in ("md5", "sha1"))
                props = {"firmbom:bundle_certificates": str(len(cs)), "firmbom:bundle_earliest_expiry": expiry[0],
                         "firmbom:bundle_latest_expiry": expiry[-1],
                         "firmbom:crypto_properties": json.dumps({"assetType": "certificate"}, sort_keys=True)}
                if weak:
                    props["firmbom:bundle_weak_signatures"] = str(weak)
                bundles.append(Candidate(
                    name=f"certificate-bundle:{paths[0].rsplit('/', 1)[-1]}", type="cryptographic-asset", origin="unknown", files=paths,
                    group_key=f"certbundle:{sha}", owns_files=False, properties=props,
                    description=f"certificate bundle ({len(cs)} certificates)",
                    evidence=[Evidence("crypto:certificate-bundle", f"{len(cs)} PEM certificates", paths[0], None, 0.9)]))
                cs = []
            for c in cs:
                certs.setdefault(c["fingerprint"], (c, set()))[1].update(paths)
            for k in ks:
                ident = k.get("public_fingerprint") or f"{sha}:{k['label']}"
                keys.setdefault(ident, (k, set()))[1].update(paths)
    # a private key whose public key is a certificate's in the image: shipped beside it (same directory) or elsewhere
    cert_paths: dict[str, set[str]] = {}
    for c, files in certs.values():
        if c.get("public_fingerprint"):
            cert_paths.setdefault(c["public_fingerprint"], set()).update(files)
    for k, files in keys.values():
        pf = k.get("public_fingerprint")
        if pf and pf in cert_paths:
            same = any(_dir(f) == _dir(p) for f in files for p in cert_paths[pf])
            k["certificate_match"] = "same directory" if same else "elsewhere in image"
    out = bundles
    out += [_cert_candidate(c, sorted(files)) for _, (c, files) in sorted(certs.items())]
    out += [_key_candidate(k, sorted(files)) for _, (k, files) in sorted(keys.items())]
    return out


DETECTORS = [detect_crypto_material]
