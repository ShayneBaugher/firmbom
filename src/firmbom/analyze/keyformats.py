"""Private key containers besides PEM: DER keys (PKCS#1, PKCS#8, SEC1, DSA), PKCS#12, Java keystores (JKS and
JCEKS), dropbear host keys, PuTTY .ppk files and OpenPGP secret-key packets (binary and ASCII armour).

Every parser works on bounded input and checks the structure of the whole file: the containers that firmware
ships are whole files, so a match inside a larger blob is not reported (a missed key beats a false one). Results
carry the key type, the size in bits where it is cheap to get, whether the key is passphrase-protected and the
SHA-256 of the public key where it can be derived. Key material is never returned.

Never raises: bad input gives None or an empty list.
"""

from __future__ import annotations

import base64
import hashlib
import re
import struct
from typing import Any

try:  # optional at import time: without it the DER, PKCS#12 and public-key steps report nothing
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.serialization import pkcs12
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
except Exception:  # noqa: BLE001
    serialization = None  # type: ignore[assignment]
    pkcs12 = None  # type: ignore[assignment]

MAX_BYTES = 16 << 20
MAX_FIELDS = 64

OID_PKCS7_DATA = bytes.fromhex("06092a864886f70d010701")
OID_PKCS7_ENCRYPTED = bytes.fromhex("06092a864886f70d010706")

# ECC curve OIDs (OpenPGP and DER) with their key sizes
CURVE_SIZES = {
    bytes.fromhex("2a8648ce3d030107"): ("P-256", 256),
    bytes.fromhex("2b81040022"): ("P-384", 384),
    bytes.fromhex("2b81040023"): ("P-521", 521),
    bytes.fromhex("2b06010401da470f01"): ("Ed25519", 256),
    bytes.fromhex("2b060104019755010501"): ("Curve25519", 255),
}
PGP_ALGS = {1: "RSA", 2: "RSA", 3: "RSA", 16: "ElGamal", 17: "DSA", 18: "ECDH", 19: "ECDSA", 22: "EdDSA"}
DROPBEAR_TYPES = {1: "RSA", 2: "DSS", 3: "ECDSA", 4: "ECDSA", 5: "ECDSA", 6: "Ed25519"}
DROPBEAR_NAMES = {b"ssh-rsa": "RSA", b"ssh-dss": "DSS", b"ecdsa-sha2-nistp256": "ECDSA-256",
                  b"ecdsa-sha2-nistp384": "ECDSA-384", b"ecdsa-sha2-nistp521": "ECDSA-521",
                  b"ssh-ed25519": "Ed25519"}
PPK_RE = re.compile(rb"\APuTTY-User-Key-File-([23]): ([A-Za-z0-9@.\-]{1,64})\r?\n")


def public_fingerprint(pub: Any) -> str | None:
    if serialization is None:
        return None
    try:
        der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    except Exception:  # noqa: BLE001
        return None
    return hashlib.sha256(der).hexdigest()


def alg_size(pub: Any) -> tuple[str, int | None]:
    if rsa is not None and isinstance(pub, rsa.RSAPublicKey):
        return "RSA", pub.key_size
    if ec is not None and isinstance(pub, ec.EllipticCurvePublicKey):
        return f"EC-{pub.curve.name}", pub.curve.key_size
    if dsa is not None and isinstance(pub, dsa.DSAPublicKey):
        return "DSA", pub.key_size
    if ed25519 is not None and isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if ed448 is not None and isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448", 456
    return type(pub).__name__, None


def _key_entry(priv: Any, fmt: str, label: str) -> dict[str, Any]:
    pub = priv.public_key()
    alg, size = alg_size(pub)
    out = {"format": fmt, "label": label, "encrypted": False, "key_alg": alg, "key_size": size}
    fp = public_fingerprint(pub)
    if fp:
        out["public_fingerprint"] = fp
    return out


# --- minimal ASN.1 ----------------------------------------------------------------------------------------------

def _tlv(data: bytes, pos: int, end: int) -> tuple[int, int, int]:
    """(tag, content start, content end) of the DER element at ``pos``; definite lengths only."""
    if pos + 2 > end:
        raise ValueError("truncated")
    tag = data[pos]
    if tag & 0x1F == 0x1F:
        raise ValueError("high tag numbers")
    ln = data[pos + 1]
    p = pos + 2
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4 or p + n > end:
            raise ValueError("length")
        ln = int.from_bytes(data[p:p + n], "big")
        p += n
    if p + ln > end:
        raise ValueError("length")
    return tag, p, p + ln


def _der_key(data: bytes) -> dict[str, Any] | None:
    """PKCS#1, PKCS#8, SEC1 and DSA keys as the whole file; encrypted PKCS#8 by its EncryptedPrivateKeyInfo shape."""
    if serialization is None or len(data) < 16 or data[0] != 0x30:
        return None
    try:
        _, cs, ce = _tlv(data, 0, len(data))
    except ValueError:
        return None
    if ce != len(data):
        return None
    try:
        priv = serialization.load_der_private_key(data, password=None)
    except TypeError:  # the key needs a password: EncryptedPrivateKeyInfo ::= SEQUENCE { AlgorithmIdentifier, OCTET STRING }
        try:
            t1, s1, e1 = _tlv(data, cs, ce)
            t2, _, e2 = _tlv(data, e1, ce)
        except ValueError:
            return None
        if t1 != 0x30 or t2 != 0x04 or e2 != ce:
            return None
        return {"format": "DER", "label": "DER PRIVATE KEY", "encrypted": True, "key_alg": "encrypted",
                "key_size": None}
    except Exception:  # noqa: BLE001
        return None
    return _key_entry(priv, "DER", "DER PRIVATE KEY")


def _pkcs12(data: bytes) -> dict[str, Any] | None:
    """PKCS#12 (PFX) whose authenticated safe is data or encryptedData. A password-less container is opened and
    counted only if it holds a key; a password-protected one cannot be opened, so it is reported as an encrypted
    key container (its bags are not inspected)."""
    if pkcs12 is None or len(data) < 32 or data[0] != 0x30:
        return None
    try:
        _, cs, ce = _tlv(data, 0, len(data))
        if ce != len(data):
            return None
        t, vs, ve = _tlv(data, cs, ce)
        if t != 0x02 or data[vs:ve] != b"\x03":
            return None
        t, as_, _ = _tlv(data, ve, ce)
    except ValueError:
        return None
    if t != 0x30 or data[as_:as_ + len(OID_PKCS7_DATA)] not in (OID_PKCS7_DATA, OID_PKCS7_ENCRYPTED):
        return None
    for pw in (None, b""):
        try:
            key, _cert, _extra = pkcs12.load_key_and_certificates(data, pw)
        except Exception:  # noqa: BLE001
            continue
        if key is None:
            return None  # certificates only
        return _key_entry(key, "PKCS#12", "PKCS12")
    return {"format": "PKCS#12", "label": "PKCS12", "encrypted": True, "key_alg": "PKCS#12 (protected)",
            "key_size": None}


def _java_keystore(data: bytes) -> dict[str, Any] | None:
    """JKS (magic FEEDFEED) and JCEKS (magic CECECECE), version 1 or 2, parsed to the trailer. Counts private key
    entries (tag 1); trusted certificate entries are public and not reported. JCEKS secret-key entries (tag 3)
    stop the walk: their sealed objects are not parsed, so the count is a lower bound."""
    if len(data) < 16 or len(data) > MAX_BYTES:
        return None
    if data[:4] == b"\xfe\xed\xfe\xed":
        fmt, jceks = "JKS", False
    elif data[:4] == b"\xce\xce\xce\xce":
        fmt, jceks = "JCEKS", True
    else:
        return None
    ver, count = struct.unpack(">II", data[4:12])
    if ver not in (1, 2) or count > 1_000_000:
        return None
    pos, keys, complete = 12, 0, True

    def utf(p: int) -> int:
        if p + 2 > len(data):
            raise ValueError
        n = struct.unpack(">H", data[p:p + 2])[0]
        if p + 2 + n > len(data):
            raise ValueError
        return p + 2 + n

    def blob(p: int) -> int:
        if p + 4 > len(data):
            raise ValueError
        n = struct.unpack(">I", data[p:p + 4])[0]
        if n > len(data) or p + 4 + n > len(data):
            raise ValueError
        return p + 4 + n

    try:
        for _ in range(count):
            tag = struct.unpack(">I", data[pos:pos + 4])[0]
            pos += 4
            if tag not in (1, 2, 3):
                return None
            if tag == 3:
                complete = False
                break
            pos = utf(pos) + 8  # alias, creation time
            if tag == 1:
                keys += 1
                pos = blob(pos)  # protected key
                chain = struct.unpack(">I", data[pos:pos + 4])[0]
                pos += 4
                if chain > 1000:
                    return None
                for _c in range(chain):
                    pos = utf(pos)
                    pos = blob(pos)
            else:
                pos = utf(pos)
                pos = blob(pos)
    except (ValueError, struct.error):
        return None
    if complete and pos + 20 != len(data):  # SHA-1 integrity trailer
        return None
    if keys == 0:
        return None
    return {"format": fmt, "label": f"{fmt} KEYSTORE", "encrypted": False, "key_alg": f"{fmt} keystore "
            f"({keys} private key entr{'y' if keys == 1 else 'ies'})", "key_size": None, "entries": keys}


def _dropbear(data: bytes) -> dict[str, Any] | None:
    """dropbear host keys: a key type (an SSH name, or a 32-bit code) followed by length-prefixed integer fields
    that run to the end of the file. The file is a key only if the fields parse exactly to its end."""
    if len(data) < 16 or len(data) > (1 << 20):
        return None
    head = struct.unpack(">I", data[:4])[0]
    start, alg = None, None
    if 3 <= head <= 32 and data[4:4 + head] in DROPBEAR_NAMES:
        start, alg = 4 + head, DROPBEAR_NAMES[data[4:4 + head]]
    elif head in DROPBEAR_TYPES:
        start, alg = 4, DROPBEAR_TYPES[head]
    if start is None:
        return None
    fields: list[bytes] = []
    pos = start
    while pos < len(data):
        if len(fields) >= MAX_FIELDS or pos + 4 > len(data):
            return None
        n = struct.unpack(">I", data[pos:pos + 4])[0]
        if n == 0 or pos + 4 + n > len(data):
            return None
        fields.append(data[pos + 4:pos + 4 + n])
        pos += 4 + n
    # a named Ed25519 key is one field (the 64-byte seed and public key); integer keys need three or more fields
    if len(fields) < (1 if alg == "Ed25519" else 3):
        return None
    if alg == "Ed25519":
        return {"format": "dropbear", "label": "DROPBEAR KEY", "encrypted": False, "key_alg": alg, "key_size": 256}
    # the largest integer field gives the size (the modulus of an RSA key, the curve order of an EC key)
    bits = max(int.from_bytes(f, "big").bit_length() for f in fields)
    return {"format": "dropbear", "label": "DROPBEAR KEY", "encrypted": False, "key_alg": alg,
            "key_size": bits or None}


def _ppk(data: bytes) -> dict[str, Any] | None:
    m = PPK_RE.match(data[:256])
    if not m:
        return None
    head = data[:min(len(data), 1 << 20)]
    priv = re.search(rb"^Private-Lines: (\d+)\r?$", head, re.M)
    if not priv or int(priv.group(1)) == 0:
        return None  # a public key file
    enc = re.search(rb"^Encryption: (\S+)\r?$", head, re.M)
    protected = not enc or enc.group(1) != b"none"
    return {"format": "PuTTY", "label": "PUTTY PRIVATE KEY", "encrypted": protected,
            "key_alg": m.group(2).decode("ascii", "replace"), "key_size": None}


# --- OpenPGP ---------------------------------------------------------------------------------------------------

def _pgp_packets(data: bytes) -> tuple[list[tuple[int, bytes]], bool]:
    """(packets as (tag, body), whether the packets run exactly to the end of the data)."""
    out: list[tuple[int, bytes]] = []
    pos = 0
    try:
        while pos < len(data) and len(out) < MAX_FIELDS:
            b = data[pos]
            if not b & 0x80:
                break
            if b & 0x40:
                tag = b & 0x3F
                l0 = data[pos + 1]
                if l0 < 192:
                    ln, hdr = l0, 2
                elif l0 < 224:
                    ln, hdr = ((l0 - 192) << 8) + data[pos + 2] + 192, 3
                elif l0 == 255:
                    ln, hdr = struct.unpack(">I", data[pos + 2:pos + 6])[0], 6
                else:
                    break  # partial body lengths are not used for keys
            else:
                tag = (b >> 2) & 0x0F
                lt = b & 0x03
                if lt == 0:
                    ln, hdr = data[pos + 1], 2
                elif lt == 1:
                    ln, hdr = struct.unpack(">H", data[pos + 1:pos + 3])[0], 3
                elif lt == 2:
                    ln, hdr = struct.unpack(">I", data[pos + 1:pos + 5])[0], 5
                else:
                    ln, hdr = len(data) - pos - 1, 1
            if pos + hdr + ln > len(data):
                break
            out.append((tag, data[pos + hdr:pos + hdr + ln]))
            pos += hdr + ln
    except (IndexError, struct.error):
        pass
    return out, pos == len(data)


def _pgp_secret(body: bytes) -> dict[str, Any] | None:
    """Secret-key packet body (v3 or v4): public parameters, then the S2K usage octet (0 = unprotected)."""
    if len(body) < 8:
        return None
    ver = body[0]
    if ver == 3:
        off, algo = 8, body[7]
    elif ver == 4:
        off, algo = 6, body[5]
    else:
        return None
    alg = PGP_ALGS.get(algo)
    if alg is None:
        return None

    def mpi(o: int) -> tuple[int, int]:
        bits = int.from_bytes(body[o:o + 2], "big")
        if bits == 0 or bits > 16384:
            raise ValueError("mpi")
        end = o + 2 + (bits + 7) // 8
        if end > len(body):
            raise ValueError("mpi")
        return end, bits

    size: int | None = None
    curve_size = None
    try:
        o = off
        if algo in (1, 2, 3):
            o, size = mpi(o)
            o, _ = mpi(o)
        elif algo in (16, 17):
            o, size = mpi(o)  # p; ElGamal then g, y; DSA then q, g, y
            for _ in range(2 if algo == 16 else 3):
                o, _ = mpi(o)
        elif algo in (18, 19, 22):
            olen = body[o]
            oid = body[o + 1:o + 1 + olen]
            curve_size = CURVE_SIZES.get(oid)
            o = o + 1 + olen
            o, _ = mpi(o)
            if algo == 18:
                o += 1 + body[o]  # KDF parameters
        usage = body[o]
    except (ValueError, IndexError):
        return None
    if algo in (18, 19, 22) and curve_size:
        alg_name, size = f"{alg}-{curve_size[0]}", curve_size[1]
    else:
        alg_name = alg
    return {"encrypted": usage != 0, "key_alg": alg_name, "key_size": size}


def _pgp_keys(packets: list[tuple[int, bytes]], armored: bool) -> dict[str, Any] | None:
    for tag, body in packets:
        if tag in (5, 7):
            info = _pgp_secret(body)
            if info:
                return {"format": "OpenPGP" + (" armored" if armored else ""), "label": "PGP PRIVATE KEY BLOCK",
                        "public_fingerprint": None, **info}
    return None


def pgp_armored(body: bytes) -> dict[str, Any] | None:
    """Keys inside an ASCII-armoured block (the PEM-style text between the BEGIN and END lines)."""
    lines = body.decode("ascii", "replace").splitlines()
    if any(not ln.strip() for ln in lines):  # armour headers (Version:, Comment:) end at the blank line
        lines = lines[[i for i, ln in enumerate(lines) if not ln.strip()][0] + 1:]
    b64 = "".join(ln.strip() for ln in lines if ln.strip() and not ln.startswith("=") and ":" not in ln)
    try:
        raw = base64.b64decode(b64 + "=" * (-len(b64) % 4), validate=False)
    except ValueError:
        return None
    packets, _ = _pgp_packets(raw)
    return _pgp_keys(packets, armored=True)


def _pgp_binary(data: bytes) -> dict[str, Any] | None:
    if not data or not data[0] & 0x80:
        return None
    packets, whole = _pgp_packets(data)
    if not whole or not packets or packets[0][0] not in (5, 7):
        return None
    return _pgp_keys(packets, armored=False)


def whole_file_keys(data: bytes, name: str = "") -> list[dict[str, Any]]:
    """Private keys whose container is the whole of ``data`` (the first one found; ``name`` is informational).
    Certificates are not keys here and never match these containers."""
    if not data or len(data) > MAX_BYTES:
        return []
    checks = (
        lambda d: _pkcs12(d) if d[:1] == b"\x30" else None,
        lambda d: _der_key(d) if d[:1] == b"\x30" else None,
        lambda d: _java_keystore(d) if d[:4] in (b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce") else None,
        _ppk,
        _pgp_binary,
        _dropbear,
    )
    for check in checks:
        try:
            k = check(data)
        except Exception:  # noqa: BLE001 - a malformed container never stops the scan
            k = None
        if k:
            return [k]
    return []
