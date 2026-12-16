"""Android zip packages read for what they carry beyond their members: APK signing blocks, APEX manifests, fastboot
factory/flashall archives.

The members are extracted by the ordinary zip handler (this class derives from it and runs first, at a higher
priority, only for a whole-file zip that has something to report). On top of that it records, in the format
information:

* **APK Signature Scheme v2 / v3 / v3.1 block** (the "APK Sig Block 42" structure between the last entry and the
  central directory): the id-value pairs it holds (known ids named, others listed), each signer's certificate chain
  (emitted as ``apk-signing-block/<scheme>-signer<N>-cert<M>.der``, SHA-256 and subject recorded), digests,
  signature algorithms, SDK range and the v3 attributes. Two checks run: the **chunked content digest** (1 MiB
  chunks over entries, central directory and the end record with its directory offset replaced, as the scheme
  defines) is recomputed and compared with the signed digest, and each **signature** is verified under the signer's
  public key when the ``cryptography`` package is present. A mismatch is a warning: the archive was changed after it
  was signed. Source: https://source.android.com/docs/security/features/apksigning/v2 and
  https://source.android.com/docs/security/features/apksigning/v3 (layout, algorithm ids, digest construction).
* **APEX** (``apex_manifest.pb``): name, version, version name and native-library lists from the protobuf manifest
  (field numbers of ``system/apex/proto/apex_manifest.proto``); CAPEX (a ``original_apex`` member) is named.
* **OTA packages** (``META-INF/com/android/metadata``): full or incremental, the build installed (``post-build``,
  timestamp, security patch level) and, for an incremental package, the build and devices it applies to.
* **fastboot packages** (``android-info.txt``): the board and bootloader/baseband requirements, the flash scripts
  and the ``*.img`` / inner ``image-*.zip`` names of a factory-image or ``flashall`` archive.

The v4 scheme (``.idsig`` files) has no magic and is not recognised; verity-chunked digests (content digest id 3)
are named and not recomputed.
"""

from __future__ import annotations

import hashlib
import struct
import zipfile
from typing import Any, BinaryIO

from ..base import ExtractContext, Handler, NotThisFormat, read_at
from .archives import Zip

SIG_MAGIC = b"APK Sig Block 42"
EOCD = b"PK\x05\x06"
MAX_BLOCK = 64 << 20
MAX_VALUE = 8 << 20
MAX_VERIFY_BYTES = 4 << 30
CHUNK = 1 << 20

PAIR_NAMES = {0x7109871A: "v2", 0xF05368C0: "v3", 0x1B93AD61: "v3.1", 0x42726577: "verity-padding",
              0x6DFF800D: "source-stamp", 0x6DFF800E: "source-stamp-v2", 0x2146444E: "store-metadata",
              0x504B4453: "dependency-info", 0x71777777: "channel-info"}
ALGOS = {0x0101: "rsa-pss-sha256", 0x0102: "rsa-pss-sha512", 0x0103: "rsa-pkcs1-sha256", 0x0104: "rsa-pkcs1-sha512",
         0x0201: "ecdsa-sha256", 0x0202: "ecdsa-sha512", 0x0301: "dsa-sha256", 0x0421: "verity-rsa-pkcs1-sha256",
         0x0423: "verity-ecdsa-sha256", 0x0425: "verity-dsa-sha256"}
# signature algorithm -> content digest algorithm (1 chunked sha256, 2 chunked sha512, 3 verity sha256)
CONTENT_DIGEST = {0x0101: 1, 0x0102: 2, 0x0103: 1, 0x0104: 2, 0x0201: 1, 0x0202: 2, 0x0301: 1,
                  0x0421: 3, 0x0423: 3, 0x0425: 3}
DIGEST_NAMES = {1: "chunked-sha256", 2: "chunked-sha512", 3: "verity-sha256"}
V3_ATTRS = {0x3BA06F8C: "proof-of-rotation", 0x9D6303F7: "rotation-min-sdk-version"}


# ----------------------------------------------------------------------------------------------- locating

def _eocd(f: BinaryIO, size: int) -> tuple[int, int, int] | None:
    """(end record position, central directory size, central directory offset) of a whole-file zip."""
    tail = read_at(f, max(0, size - 65557), 65557)
    i = tail.rfind(EOCD)
    while i != -1:
        if i + 22 <= len(tail):
            cd_size, cd_off, clen = struct.unpack_from("<IIH", tail, i + 12)
            at = size - len(tail) + i
            if cd_off != 0xFFFFFFFF and at + 22 + clen == size and cd_off + cd_size <= at:
                return at, cd_size, cd_off
        i = tail.rfind(EOCD, 0, i)
    return None


def find_block(f: BinaryIO, cd_off: int) -> tuple[int, int] | None:
    """(start, size of the pair area + 8) of the signing block that ends at the central directory."""
    if cd_off < 32:
        return None
    foot = read_at(f, cd_off - 24, 24)
    if len(foot) != 24 or foot[8:] != SIG_MAGIC:
        return None
    size2 = struct.unpack_from("<Q", foot, 0)[0]
    start = cd_off - size2 - 8
    if size2 < 24 or size2 > MAX_BLOCK or start < 0:
        return None
    if struct.unpack("<Q", read_at(f, start, 8))[0] != size2:
        return None
    return start, size2 + 8


# ----------------------------------------------------------------------------------------------- parsing

class _R:
    """A bounds-checked reader over length-prefixed little-endian data."""

    def __init__(self, buf: bytes):
        self.b, self.p = buf, 0

    def u32(self) -> int:
        if self.p + 4 > len(self.b):
            raise ValueError("short")
        v = struct.unpack_from("<I", self.b, self.p)[0]
        self.p += 4
        return v

    def lp(self) -> bytes:
        n = self.u32()
        if self.p + n > len(self.b):
            raise ValueError("length past the end")
        v = self.b[self.p:self.p + n]
        self.p += n
        return v

    def more(self) -> bool:
        return self.p < len(self.b)


def _seq(buf: bytes) -> list[bytes]:
    r, out = _R(buf), []
    while r.more():
        out.append(r.lp())
    return out


def parse_signer(raw: bytes, v3: bool) -> dict[str, Any]:
    r = _R(raw)
    signed = r.lp()
    sdk: tuple[int, int] | None = None
    if v3:
        sdk = (r.u32(), r.u32())
    sigs = []
    for item in _seq(r.lp()):
        ir = _R(item)
        sigs.append((ir.u32(), ir.lp()))
    pub = r.lp()
    sr = _R(signed)
    digests = []
    for item in _seq(sr.lp()):
        ir = _R(item)
        digests.append((ir.u32(), ir.lp()))
    certs = _seq(sr.lp())
    if v3:
        sr.u32(), sr.u32()
    attrs: list[int] = []
    if sr.more():
        for item in _seq(sr.lp()):
            attrs.append(_R(item).u32())
    return {"signed": signed, "sdk": sdk, "sigs": sigs, "pub": pub, "digests": digests, "certs": certs,
            "attrs": attrs}


def _cert_info(der: bytes) -> dict[str, Any]:
    info: dict[str, Any] = {"sha256": hashlib.sha256(der).hexdigest(), "size": len(der)}
    try:
        from cryptography import x509
        c = x509.load_der_x509_certificate(der)
        info["subject"] = c.subject.rfc4514_string()
        info["issuer"] = c.issuer.rfc4514_string()
        info["not_before"] = c.not_valid_before_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        info["not_after"] = c.not_valid_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        info["serial"] = f"{c.serial_number:x}"
    except Exception:  # noqa: BLE001 - optional detail: the fingerprint stays
        pass
    return info


def _key_of_cert(der: bytes) -> bytes | None:
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization as ser
        return x509.load_der_x509_certificate(der).public_key().public_bytes(
            ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)
    except Exception:  # noqa: BLE001
        return None


def verify_signature(algo: int, pub: bytes, data: bytes, sig: bytes) -> bool | None:
    """True / False, or None when the algorithm or the ``cryptography`` package is not available."""
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes, serialization as ser
        from cryptography.hazmat.primitives.asymmetric import dsa, ec, padding
        key = ser.load_der_public_key(pub)
        h = hashes.SHA512() if algo in (0x0102, 0x0104, 0x0202) else hashes.SHA256()
        try:
            if algo in (0x0101, 0x0102):
                key.verify(sig, data, padding.PSS(mgf=padding.MGF1(h), salt_length=h.digest_size), h)
            elif algo in (0x0103, 0x0104, 0x0421):
                key.verify(sig, data, padding.PKCS1v15(), h)
            elif algo in (0x0201, 0x0202, 0x0423) and isinstance(key, ec.EllipticCurvePublicKey):
                key.verify(sig, data, ec.ECDSA(h))
            elif algo in (0x0301, 0x0425) and isinstance(key, dsa.DSAPublicKey):
                key.verify(sig, data, h)
            else:
                return None
        except InvalidSignature:
            return False
        return True
    except Exception:  # noqa: BLE001 - no library, or a key it cannot load
        return None


# ----------------------------------------------------------------------------------------------- digests

def content_digest(f: BinaryIO, sections: list[tuple[int, int]], eocd_at: int, new_cd_off: int, algo: int,
                   ctx: ExtractContext) -> bytes:
    """The chunked content digest of the zip with the central directory offset in its end record set to
    ``new_cd_off`` (the start of the signing block)."""
    h = hashlib.sha512 if algo == 2 else hashlib.sha256
    digests: list[bytes] = []
    for start, end in sections:
        pos = start
        while pos < end:
            ctx.check()
            chunk = read_at(f, pos, min(CHUNK, end - pos))
            if len(chunk) != min(CHUNK, end - pos):
                raise ValueError("short read")
            if start <= eocd_at < end and pos == start:
                b = bytearray(chunk)
                b[16:20] = struct.pack("<I", new_cd_off)
                chunk = bytes(b)
            digests.append(h(b"\xa5" + struct.pack("<I", len(chunk)) + chunk).digest())
            pos += len(chunk)
    return h(b"\x5a" + struct.pack("<I", len(digests)) + b"".join(digests)).digest()


def _pairs(f: BinaryIO, start: int, total: int) -> list[tuple[int, int, int]]:
    """(id, value offset, value length) of every pair of the block."""
    out: list[tuple[int, int, int]] = []
    pos, end = start + 8, start + total - 24
    while pos + 12 <= end:
        n = struct.unpack("<Q", read_at(f, pos, 8))[0]
        if n < 4 or pos + 8 + n > end:
            raise ValueError("pair length past the block")
        pid = struct.unpack("<I", read_at(f, pos + 8, 4))[0]
        out.append((pid, pos + 12, n - 4))
        pos += 8 + n
    return out


def _signer_record(scheme: str, idx: int, s: dict[str, Any], certs: list[dict[str, Any]]) -> dict[str, Any]:
    rec: dict[str, Any] = {"scheme": scheme, "index": idx, "certificates": certs,
                           "signature_algorithms": [ALGOS.get(a, f"{a:#06x}") for a, _ in s["sigs"]],
                           "content_digests": [DIGEST_NAMES.get(a, f"{a:#x}") if a < 16 else ALGOS.get(a, f"{a:#06x}")
                                               for a, _ in s["digests"]]}
    if s["sdk"]:
        rec["min_sdk"], rec["max_sdk"] = s["sdk"][0], s["sdk"][1]
    if s["attrs"]:
        rec["attributes"] = [V3_ATTRS.get(a, f"{a:#x}") for a in s["attrs"]]
    return rec


def _check_signer(f: BinaryIO, s: dict[str, Any], rec: dict[str, Any], layout: dict[str, int],
                  cache: dict[int, bytes], ctx: ExtractContext, verify_digest: bool) -> None:
    """Signature and digest checks of one signer (results in ``rec['checks']``)."""
    checks: dict[str, str] = {}
    sig_results = {verify_signature(a, s["pub"], s["signed"], sg) for a, sg in s["sigs"]}
    checks["signature"] = ("not checked" if sig_results == {None} or not sig_results else
                           "verified" if sig_results == {True} else "MISMATCH")
    if s["certs"]:
        key = _key_of_cert(s["certs"][0])
        if key is not None:
            checks["key_matches_certificate"] = "verified" if key == s["pub"] else "MISMATCH"
    results = []
    for dalgo, dval in s["digests"]:
        calgo = CONTENT_DIGEST.get(dalgo)
        if calgo not in (1, 2) or not verify_digest:
            results.append("not checked")
            continue
        if calgo not in cache:
            cache[calgo] = content_digest(f, layout["sections"], layout["eocd"], layout["block"], calgo, ctx)
        results.append("verified" if cache[calgo] == dval else "MISMATCH")
    checks["content_digest"] = ("MISMATCH" if "MISMATCH" in results else
                                "verified" if results and set(results) == {"verified"} else "not checked")
    rec["checks"] = checks


def inspect_block(f: BinaryIO, size: int, ctx: ExtractContext | None) -> dict[str, Any] | None:
    e = _eocd(f, size)
    if e is None:
        return None
    eocd_at, cd_size, cd_off = e
    blk = find_block(f, cd_off)
    if blk is None:
        return None
    start, total = blk
    info: dict[str, Any] = {"block_offset": start, "block_size": total, "pairs": [], "schemes": [],
                       "signers": []}
    layout = {"sections": [(0, start), (cd_off, eocd_at), (eocd_at, size)], "eocd": eocd_at, "block": start}
    verify = size <= MAX_VERIFY_BYTES
    cache: dict[int, bytes] = {}
    signers: list[dict[str, Any]] = []
    certs_out: list[tuple[str, bytes]] = []
    try:
        pairs = _pairs(f, start, total)
    except ValueError as exc:
        info["error"] = str(exc)
        return info
    for pid, voff, vlen in pairs:
        name = PAIR_NAMES.get(pid, f"{pid:#x}")
        info["pairs"].append({"id": f"{pid:#x}", "name": name, "size": vlen})
        if pid not in (0x7109871A, 0xF05368C0, 0x1B93AD61) or vlen > MAX_VALUE:
            continue
        try:
            for i, raw in enumerate(_seq(_R(read_at(f, voff, vlen)).lp())):
                s = parse_signer(raw, pid != 0x7109871A)
                certs = []
                for j, der in enumerate(s["certs"]):
                    certs.append(_cert_info(der))
                    certs_out.append((f"{name}-signer{i}-cert{j}.der", der))
                rec = _signer_record(name, i, s, certs)
                if ctx is not None:
                    _check_signer(f, s, rec, layout, cache, ctx, verify)
                signers.append(rec)
        except ValueError:
            info.setdefault("errors", []).append(f"{name} block is malformed")
    info["schemes"] = sorted({r["scheme"] for r in signers})
    info["signers"] = signers
    info["_certs"] = certs_out
    return info


# ----------------------------------------------------------------------------------------------- APEX, fastboot

def _pb(buf: bytes) -> list[tuple[int, Any]]:
    out, p = [], 0
    while p < len(buf):
        key, p = _varint(buf, p)
        num, wt = key >> 3, key & 7
        if wt == 0:
            v, p = _varint(buf, p)
        elif wt == 2:
            n, p = _varint(buf, p)
            if p + n > len(buf):
                raise ValueError("length past the end")
            v, p = buf[p:p + n], p + n
        elif wt in (1, 5):
            n = 8 if wt == 1 else 4
            if p + n > len(buf):
                raise ValueError("short")
            v, p = buf[p:p + n], p + n
        else:
            raise ValueError("unsupported wire type")
        out.append((num, v))
    return out


def _varint(buf: bytes, p: int) -> tuple[int, int]:
    v = shift = 0
    while p < len(buf) and shift < 70:
        b = buf[p]
        p += 1
        v |= (b & 0x7F) << shift
        if not b & 0x80:
            return v, p
        shift += 7
    raise ValueError("bad varint")


def parse_apex_manifest(buf: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {}
    names = {1: "name", 3: "pre_install_hook", 4: "post_install_hook", 5: "version_name"}
    lists = {7: "provide_native_libs", 8: "require_native_libs", 9: "jni_libs", 10: "require_shared_apex_libs"}
    for num, v in _pb(buf):
        if num in names and isinstance(v, bytes):
            out[names[num]] = v.decode("utf-8", "replace")
        elif num == 2 and isinstance(v, int):
            out["version"] = v
        elif num == 6 and isinstance(v, int):
            out["no_code"] = bool(v)
        elif num in lists and isinstance(v, bytes):
            out.setdefault(lists[num], []).append(v.decode("utf-8", "replace"))
    return out


def parse_android_info(text: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip().replace("require ", "require-")
        out[key] = [v.strip() for v in val.split("|") if v.strip()]
    return out


OTA_METADATA = "META-INF/com/android/metadata"
OTA_KEEP = ("ota-type", "ota-wipe", "ota-downgrade", "ota-required-cache", "post-build", "post-build-incremental",
            "post-sdk-level", "post-security-patch-level", "post-timestamp", "pre-build", "pre-build-incremental",
            "pre-device")


def parse_ota_metadata(text: str, names: list[str]) -> dict[str, Any]:
    """``META-INF/com/android/metadata`` (key=value lines): what the package installs and what it needs installed.

    An incremental package names the build it applies to (``pre-build``); a full one does not. Source:
    ``build/make/tools/releasetools/ota_utils.py`` (``BuildInfo`` / ``GetPackageMetadata``)."""
    kv: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, val = line.partition("=")
        if sep and key.strip():
            kv[key.strip()] = val.strip()
    out: dict[str, Any] = {k: kv[k] for k in OTA_KEEP if k in kv}
    out["incremental"] = "pre-build" in kv or "pre-build-incremental" in kv
    out["property_files"] = sorted(k for k in kv if k.endswith("property-files"))
    out["payload"] = "payload.bin" in names
    if "pre-device" in kv:
        out["pre_devices"] = [d for d in kv["pre-device"].split(",") if d]
    return out


def _member(zf: zipfile.ZipFile, name: str, cap: int) -> bytes | None:
    zi = zf.NameToInfo.get(name)
    if zi is None or zi.file_size > cap or zi.flag_bits & 1:
        return None
    try:
        return zf.read(zi)
    except Exception:  # noqa: BLE001
        return None


def package_facts(zf: zipfile.ZipFile) -> dict[str, Any]:
    """APEX / CAPEX / fastboot facts from the member names and the small manifest members."""
    names = zf.namelist()
    out: dict[str, Any] = {}
    if "apex_manifest.pb" in zf.NameToInfo:
        apex: dict[str, Any] = {"kind": "capex" if "original_apex" in zf.NameToInfo else "apex"}
        raw = _member(zf, "apex_manifest.pb", MAX_VALUE)
        if raw is not None:
            try:
                apex.update(parse_apex_manifest(raw))
            except ValueError:
                apex["manifest"] = "unreadable"
        pub = _member(zf, "apex_pubkey", 1 << 16)
        if pub:
            apex["pubkey_sha256"] = hashlib.sha256(pub).hexdigest()
        out["apex"] = apex
    ota = _member(zf, OTA_METADATA, 1 << 20)
    if ota is not None:
        out["ota_package"] = parse_ota_metadata(ota.decode("utf-8", "replace"), names)
    if "android-info.txt" in zf.NameToInfo:
        fb: dict[str, Any] = {}
        raw = _member(zf, "android-info.txt", 1 << 16)
        if raw is not None:
            fb["android_info"] = parse_android_info(raw.decode("utf-8", "replace"))
        fb["images"] = sorted(n for n in names if n.endswith(".img") and "/" not in n)
        fb["inner_archives"] = sorted(n for n in names if n.endswith(".zip") and "/" not in n)
        fb["scripts"] = sorted(n for n in names if n.startswith("flash-") and "/" not in n)
        fb["kind"] = "factory-images" if fb["inner_archives"] or fb["scripts"] else "flashall"
        out["fastboot"] = fb
    return out


def _wanted(f: BinaryIO, size: int) -> bool:
    if _eocd(f, size) is not None:
        e = _eocd(f, size)
        if e and find_block(f, e[2]) is not None:
            return True
    try:
        zf = zipfile.ZipFile(f)
    except Exception:  # noqa: BLE001
        return False
    return any(n in zf.NameToInfo for n in ("apex_manifest.pb", "android-info.txt", OTA_METADATA))


class AndroidZip(Zip):
    name = "android-zip"
    fmt = "zip"
    priority = 70

    def probe(self, f, offset, size):
        m = super().probe(f, offset, size)
        if m is None or offset != 0 or not _wanted(f, size):
            return None
        return self.match(offset, None)

    def measure(self, f, offset, size):
        return Zip.measure(self, f, offset, size)

    def extract(self, src, offset, length, ctx, m):
        super().extract(src, offset, length, ctx, m)
        size = src.stat().st_size
        if offset != 0 or (length not in (None, size)):
            return
        with open(src, "rb") as f:
            blk = inspect_block(f, size, ctx)
            if blk is not None:
                certs = blk.pop("_certs", [])
                ctx.meta["apk_signing"] = blk
                for rel, der in certs:
                    ctx.add_file(f"apk-signing-block/{rel}", der)
                for rec in blk.get("signers", []):
                    for what, res in rec.get("checks", {}).items():
                        if res == "MISMATCH":
                            ctx.warn(f"apk signing: the {rec['scheme']} signer {rec['index']} {what} does not "
                                     "verify (the archive may have been changed after signing)")
            try:
                with zipfile.ZipFile(f) as zf:
                    ctx.meta.update(package_facts(zf))
            except (zipfile.BadZipFile, OSError, ValueError, NotThisFormat):
                pass


HANDLERS = [AndroidZip]
