"""Android Verified Boot: the vbmeta structure and the footer that wraps a partition image.

AVB 1.x (libavb) appends to a partition image: padding, the dm-verity hash tree (system, vendor, ...) and its FEC
data, a vbmeta blob and a 64-byte footer at the very end. Removing everything after ``original_image_size`` leaves
the plain boot image, ext4, erofs or f2fs volume, which the engine then opens as usual.

Handlers:
  avb-footer   a file ending in an "AVBf" footer: the original image (name unchanged), the vbmeta blob
               (``vbmeta.img``); the hash tree and FEC data are named in the metadata and not copied
  avb-vbmeta   a vbmeta blob ("AVB0"): header, descriptors (property, hash, hashtree, kernel command line,
               chained partition), public key. The authentication hash is checked, the RSA signature is checked
               against the key embedded in the blob, hash descriptors and hash trees are re-computed over the
               image when the vbmeta sits in a footer (what agrees is reported as verified, never assumed)

Layout: AOSP ``external/avb`` ``libavb/avb_footer.h``, ``avb_vbmeta_image.h``, ``avb_descriptor.h``,
``avb_hash_descriptor.h``, ``avb_hashtree_descriptor.h``, ``avb_property_descriptor.h``,
``avb_chain_partition_descriptor.h``, ``avb_kernel_cmdline_descriptor.h`` (https://android.googlesource.com/platform/
external/avb/) and the dm-verity hash tree format (https://docs.kernel.org/admin-guide/device-mapper/verity.html).
All integers are big endian. Checked against ``avbtool info_image`` on images built with ``avbtool``.
"""

from __future__ import annotations

import hashlib
import struct
from typing import Any, BinaryIO

from ..base import ExtractContext, Handler, LimitExceeded, NotThisFormat, read_at

FOOTER_SIZE = 64
HEADER_SIZE = 256
MAX_BLOCK = 64 << 20  # auth + aux data of one vbmeta
MAX_DESCRIPTORS = 4096
MAX_VERIFY_BYTES = 4 << 30  # larger images are named, not re-hashed
ALGORITHMS = {
    0: ("NONE", None, 0), 1: ("SHA256_RSA2048", "sha256", 256), 2: ("SHA256_RSA4096", "sha256", 512),
    3: ("SHA256_RSA8192", "sha256", 1024), 4: ("SHA512_RSA2048", "sha512", 256),
    5: ("SHA512_RSA4096", "sha512", 512), 6: ("SHA512_RSA8192", "sha512", 1024),
}
DIGEST_INFO = {  # PKCS#1 v1.5 DigestInfo prefixes (RFC 8017, note 1)
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}
TAG_PROPERTY, TAG_HASHTREE, TAG_HASH, TAG_CMDLINE, TAG_CHAIN = 0, 1, 2, 3, 4
TAG_NAMES = {TAG_PROPERTY: "property", TAG_HASHTREE: "hashtree", TAG_HASH: "hash", TAG_CMDLINE: "kernel_cmdline",
             TAG_CHAIN: "chain_partition"}


def _cstr(b: bytes) -> str:
    return b.split(b"\x00", 1)[0].decode("utf-8", "replace")


def _text(b: bytes) -> str:
    return b.decode("utf-8", "replace")


# ------------------------------------------------------------------------ vbmeta parsing

def parse_header(buf: bytes) -> dict[str, Any] | None:
    """The 256-byte vbmeta header, or None when it is not a plausible one."""
    if len(buf) < HEADER_SIZE or buf[:4] != b"AVB0":
        return None
    (major, minor, auth_size, aux_size, algo, hash_off, hash_size, sig_off, sig_size, pk_off, pk_size, pkm_off,
     pkm_size, desc_off, desc_size, rollback, flags, rb_loc) = struct.unpack_from(">IIQQIQQQQQQQQQQQII", buf, 4)
    if major != 1 or algo not in ALGORITHMS or auth_size % 8 or aux_size % 8:
        return None
    if auth_size > MAX_BLOCK or aux_size > MAX_BLOCK:
        return None
    for off, size, limit in ((hash_off, hash_size, auth_size), (sig_off, sig_size, auth_size),
                             (pk_off, pk_size, aux_size), (pkm_off, pkm_size, aux_size),
                             (desc_off, desc_size, aux_size)):
        if off > limit or size > limit - off:
            return None
    return {"version": f"{major}.{minor}", "auth_size": auth_size, "aux_size": aux_size, "algorithm": algo,
            "hash": (hash_off, hash_size), "signature": (sig_off, sig_size), "public_key": (pk_off, pk_size),
            "public_key_metadata": (pkm_off, pkm_size), "descriptors": (desc_off, desc_size),
            "rollback_index": rollback, "flags": flags, "rollback_index_location": rb_loc,
            "release_string": _cstr(buf[128:176])}


def _parse_descriptor(tag: int, body: bytes) -> dict[str, Any] | None:
    """The fields of one descriptor body (the bytes after tag and length), or None when it is inconsistent."""
    try:
        if tag == TAG_PROPERTY:
            klen, vlen = struct.unpack_from(">QQ", body, 0)
            if 16 + klen + 1 + vlen + 1 > len(body):
                return None
            key = body[16:16 + klen]
            val = body[17 + klen:17 + klen + vlen]
            return {"type": "property", "key": _text(key), "value": _text(val)}
        if tag == TAG_HASHTREE:
            (ver, size, tree_off, tree_size, dbs, hbs, fec_roots, fec_off, fec_size) = struct.unpack_from(
                ">IQQQIIIQQ", body, 0)
            algo = _cstr(body[56:88])
            nlen, slen, dlen, flags = struct.unpack_from(">IIII", body, 88)
            at = 104 + 60
            if at + nlen + slen + dlen > len(body):
                return None
            return {"type": "hashtree", "dm_verity_version": ver, "image_size": size, "tree_offset": tree_off,
                    "tree_size": tree_size, "data_block_size": dbs, "hash_block_size": hbs,
                    "fec_num_roots": fec_roots, "fec_offset": fec_off, "fec_size": fec_size, "hash_algorithm": algo,
                    "flags": flags, "partition_name": _text(body[at:at + nlen]),
                    "salt": body[at + nlen:at + nlen + slen].hex(),
                    "root_digest": body[at + nlen + slen:at + nlen + slen + dlen].hex()}
        if tag == TAG_HASH:
            size = struct.unpack_from(">Q", body, 0)[0]
            algo = _cstr(body[8:40])
            nlen, slen, dlen, flags = struct.unpack_from(">IIII", body, 40)
            at = 56 + 60
            if at + nlen + slen + dlen > len(body):
                return None
            return {"type": "hash", "image_size": size, "hash_algorithm": algo, "flags": flags,
                    "partition_name": _text(body[at:at + nlen]), "salt": body[at + nlen:at + nlen + slen].hex(),
                    "digest": body[at + nlen + slen:at + nlen + slen + dlen].hex()}
        if tag == TAG_CMDLINE:
            flags, clen = struct.unpack_from(">II", body, 0)
            if 8 + clen > len(body):
                return None
            return {"type": "kernel_cmdline", "flags": flags, "cmdline": _text(body[8:8 + clen])}
        if tag == TAG_CHAIN:
            loc, nlen, klen, flags = struct.unpack_from(">IIII", body, 0)
            at = 16 + 60
            if at + nlen + klen > len(body):
                return None
            key = body[at + nlen:at + nlen + klen]
            return {"type": "chain_partition", "rollback_index_location": loc, "flags": flags,
                    "partition_name": _text(body[at:at + nlen]), "public_key_sha1": hashlib.sha1(key).hexdigest()}
    except struct.error:
        return None
    return {"type": TAG_NAMES.get(tag, f"tag{tag}")}


def parse_descriptors(blob: bytes) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    pos = 0
    while pos + 16 <= len(blob):
        tag, n = struct.unpack_from(">QQ", blob, pos)
        if n % 8 or pos + 16 + n > len(blob) or len(out) >= MAX_DESCRIPTORS:
            raise NotThisFormat("inconsistent AVB descriptor table")
        d = _parse_descriptor(tag, blob[pos + 16:pos + 16 + n])
        if d is None:
            raise NotThisFormat(f"inconsistent AVB descriptor (tag {tag})")
        out.append(d)
        pos += 16 + n
    if pos != len(blob):
        raise NotThisFormat("AVB descriptor table has a partial tail")
    return out


def _rsa_check(key: bytes, signature: bytes, digest: bytes, hash_name: str) -> bool | None:
    """Whether ``signature`` is a PKCS#1 v1.5 RSA (e = 65537) signature of ``digest`` under the AVB key blob."""
    if len(key) < 8:
        return None
    bits = struct.unpack_from(">I", key, 0)[0]
    nbytes = bits // 8
    if bits % 8 or nbytes < 64 or 8 + nbytes > len(key) or len(signature) != nbytes:
        return None
    n = int.from_bytes(key[8:8 + nbytes], "big")
    if n == 0:
        return None
    em = pow(int.from_bytes(signature, "big"), 65537, n).to_bytes(nbytes, "big")
    tail = DIGEST_INFO[hash_name] + digest
    want = b"\x00\x01" + b"\xff" * (nbytes - len(tail) - 3) + b"\x00" + tail
    return em == want


def parse_vbmeta(buf: bytes) -> dict[str, Any]:
    """Parse and check one vbmeta blob (``buf`` begins at "AVB0"). Raises NotThisFormat when it is not one."""
    h = parse_header(buf)
    if h is None:
        raise NotThisFormat("not an AVB vbmeta header")
    total = HEADER_SIZE + h["auth_size"] + h["aux_size"]
    if len(buf) < total:
        raise NotThisFormat("vbmeta blob is shorter than its header says")
    auth = buf[HEADER_SIZE:HEADER_SIZE + h["auth_size"]]
    aux = buf[HEADER_SIZE + h["auth_size"]:total]
    h["total"] = total
    h["algorithm_name"], hash_name, _ = ALGORITHMS[h["algorithm"]]
    h["descriptors_list"] = parse_descriptors(aux[h["descriptors"][0]:h["descriptors"][0] + h["descriptors"][1]])
    pk = aux[h["public_key"][0]:h["public_key"][0] + h["public_key"][1]]
    h["public_key_bytes"] = pk
    if pk:
        h["public_key_sha1"] = hashlib.sha1(pk).hexdigest()
    if hash_name is None:
        h["authentication"] = "none"
        return h
    digest = hashlib.new(hash_name, buf[:HEADER_SIZE] + aux).digest()
    stored = auth[h["hash"][0]:h["hash"][0] + h["hash"][1]]
    h["hash_ok"] = digest == stored
    sig = auth[h["signature"][0]:h["signature"][0] + h["signature"][1]]
    h["signature_ok"] = _rsa_check(pk, sig, digest, hash_name) if h["hash_ok"] else False
    return h


def summarize(h: dict[str, Any]) -> dict[str, Any]:
    """The JSON-friendly view of a parsed vbmeta that goes into the node metadata."""
    out: dict[str, Any] = {
        "version": h["version"], "algorithm": h["algorithm_name"], "rollback_index": h["rollback_index"],
        "flags": h["flags"], "release_string": h["release_string"], "size": h["total"],
        "descriptors": h["descriptors_list"],
    }
    if h["flags"] & 1:
        out["hashtree_disabled"] = True
    if h["flags"] & 2:
        out["verification_disabled"] = True
    if h["rollback_index_location"]:
        out["rollback_index_location"] = h["rollback_index_location"]
    if "public_key_sha1" in h:
        out["public_key_sha1"] = h["public_key_sha1"]
    if "hash_ok" in h:
        out["authentication_hash_ok"] = h["hash_ok"]
        out["signature_ok"] = h["signature_ok"]
    props = {d["key"]: d["value"] for d in h["descriptors_list"] if d["type"] == "property"}
    if props:
        out["properties"] = props
    return out


# ------------------------------------------------------------------ image verification

def _hash_image(f: BinaryIO, start: int, size: int, algo: str, salt: bytes, ctx: ExtractContext) -> bytes:
    hh = hashlib.new(algo, salt)
    f.seek(start)
    left = size
    while left > 0:
        ctx.check()
        b = f.read(min(1 << 20, left))
        if not b:
            raise OSError("image shorter than the descriptor says")
        hh.update(b)
        left -= len(b)
    return hh.digest()


def hashtree(f: BinaryIO, start: int, size: int, algo: str, salt: bytes, dbs: int, hbs: int,
             ctx: ExtractContext) -> tuple[bytes, bytes]:
    """(root digest, the whole tree as stored: top level first) of the dm-verity hash tree over ``size`` bytes."""
    dlen = hashlib.new(algo).digest_size
    if (1 << (dlen - 1).bit_length()) * 2 > hbs:
        raise NotThisFormat("hash block too small for the digest")
    level: list[bytes] = []
    f.seek(start)
    left = size
    while left > 0:
        ctx.check()
        b = f.read(min(dbs * 256, left))
        if not b:
            raise OSError("image shorter than the descriptor says")
        for i in range(0, len(b), dbs):
            blk = b[i:i + dbs].ljust(dbs, b"\x00")
            level.append(hashlib.new(algo, salt + blk).digest())
        left -= len(b)
    levels: list[bytes] = []
    slot = 1 << (dlen - 1).bit_length()  # dm-verity keeps each digest in a power-of-two slot (sha1: 20 -> 32)
    per = hbs // slot
    while True:
        data = b"".join(b"".join(d.ljust(slot, b"\x00") for d in level[i:i + per]).ljust(hbs, b"\x00")
                        for i in range(0, len(level), per))
        levels.append(data)
        if len(data) == hbs:
            return hashlib.new(algo, salt + data).digest(), b"".join(reversed(levels))
        level = [hashlib.new(algo, salt + data[i:i + hbs]).digest() for i in range(0, len(data), hbs)]


def verify_descriptors(f: BinaryIO, descs: list[dict[str, Any]], image_size: int, ctx: ExtractContext) -> dict[str, Any]:
    """Re-compute the hash and hashtree descriptors that describe this image; returns what each check found."""
    res: dict[str, Any] = {}
    for d in descs:
        if d["type"] not in ("hash", "hashtree") or d["image_size"] != image_size:
            continue
        if image_size > MAX_VERIFY_BYTES:
            res[d["type"]] = "not checked (image too large)"
            continue
        algo = d["hash_algorithm"]
        try:
            salt = bytes.fromhex(d["salt"])
            if d["type"] == "hash":
                got = _hash_image(f, 0, image_size, algo, salt, ctx).hex()
                res["hash"] = "verified" if got == d["digest"] else "MISMATCH"
            else:
                dbs, hbs = d["data_block_size"], d["hash_block_size"]
                if dbs < 512 or hbs < 512 or dbs & (dbs - 1) or hbs & (hbs - 1) or dbs > 1 << 20 or hbs > 1 << 20:
                    continue
                root, tree = hashtree(f, 0, image_size, algo, salt, dbs, hbs, ctx)
                ok = root.hex() == d["root_digest"]
                f.seek(d["tree_offset"])
                res["hashtree"] = ("verified" if ok and f.read(len(tree)) == tree else
                                   "root digest verified; stored tree differs" if ok else "MISMATCH")
        except (ValueError, OSError, NotThisFormat):
            res[d["type"]] = "not checked"
    return res


# ---------------------------------------------------------------------------- handlers

class AvbVbmeta(Handler):
    name = "avb-vbmeta"
    fmt = "avb-vbmeta"
    magics = [(0, b"AVB0")]
    priority = 60

    def probe(self, f, offset, size):
        h = parse_header(read_at(f, offset, HEADER_SIZE))
        if h is None:
            return None
        total = HEADER_SIZE + h["auth_size"] + h["aux_size"]
        if offset + total > size:
            return None
        return self.match(offset, total)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            h = parse_header(read_at(f, offset, HEADER_SIZE))
            if h is None:
                raise NotThisFormat("bad vbmeta header")
            total = HEADER_SIZE + h["auth_size"] + h["aux_size"]
            buf = read_at(f, offset, total)
        v = parse_vbmeta(buf)
        ctx.meta["avb"] = summarize(v)
        ctx.consumed = v["total"]
        if v.get("public_key_bytes"):
            ctx.add_file("public_key.bin", v["public_key_bytes"])
        if v.get("hash_ok") is False:
            ctx.warn("avb: the authentication hash does not match the vbmeta contents")
        elif v.get("signature_ok") is False:
            ctx.warn("avb: the signature does not verify under the embedded public key")
        if not v.get("public_key_bytes"):
            ctx.meta["opened_empty"] = True  # the descriptors are in the summary; no key, so no member to list


class AvbFooter(Handler):
    name = "avb-footer"
    fmt = "avb-footer"
    magics: list = []
    tail_magics = [(FOOTER_SIZE, b"AVBf")]
    carvable = False
    uses_source_name = True
    priority = 80  # above the file system or boot image it wraps (those are at 70 at most): the footer must be taken off first

    @staticmethod
    def _footer(f: BinaryIO, size: int) -> dict[str, int] | None:
        if size < FOOTER_SIZE + HEADER_SIZE:
            return None
        ft = read_at(f, size - FOOTER_SIZE, FOOTER_SIZE)
        if ft[:4] != b"AVBf":
            return None
        major, minor, orig, vb_off, vb_size = struct.unpack_from(">IIQQQ", ft, 4)
        if major != 1 or orig == 0 or orig > size - FOOTER_SIZE or vb_off < orig or vb_size < HEADER_SIZE:
            return None
        if vb_off + vb_size > size - FOOTER_SIZE or vb_size > 2 * MAX_BLOCK:
            return None
        if read_at(f, vb_off, 4) != b"AVB0":
            return None
        return {"major": major, "minor": minor, "original_size": orig, "vbmeta_offset": vb_off,
                "vbmeta_size": vb_size}

    def probe(self, f, offset, size):
        if offset != 0:
            return None
        ft = self._footer(f, size)
        if ft is None or parse_header(read_at(f, ft["vbmeta_offset"], HEADER_SIZE)) is None:
            return None
        return self.match(0, size, original_size=ft["original_size"])

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            ft = self._footer(f, size)
            if ft is None:
                raise NotThisFormat("no valid AVB footer")
            blob = read_at(f, ft["vbmeta_offset"], ft["vbmeta_size"])
            v = parse_vbmeta(blob)
            orig = ft["original_size"]
            name = m.info.get("src_name") or "image.img"
            if orig > ctx.limits.max_file_bytes or orig > ctx.budget_bytes - ctx.bytes_written:
                raise LimitExceeded(f"AVB image of {orig} bytes exceeds the output budget")
            info = {"footer_version": f"{ft['major']}.{ft['minor']}", "original_image_size": orig,
                    "vbmeta_offset": ft["vbmeta_offset"], "vbmeta_size": ft["vbmeta_size"],
                    "stripped_bytes": size - orig, "vbmeta": summarize(v)}
            checks = verify_descriptors(f, v["descriptors_list"], orig, ctx)
            if checks:
                info["checks"] = checks
            for what, res in checks.items():
                if res == "MISMATCH":
                    ctx.warn(f"avb: the {what} descriptor does not match the image contents")
            for d in v["descriptors_list"]:
                if d["type"] == "hashtree":
                    info["hashtree"] = {"offset": d["tree_offset"], "size": d["tree_size"],
                                        "fec_offset": d["fec_offset"], "fec_size": d["fec_size"]}
            f.seek(0)
            ctx.add_file(name, f, length=orig, meta={"avb_original": True})
            ctx.add_file("vbmeta.img", blob)
            ctx.meta["avb"] = info
            ctx.consumed = size


HANDLERS = [AvbVbmeta, AvbFooter]
