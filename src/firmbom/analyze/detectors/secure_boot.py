"""Secure-boot metadata: Android Verified Boot (AVB 2.0) and U-Boot FIT signing.

FIT images report how many images/configurations carry hash and signature nodes, the signature
algorithms and key-name hints; a U-Boot control DTB with ``/signature/key-*`` nodes reports its
verification keys and whether any is ``required``.

``vbmeta`` structures (a ``vbmeta*.img`` partition, or embedded through an ``AVBf`` footer at the end of a
partition image) are reported as firmware components with the signing algorithm, rollback index, the
disabled-verification flags and the SHA-256 of the signing public key, so a reviewer can see whether
verified boot is enforced and which key signs the image. Layout: libavb ``AvbVBMetaImageHeader`` (256 bytes,
big-endian) and ``AvbFooter`` (64 bytes at the end of the partition).
"""

from __future__ import annotations

import hashlib
import struct

from ...model import Candidate, Evidence
from ._util import item

HDR = 256
FOOTER = 64
MAX_VBMETA = 1 << 20
ALGORITHMS = {0: "NONE", 1: "SHA256_RSA2048", 2: "SHA256_RSA4096", 3: "SHA256_RSA8192",
              4: "SHA512_RSA2048", 5: "SHA512_RSA4096", 6: "SHA512_RSA8192"}
FLAG_HASHTREE_DISABLED = 1
FLAG_VERIFICATION_DISABLED = 2


def parse_vbmeta(buf: bytes) -> dict | None:
    if len(buf) < HDR or buf[:4] != b"AVB0":
        return None
    (major, minor, auth_size, aux_size, alg, _ho, _hs, _so, sig_size, pk_off, pk_size, _pmo, _pms, _do, _ds,
     rollback, flags, rb_loc) = struct.unpack_from(">IIQQIQQQQQQQQQQQII", buf, 4)
    release = buf[128:176].split(b"\0", 1)[0].decode("ascii", "replace").strip()
    info = {"libavb": f"{major}.{minor}", "algorithm": ALGORITHMS.get(alg, f"unknown-{alg}"),
            "rollback_index": rollback, "rollback_location": rb_loc, "flags": flags, "release": release,
            "signed": alg != 0 and sig_size > 0}
    pk_start = HDR + auth_size + pk_off
    if pk_size and pk_start + pk_size <= len(buf):
        info["public_key_sha256"] = hashlib.sha256(buf[pk_start:pk_start + pk_size]).hexdigest()
    return info


def _read_vbmeta(path, size: int) -> tuple[int, dict] | None:
    try:
        with open(path, "rb") as f:
            head = f.read(4)
            if head == b"AVB0":
                f.seek(0)
                info = parse_vbmeta(f.read(MAX_VBMETA))
                return (0, info) if info else None
            if size < FOOTER + HDR:
                return None
            f.seek(size - FOOTER)
            foot = f.read(FOOTER)
            if foot[:4] != b"AVBf":
                return None
            _maj, _min, _orig, vb_off, vb_size = struct.unpack_from(">IIQQQ", foot, 4)
            if vb_off + min(vb_size, MAX_VBMETA) > size:
                return None
            f.seek(vb_off)
            info = parse_vbmeta(f.read(min(vb_size, MAX_VBMETA)))
            return (vb_off, info) if info else None
    except (OSError, struct.error):
        return None


def _str(v: bytes | None) -> str:
    return "" if v is None else v.split(b"\x00", 1)[0].decode("utf-8", "replace")


def fit_signing(root) -> dict | None:
    """Signing facts of a FIT image (``/images`` + ``/configurations``) or of a U-Boot control DTB that
    carries verification keys (``/signature/key-*``). None when the tree has neither."""
    images = root.child("images")
    sig_keys = root.child("signature")
    if images is None and sig_keys is None:
        return None
    info: dict = {"kind": "fit" if images is not None else "verifier-dtb"}
    if images is not None:
        hashed = signed_img = 0
        algos: set[str] = set()
        hints: set[str] = set()
        for img in images.children:
            subs = [c for c in img.children]
            if any(c.name.startswith("hash") for c in subs):
                hashed += 1
            for c in subs:
                if c.name.startswith("signature"):
                    signed_img += 1
                    algos.add(_str(c.props.get("algo")))
                    hints.add(_str(c.props.get("key-name-hint")))
        confs = root.child("configurations")
        conf_nodes = confs.children if confs is not None else []
        signed_conf = 0
        for conf in conf_nodes:
            sigs = [c for c in conf.children if c.name.startswith("signature")]
            if sigs:
                signed_conf += 1
            for c in sigs:
                algos.add(_str(c.props.get("algo")))
                hints.add(_str(c.props.get("key-name-hint")))
        info.update(images=len(images.children), hashed_images=hashed, signed_images=signed_img,
                    configurations=len(conf_nodes), signed_configurations=signed_conf)
        info["algorithms"] = sorted(a for a in algos if a)
        info["key_hints"] = sorted(h for h in hints if h)
    if sig_keys is not None:
        keys = [k for k in sig_keys.children if k.name.startswith("key")]
        info["verification_keys"] = sorted(
            f"{_str(k.props.get('key-name-hint')) or k.name} ({_str(k.props.get('algo')) or '?'}"
            f", required={_str(k.props.get('required')) or 'no'})" for k in keys)
    return info


def _fit_candidate(n, info: dict) -> Candidate:
    props: dict[str, str] = {}
    weak: list[str] = []
    if info["kind"] == "fit":
        props["firmbom:fit_images"] = (f"{info['images']} images, {info['hashed_images']} hashed, "
                                       f"{info['signed_images']} signed")
        props["firmbom:fit_configurations"] = f"{info['configurations']} configurations, " \
                                              f"{info['signed_configurations']} signed"
        if info["algorithms"]:
            props["firmbom:fit_signature_algorithms"] = ", ".join(info["algorithms"])
        if info["key_hints"]:
            props["firmbom:fit_key_name_hints"] = ", ".join(info["key_hints"])
        if not info["signed_images"] and not info["signed_configurations"]:
            weak.append("FIT image not signed")
        elif info["configurations"] and info["signed_configurations"] < info["configurations"]:
            weak.append("unsigned FIT configurations")
        for a in info["algorithms"]:
            if a.startswith(("md5", "sha1")) or a.endswith(("rsa1024",)):
                weak.append(f"weak signature algorithm {a}")
    if info.get("verification_keys") is not None:
        vk = info["verification_keys"]
        props["firmbom:uboot_verification_keys"] = "; ".join(vk) if vk else "none"
        if vk and not any("required=" in k and "required=no" not in k for k in vk):
            weak.append("no required verification key")
    if weak:
        props["firmbom:secure_boot_weakness"] = ", ".join(weak)
    part = n.path.rsplit("/", 1)[-1]
    what = "FIT image signing" if info["kind"] == "fit" else "U-Boot verified-boot keys"
    return Candidate(
        name=f"{'fit' if info['kind'] == 'fit' else 'uboot-keys'}:{part}", version=None, type="firmware",
        origin="unknown", files=[n.path], group_key=f"fit:{n.sha256}", owns_files=False, properties=props,
        description=what,
        evidence=[Evidence("secure-boot:fit", what, n.path, "; ".join(f"{k}={v}" for k, v in sorted(props.items()))[:200],
                           0.9)])


def _read_fdt(path, size: int):
    from ...extract.handlers.boot import FDT_MAGIC, MAX_FDT_BYTES, NotThisFormat, parse_fdt
    if size < 40 or size > MAX_FDT_BYTES:
        return None
    try:
        with open(path, "rb") as f:
            if f.read(4) != struct.pack(">I", FDT_MAGIC):
                return None
            f.seek(0)
            return parse_fdt(f.read())
    except (OSError, NotThisFormat, struct.error, ValueError):
        return None


def detect_secure_boot(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    seen: set[str] = set()
    footed = {n.id for n in view.tree.nodes if n.fmt == "avb-footer"}  # the footer reader lists the vbmeta it found
    for n in view.files():  # partition images are usually containers, so not only leaves
        with item(facts, n.path):
            if not n.sha256 or n.sha256 in seen or (n.size or 0) < 40:
                continue
            if n.parent in footed and n.path.endswith("/vbmeta.img"):  # reported with its image (below), not twice
                continue
            seen.add(n.sha256)
            root = _read_fdt(view.blob_path(n), n.size or 0)
            if root is not None:
                info = fit_signing(root)
                if info:
                    out.append(_fit_candidate(n, info))
                continue
            if (n.size or 0) < HDR:
                continue
            found = _read_vbmeta(view.blob_path(n), n.size or 0)
            if not found:
                continue
            off, info = found
            flags = info["flags"]
            props = {"firmbom:avb_algorithm": info["algorithm"], "firmbom:avb_rollback_index": str(info["rollback_index"]),
                     "firmbom:avb_rollback_location": str(info["rollback_location"]),
                     "firmbom:avb_verification": "disabled" if flags & FLAG_VERIFICATION_DISABLED else "enabled",
                     "firmbom:avb_hashtree": "disabled" if flags & FLAG_HASHTREE_DISABLED else "enabled",
                     "firmbom:avb_libavb": info["libavb"]}
            if info.get("public_key_sha256"):
                props["firmbom:avb_public_key_sha256"] = info["public_key_sha256"]
            weak = []
            if not info["signed"]:
                weak.append("vbmeta not signed")
            if flags & FLAG_VERIFICATION_DISABLED:
                weak.append("verification disabled")
            if flags & FLAG_HASHTREE_DISABLED:
                weak.append("hashtree disabled")
            if weak:
                props["firmbom:secure_boot_weakness"] = ", ".join(weak)
            part = n.path.rsplit("/", 1)[-1]
            if part == "apex_payload.img":  # every APEX has one: name it after its APEX
                apex = [s for s in n.path.split("/") if s.endswith((".apex", ".capex"))]
                part = f"{apex[-1]}/{part}" if apex else part
            out.append(Candidate(
                name=f"avb-vbmeta:{part}", version=info["release"] or None, type="firmware", origin="unknown",
                files=[n.path], group_key=f"avb:{n.sha256}", owns_files=False, properties=props,
                description="Android Verified Boot metadata",
                evidence=[Evidence("secure-boot:avb", "AVB vbmeta header" + (" (partition footer)" if off else ""),
                                   f"{n.path}#0x{off:x}", f"{info['algorithm']}, rollback {info['rollback_index']}, "
                                   f"flags {flags}", 0.95)]))
    return out


DETECTORS = [detect_secure_boot]
