"""Android Verified Boot and FIT signing metadata."""

from __future__ import annotations

import hashlib
import io
import struct
import tarfile
from pathlib import Path

from firmbom.analyze.detectors.secure_boot import fit_signing, parse_vbmeta
from firmbom.extract.handlers.boot import _parse_fdt
from firmbom.scan import scan


def _vbmeta(alg: int = 2, flags: int = 0, rollback: int = 7, pubkey: bytes = b"K" * 64) -> bytes:
    auth = b"\x00" * 64 + b"S" * 512  # hash + signature
    aux = pubkey
    hdr = bytearray(256)
    hdr[:4] = b"AVB0"
    struct.pack_into(">IIQQIQQQQQQQQQQQII", hdr, 4, 1, 2, len(auth), len(aux), alg, 0, 64, 64, 512,
                     0, len(pubkey), 0, 0, 0, 0, rollback, flags, 0)
    hdr[128:128 + 12] = b"avbtool 1.2\0"
    return bytes(hdr) + auth + aux


def _fdt(tree: dict) -> bytes:
    """Minimal FDT writer: tree = {"props": {name: bytes}, "children": {name: tree}}."""
    strings = bytearray()
    offs: dict[str, int] = {}
    struct_blk = bytearray()

    def soff(name):
        if name not in offs:
            offs[name] = len(strings)
            strings.extend(name.encode() + b"\0")
        return offs[name]

    def pad():
        while len(struct_blk) % 4:
            struct_blk.append(0)

    def node(name, t):
        struct_blk.extend(struct.pack(">I", 1) + name.encode() + b"\0")
        pad()
        for k, v in t.get("props", {}).items():
            struct_blk.extend(struct.pack(">III", 3, len(v), soff(k)) + v)
            pad()
        for k, c in t.get("children", {}).items():
            node(k, c)
        struct_blk.extend(struct.pack(">I", 2))

    node("", tree)
    struct_blk.extend(struct.pack(">I", 9))
    off_struct = 40 + 16
    off_strings = off_struct + len(struct_blk)
    total = off_strings + len(strings)
    hdr = struct.pack(">10I", 0xD00DFEED, total, off_struct, off_strings, 40, 17, 16, 0, len(strings),
                      len(struct_blk))
    return hdr + b"\0" * 16 + bytes(struct_blk) + bytes(strings)


def _s(v: str) -> bytes:
    return v.encode() + b"\0"


def _fit(signed: bool) -> bytes:
    sig = {"props": {"algo": _s("sha256,rsa2048"), "key-name-hint": _s("dev")}}
    conf = {"children": {"signature-1": sig}} if signed else {}
    return _fdt({"props": {"description": _s("test")}, "children": {
        "images": {"children": {
            "kernel": {"props": {"data": b"\x00" * 32, "type": _s("kernel")},
                       "children": {"hash-1": {"props": {"algo": _s("sha256")}}}},
            "fdt": {"props": {"data": b"\x00" * 16, "type": _s("flat_dt")},
                    "children": {"hash-1": {"props": {"algo": _s("sha1")}}}}}},
        "configurations": {"children": {"conf-1": conf}}}})


def test_parse_vbmeta():
    info = parse_vbmeta(_vbmeta())
    assert info["algorithm"] == "SHA256_RSA4096" and info["rollback_index"] == 7 and info["signed"]
    assert info["public_key_sha256"] == hashlib.sha256(b"K" * 64).hexdigest()
    assert info["release"] == "avbtool 1.2"
    assert parse_vbmeta(b"AVB0" + b"\0" * 10) is None


def test_fit_signing_facts():
    info = fit_signing(_parse_fdt(_fit(True)))
    assert info["images"] == 2 and info["hashed_images"] == 2 and info["signed_configurations"] == 1
    assert info["algorithms"] == ["sha256,rsa2048"] and info["key_hints"] == ["dev"]
    assert fit_signing(_parse_fdt(_fit(False)))["signed_configurations"] == 0
    keys = _fdt({"children": {"signature": {"children": {"key-dev": {"props": {
        "algo": _s("sha256,rsa2048"), "key-name-hint": _s("dev"), "required": _s("conf")}}}}}})
    assert fit_signing(_parse_fdt(keys))["verification_keys"] == ["dev (sha256,rsa2048, required=conf)"]


def test_scan_reports_secure_boot(tmp_path: Path):
    files = {"vbmeta.img": _vbmeta(flags=2), "boot/image.itb": _fit(False)}
    # a partition with an AVBf footer pointing at an embedded vbmeta
    body = b"\x11" * 4096
    vb = _vbmeta(alg=1, rollback=3)
    footer = bytearray(64)
    footer[:4] = b"AVBf"
    struct.pack_into(">IIQQQ", footer, 4, 1, 0, len(body), len(body), len(vb))
    files["system_ext.img"] = body + vb + b"\0" * 100 + bytes(footer)
    img = tmp_path / "fw.tar"
    with tarfile.open(img, "w") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    res = scan(img, tmp_path / "w", isolate=False)
    by = {c.name: c for c in res.components if c.type == "firmware" and ":" in c.name}
    vbm = by["avb-vbmeta:vbmeta.img"].properties
    assert vbm["firmbom:avb_verification"] == "disabled"
    assert "verification disabled" in vbm["firmbom:secure_boot_weakness"]
    foot = by["avb-vbmeta:system_ext.img"].properties
    assert foot["firmbom:avb_algorithm"] == "SHA256_RSA2048" and foot["firmbom:avb_rollback_index"] == "3"
    assert "firmbom:secure_boot_weakness" not in foot
    fit = by["fit:image.itb"].properties
    assert fit["firmbom:secure_boot_weakness"] == "FIT image not signed"
