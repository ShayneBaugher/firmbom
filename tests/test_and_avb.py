"""Android Verified Boot: vbmeta blobs and the footer that wraps a partition image (and_avb.py).

The fixtures were built with AOSP ``avbtool`` 1.3.0 (see tests/fixtures/and/README.md); the expected digests and
descriptor values below are what ``avbtool info_image`` printed for them.
"""

from __future__ import annotations

import os
import struct
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import and_avb

FX = Path(__file__).parent / "fixtures" / "and"


def _scan(tmp_path: Path, data: bytes, name: str = "part.img"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w").scan(src)


def _find(tree, suffix: str):
    return next(n for n in tree.nodes if n.path.endswith(suffix))


def _avb(tree) -> dict:
    return tree.nodes[0].meta["format_info"]["avb"]


def test_ext4_hashtree_footer_is_taken_off(tmp_path):
    tree = _scan(tmp_path, (FX / "avb_ext4_hashtree.img").read_bytes(), "system.img")
    root = tree.nodes[0]
    assert root.fmt == "avb-footer"
    info = _avb(tree)
    assert info["original_image_size"] == 163840 and info["stripped_bytes"] == 98304
    assert info["checks"] == {"hashtree": "verified"}
    desc = info["vbmeta"]["descriptors"]
    ht = next(d for d in desc if d["type"] == "hashtree")
    assert ht["partition_name"] == "system" and ht["salt"] == "0a1b2c3d" and ht["hash_algorithm"] == "sha256"
    assert ht["root_digest"] == "980ba19bcedb9254238c8e13508df4dbadb158c9043f067fac0adc8c2c1f3df9"
    assert info["vbmeta"]["properties"]["com.android.build.system.security_patch"] == "2026-11-05"
    assert info["vbmeta"]["signature_ok"] is True and info["vbmeta"]["algorithm"] == "SHA256_RSA2048"
    assert not root.meta.get("warnings")
    # the original image keeps the name of the partition image, and is the file system the footer wrapped
    inner = _find(tree, "/system.img")
    assert inner.fmt == "ext4" and inner.size == 163840
    conf = _find(tree, "/etc/acme.conf")
    assert tree.blob_path(conf).read_bytes() == b"acme configuration\n"
    assert _find(tree, "/vbmeta.img").fmt == "avb-vbmeta"


def test_hash_footer_boot_image(tmp_path):
    tree = _scan(tmp_path, (FX / "avb_boot_hash.img").read_bytes(), "boot.img")
    info = _avb(tree)
    assert info["checks"] == {"hash": "verified"}
    h = next(d for d in info["vbmeta"]["descriptors"] if d["type"] == "hash")
    assert h["digest"] == "262373896e676fc3a151a01359698a284f7ce2d2d19658d717bc343eb58c3e38"
    assert h["partition_name"] == "boot" and h["image_size"] == 20480
    assert info["vbmeta"]["algorithm"] == "NONE" and "signature_ok" not in info["vbmeta"]
    boot = _find(tree, "/boot.img")
    assert boot.fmt == "android-boot" and boot.size == 20480
    assert any(n.path.endswith("/boot.img/kernel") for n in tree.nodes)


def test_standalone_vbmeta_is_parsed_and_signature_checked(tmp_path):
    tree = _scan(tmp_path, (FX / "avb_vbmeta_chain.img").read_bytes(), "vbmeta.img")
    root = tree.nodes[0]
    assert root.fmt == "avb-vbmeta"
    v = _avb(tree)
    assert v["algorithm"] == "SHA256_RSA2048" and v["rollback_index"] == 5
    assert v["authentication_hash_ok"] is True and v["signature_ok"] is True
    assert v["public_key_sha1"] == "9ac75b3f8ea71d1007609f1689bbabb1295e3faf"
    by_type = {}
    for d in v["descriptors"]:
        by_type.setdefault(d["type"], []).append(d)
    chain = by_type["chain_partition"][0]
    assert chain["partition_name"] == "vendor" and chain["rollback_index_location"] == 2
    assert chain["public_key_sha1"] == "9ac75b3f8ea71d1007609f1689bbabb1295e3faf"
    assert by_type["kernel_cmdline"][0]["cmdline"] == "root=/dev/vda ro"
    assert by_type["hash"][0]["partition_name"] == "boot"
    assert v["properties"]["com.android.build.vendor.security_patch"] == "2026-10-05"
    assert _find(tree, "/public_key.bin").size == 8 + 256 * 2
    assert not root.meta.get("warnings")


def test_damaged_image_is_reported_not_hidden(tmp_path):
    data = bytearray((FX / "avb_ext4_hashtree.img").read_bytes())
    data[5000] ^= 0xFF  # a data block that the hash tree covers
    tree = _scan(tmp_path, bytes(data), "system.img")
    assert _avb(tree)["checks"] == {"hashtree": "MISMATCH"}
    assert any("hashtree descriptor does not match" in w for w in tree.nodes[0].meta["warnings"])
    assert _find(tree, "/system.img").fmt == "ext4"  # still opened


def test_bad_signature_and_bad_authentication_hash(tmp_path):
    data = bytearray((FX / "avb_vbmeta_chain.img").read_bytes())
    sig_at = 256 + struct.unpack_from(">Q", data, 48)[0]
    data[sig_at + 3] ^= 1
    tree = _scan(tmp_path, bytes(data), "vbmeta.img")
    assert _avb(tree)["signature_ok"] is False
    assert any("signature" in w for w in tree.nodes[0].meta["warnings"])
    data = bytearray((FX / "avb_vbmeta_chain.img").read_bytes())
    data[256 + 320 + struct.unpack_from(">Q", data, 64)[0] + 100] ^= 1  # inside the public key: the stored hash differs
    tree = _scan(tmp_path / "b", bytes(data), "vbmeta.img")
    assert _avb(tree)["authentication_hash_ok"] is False
    assert any("authentication hash" in w for w in tree.nodes[0].meta["warnings"])


def test_footer_with_inconsistent_fields_is_not_avb(tmp_path):
    good = bytearray((FX / "avb_boot_hash.img").read_bytes())
    n = len(good)
    for off, val in ((n - 64 + 12, 1 << 40),       # original_image_size beyond the file
                     (n - 64 + 20, 1 << 40),       # vbmeta offset beyond the file
                     (n - 64 + 28, 4),             # vbmeta smaller than a header
                     (n - 64 + 12, 0)):            # empty original image
        bad = bytearray(good)
        struct.pack_into(">Q", bad, off, val)
        tree = _scan(tmp_path / f"f{off}{val}", bytes(bad))
        assert tree.nodes[0].fmt != "avb-footer"


def test_footer_pointing_at_garbage_is_not_avb(tmp_path):
    good = bytearray((FX / "avb_boot_hash.img").read_bytes())
    good[20480:20484] = b"XXXX"  # the vbmeta blob lost its magic
    tree = _scan(tmp_path, bytes(good))
    assert tree.nodes[0].fmt != "avb-footer"


def test_random_data_with_footer_magic_is_not_avb(tmp_path):
    blob = bytearray(os.urandom(8192))
    blob[-64:-60] = b"AVBf"
    tree = _scan(tmp_path, bytes(blob))
    assert tree.nodes[0].fmt not in ("avb-footer", "avb-vbmeta")
    tree = _scan(tmp_path / "v", b"AVB0" + os.urandom(2000))
    assert tree.nodes[0].fmt != "avb-vbmeta"


def test_truncated_vbmeta_is_not_avb(tmp_path):
    data = (FX / "avb_vbmeta_chain.img").read_bytes()
    tree = _scan(tmp_path, data[:800], "vbmeta.img")
    assert tree.nodes[0].fmt != "avb-vbmeta"


def test_descriptor_table_with_absurd_lengths_is_rejected():
    blob = struct.pack(">QQ", 2, 1 << 40) + b"\x00" * 32
    with pytest.raises(and_avb.NotThisFormat):
        and_avb.parse_descriptors(blob)
    with pytest.raises(and_avb.NotThisFormat):
        and_avb.parse_descriptors(struct.pack(">QQ", 2, 12) + b"\x00" * 12)  # length not a multiple of 8


def test_hashtree_matches_a_reference_two_level_tree():
    """A tree of two levels (more than one hash block of leaf digests), checked against hashlib directly."""
    import hashlib
    import io

    class _Ctx:
        def check(self):
            pass

    block = 512
    data = os.urandom(block * 40)  # 40 digests of 32 bytes: 16 fit a 512-byte block, so three leaf blocks
    salt = b"\x01\x02"
    leaf = b"".join(hashlib.sha256(salt + data[i:i + block]).digest() for i in range(0, len(data), block))
    leaf_blocks = [leaf[i:i + block].ljust(block, b"\x00") for i in range(0, len(leaf), block)]
    top = b"".join(hashlib.sha256(salt + b).digest() for b in leaf_blocks).ljust(block, b"\x00")
    root = hashlib.sha256(salt + top).digest()
    got_root, tree = and_avb.hashtree(io.BytesIO(data), 0, len(data), "sha256", salt, block, block, _Ctx())
    assert got_root == root and tree == top + b"".join(leaf_blocks)
