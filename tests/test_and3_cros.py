"""Chrome OS kernel partitions (and3_cros.py): keyblock, preamble, signed kernel blob."""

from __future__ import annotations

import os
import struct
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import and3_cros as ac

FX = Path(__file__).parent / "fixtures" / "and3"


def _scan(tmp_path: Path, data: bytes, name: str = "kern.bin"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w").scan(src)


def _info(tree):
    # a padded partition is a carved container whose first child is the blob
    node = next(n for n in tree.nodes if "format_info" in n.meta)
    return node.meta["format_info"]["chromeos_kernel"]


def _member(tree, name):
    return next(n for n in tree.nodes if n.path.rsplit("/", 1)[-1] == name)


def test_x86_blob_verifies_and_the_vmlinuz_is_rebuilt(tmp_path):
    tree = _scan(tmp_path, (FX / "acme_cros_kernel_x86.bin").read_bytes())
    root = tree.nodes[0]
    assert root.fmt == "chromeos-kernel"
    info = _info(tree)
    # values printed by `futility vbutil_kernel --verify` for this file
    assert info["keyblock_version"] == "2.1" and info["preamble_version"] == "2.2" and info["kernel_version"] == 7
    assert info["data_key_algorithm"] == "RSA2048-sha256" and info["data_key_version"] == 1
    assert info["data_key_sha1"] == "d6170aa480136f1f29cf339a5ab1b960585fa444"
    assert info["body_load_address"] == "0x100000" and info["body_size"] == 0x6000
    assert info["keyblock_flags"] == ["DEV-off", "DEV-on", "REC-off", "MINIOS-off"]
    assert info["cmdline"] == "console=ttyS0 root=/dev/dm-0 acme.test=1"
    assert info["checks"] == {"keyblock_signature": "not checked (root key not in the image)",
                              "keyblock_hash": "verified", "preamble_signature": "verified",
                              "body_signature": "verified"}
    assert not root.meta.get("warnings")
    vm = tree.blob_path(_member(tree, "vmlinuz")).read_bytes()
    assert vm == (FX / "acme_mini_bzimage.bin").read_bytes()  # the bzImage that went into `vbutil_kernel --pack`
    assert _member(tree, "bootloader.bin").size == 4096 and _member(tree, "params.bin").size == 4096
    assert _member(tree, "vmlinuz_header.bin").size == 0xA00


def test_arm_blob_without_a_vmlinuz_header(tmp_path):
    tree = _scan(tmp_path, (FX / "acme_cros_kernel_arm.bin").read_bytes())
    assert tree.nodes[0].fmt == "chromeos-kernel"
    assert set(_info(tree)["checks"].values()) == {"verified", "not checked (root key not in the image)"}
    assert _member(tree, "kernel").size == 40960
    assert not any(n.path.endswith("/vmlinuz") for n in tree.nodes)


def test_partition_padding_is_not_part_of_the_blob(tmp_path):
    data = (FX / "acme_cros_kernel_x86.bin").read_bytes()
    tree = _scan(tmp_path, data + b"\x00" * 8192)
    assert _info(tree)["body_size"] == 0x6000
    assert any(n.path.endswith("/vmlinuz") for n in tree.nodes)


def _flip(data: bytes, at: int) -> bytes:
    b = bytearray(data)
    b[at] ^= 0x01
    return bytes(b)


def test_changed_bytes_break_the_matching_check(tmp_path):
    data = (FX / "acme_cros_kernel_x86.bin").read_bytes()
    kb_size = struct.unpack_from("<I", data, 16)[0]
    pre_size = struct.unpack_from("<I", data, kb_size)[0]
    body = kb_size + pre_size
    t = _scan(tmp_path / "a", _flip(data, body + 100))          # a kernel byte
    assert _info(t)["checks"]["body_signature"] == "MISMATCH" and _info(t)["checks"]["preamble_signature"] == "verified"
    assert any("body signature" in w for w in t.nodes[0].meta["warnings"])
    t = _scan(tmp_path / "b", _flip(data, kb_size + 40))        # the kernel version in the preamble
    assert _info(t)["checks"]["preamble_signature"] == "MISMATCH"
    t = _scan(tmp_path / "c", _flip(data, 100))                 # inside the data key
    assert _info(t)["checks"]["keyblock_hash"] == "MISMATCH"


def test_truncated_and_hostile_headers_are_not_claimed(tmp_path):
    data = (FX / "acme_cros_kernel_x86.bin").read_bytes()
    assert _scan(tmp_path / "a", data[:-1]).nodes[0].fmt != "chromeos-kernel"
    bad = bytearray(data)
    struct.pack_into("<I", bad, 16, 1 << 30)                    # keyblock_size beyond the file
    assert _scan(tmp_path / "b", bytes(bad)).nodes[0].fmt != "chromeos-kernel"
    bad = bytearray(data)
    kb_size = struct.unpack_from("<I", data, 16)[0]
    struct.pack_into("<I", bad, kb_size + 72 + 16, 1 << 40 & 0xFFFFFFFF or 0xFFFFFFF0)  # body size past the file
    assert _scan(tmp_path / "c", bytes(bad)).nodes[0].fmt != "chromeos-kernel"
    rnd = ac.MAGIC + b"\x02\x00\x00\x00" + os.urandom(4000)
    assert _scan(tmp_path / "d", rnd).nodes[0].fmt != "chromeos-kernel"


def test_layout_that_disagrees_with_the_preamble_keeps_the_body_whole(tmp_path):
    data = bytearray((FX / "acme_cros_kernel_arm.bin").read_bytes())
    kb_size = struct.unpack_from("<I", data, 16)[0]
    struct.pack_into("<Q", data, kb_size + 56, 0x100000 + 100)  # bootloader address inside the config area
    tree = _scan(tmp_path, bytes(data))
    assert tree.nodes[0].fmt == "chromeos-kernel"
    assert any("body layout" in w for w in tree.nodes[0].meta["warnings"])
    assert _member(tree, "body.bin").size == 0xD000
