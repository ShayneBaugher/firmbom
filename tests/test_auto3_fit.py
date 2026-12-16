"""FIT images with hash checks, configurations and signature naming (auto3_fit). Fixtures built by mkimage 2022.01."""

from __future__ import annotations

import os
from pathlib import Path

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "auto3"


def run(tmp_path: Path, data: bytes, name: str = "x.itb"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(src)


def kid(t, name: str):
    return next(n for n in t.nodes if n.path.rsplit("/", 1)[-1] == name)


def test_plain_fit_hashes_and_configurations(tmp_path):
    t = run(tmp_path, (FIX / "plain.itb").read_bytes())
    info = t.nodes[0].meta["format_info"]
    assert info["fit_default_config"] == "conf-2" and info["fit_configurations"] == ["conf-1", "conf-2"]
    assert info["fit_signed"] is False
    assert kid(t, "kernel-1.bin").meta["fit_hash"] == "sha256 verified; crc32 verified; sha1 verified"
    assert kid(t, "kernel-1.bin").meta["fit_load"] == "0x80080000"
    assert kid(t, "ramdisk-1.bin").meta["fit_hash"] == "sha256 verified"
    rows = t.blob_path(kid(t, "configurations.txt")).read_text().splitlines()
    assert rows[1].startswith("conf-2*\tAcme B\tcompatible=acme,gw-b\tkernel=kernel-1\tfdt=fdt-1\tramdisk=ramdisk-1")
    assert "loadables=ramdisk-1" in rows[1]


def test_external_data_fit_is_verified_and_not_carved_twice(tmp_path):
    t = run(tmp_path, (FIX / "external.itb").read_bytes())
    assert kid(t, "kernel-1.bin").meta["fit_hash"].startswith("sha256 verified")
    assert not any(n.path.rsplit("/", 1)[-1].startswith("@0x") for n in t.nodes)


def test_signed_fit_names_signature_without_verifying(tmp_path):
    t = run(tmp_path, (FIX / "signed.itb").read_bytes())
    info = t.nodes[0].meta["format_info"]
    assert info["fit_signed"] is True
    assert info["fit_signatures"][0].startswith("configurations/conf-1/signature-1 algo=sha256,rsa2048 key-name-hint=acmekey")
    assert "not verified" in info["fit_signature_check"]


def test_corrupt_image_data_is_a_hash_mismatch(tmp_path):
    raw = bytearray((FIX / "plain.itb").read_bytes())
    pos = raw.find(b"Acme device tree stand-in")
    raw[pos + 3] ^= 0x55
    t = run(tmp_path, bytes(raw))
    assert kid(t, "fdt-1.bin").meta["fit_hash"] == "sha256 mismatch"
    assert kid(t, "kernel-1.bin").meta["fit_hash"].startswith("sha256 verified")
    assert any("does not match" in w for w in t.nodes[0].meta["warnings"])


def test_configuration_naming_a_missing_image_is_reported(tmp_path):
    raw = bytearray((FIX / "plain.itb").read_bytes())
    pos = raw.rfind(b"fdt-1\x00")
    raw[pos:pos + 6] = b"fdt-9\x00"
    t = run(tmp_path, bytes(raw))
    assert t.nodes[0].meta["format_info"]["fit_dangling_refs"] == ["conf-2:fdt=fdt-9"]


def test_truncated_external_fit_keeps_what_is_there(tmp_path):
    raw = (FIX / "external.itb").read_bytes()
    t = run(tmp_path, raw[:len(raw) - 3000])
    assert t.nodes[0].fmt == "fdt-fit"
    k = kid(t, "kernel-1.bin")
    assert k.meta["fit_hash"].startswith("sha256 verified") or "truncated" in k.meta["fit_hash"]
    assert any("truncated" in w or "outside" in w for w in t.nodes[0].meta["warnings"])


def test_random_and_plain_dtb_are_not_fit(tmp_path):
    t = run(tmp_path, os.urandom(0) + bytes((i * 7 + 3) & 255 for i in range(8000)), "r.bin")
    assert t.nodes[0].fmt != "fdt-fit"
    raw = (FIX / "plain.itb").read_bytes()
    t = run(tmp_path / "b", raw[:40] + b"\0" * 100, "t.bin")
    assert t.nodes[0].fmt != "fdt-fit"
