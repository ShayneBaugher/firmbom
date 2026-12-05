"""PE facts: the header-only fallback (pefile missing or failing), pefile-side errors that must be recorded
rather than raised, version strings without VS_FIXEDFILEINFO, debug records that are not CodeView, and
Authenticode tables that are damaged, carry no EKU, or hold only a timestamping certificate."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, pkcs7
from cryptography.x509.oid import ExtendedKeyUsageOID

from firmbom.analyze import pe as pemod
from firmbom.analyze.pe import authenticode_signer, pe_facts

from test_authenticode import _cert, _name, _signed_pe, _table
from test_uefi import pe_with_pdb


def _write(tmp_path: Path, data: bytes, name: str = "x.exe") -> Path:
    p = tmp_path / name
    p.write_bytes(data)
    return p


# ------------------------------------------------------------------------------- header-only fallback

def test_header_only_parse_when_pefile_is_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(pemod, "pefile", None)
    f = pe_facts(_write(tmp_path, _signed_pe(_table())))
    assert f["pefile_used"] is False and f["errors"][0].startswith("pefile not installed")
    assert (f["machine"], f["arch"], f["is_dll"], f["signed"], f["is_dotnet"]) == (0x14C, "x86", False, True, False)
    f64 = pe_facts(_write(tmp_path, pe_with_pdb("a.pdb"), "efi.efi"))
    assert (f64["arch"], f64["subsystem"], f64["is_dll"]) == ("x86_64", 10, True)


@pytest.mark.parametrize("damage, msg", [
    ("no-mz", "not a PE file"),
    ("lfanew", "no PE signature"),
    ("opt-cut", "truncated optional header"),
    ("magic", "bad optional header magic 0x999"),
    ("dd-cut", "data directory table truncated"),
])
def test_header_only_parse_rejections(tmp_path, monkeypatch, damage, msg):
    monkeypatch.setattr(pemod, "pefile", None)
    b = bytearray(pe_with_pdb("a.pdb"))
    if damage == "no-mz":
        b[0:2] = b"ZM"
    elif damage == "lfanew":
        struct.pack_into("<I", b, 0x3C, 0x30)
    elif damage == "opt-cut":
        b = b[:0x40 + 24 + 1]
    elif damage == "magic":
        struct.pack_into("<H", b, 0x58, 0x999)
    else:
        struct.pack_into("<H", b, 0x40 + 20, 16)  # SizeOfOptionalHeader too small for the directories
    f = pe_facts(_write(tmp_path, bytes(b)))
    assert any(msg in e for e in f["errors"]), f["errors"]
    assert f["signed"] is False and f["is_dotnet"] is False


def test_unknown_machine_and_missing_file(tmp_path, monkeypatch):
    monkeypatch.setattr(pemod, "pefile", None)
    b = bytearray(pe_with_pdb("a.pdb"))
    struct.pack_into("<H", b, 0x44, 0x1234)
    assert pe_facts(_write(tmp_path, bytes(b)))["arch"] == "unknown-0x1234"
    gone = pe_facts(tmp_path / "missing.exe")
    assert gone["errors"][0].startswith("stat:") and gone["machine"] is None
    assert pemod._arch(None) is None


# ------------------------------------------------------------------------------- pefile-side errors

def test_pefile_parse_errors_are_recorded(tmp_path, monkeypatch):
    p = _write(tmp_path, pe_with_pdb("c:\\acme\\Widget.pdb"))

    def boom(*a, **k):
        raise RuntimeError("acme parse failure")

    monkeypatch.setattr(pemod, "_with_pefile", boom)
    f = pe_facts(p)
    assert f["pefile_used"] is True and f["errors"] == ["pefile parse: RuntimeError: acme parse failure"]


def test_data_directory_and_close_errors_are_recorded(tmp_path, monkeypatch):
    p = _write(tmp_path, pe_with_pdb("c:\\acme\\Widget.pdb"))
    real_parse = pemod.pefile.PE.parse_data_directories

    def parse_fails(self, *a, **k):
        raise ValueError("acme directories")

    def close_fails(self):
        raise OSError("acme close")

    monkeypatch.setattr(pemod.pefile.PE, "parse_data_directories", parse_fails)
    monkeypatch.setattr(pemod.pefile.PE, "close", close_fails)
    f = pe_facts(p)
    assert "data directories: ValueError: acme directories" in f["errors"]
    assert f["machine"] == 0x8664 and f["pdb_path"] is None  # the debug directory was never parsed
    monkeypatch.setattr(pemod.pefile.PE, "parse_data_directories", real_parse)
    assert pe_facts(p)["pdb_path"] == "c:\\acme\\Widget.pdb"  # close() failing still returns the facts


def test_debug_record_that_is_not_codeview(tmp_path):
    b = bytearray(pe_with_pdb("c:\\acme\\Widget.pdb"))
    struct.pack_into("<I", b, 0x200 + 12, 4)  # IMAGE_DEBUG_TYPE_MISC
    f = pe_facts(_write(tmp_path, bytes(b)))
    assert f["pdb_path"] is None and not f["errors"]


def test_version_strings_without_fixed_file_info(tmp_path, monkeypatch):
    real = pemod._with_pefile

    def with_strings(pe, size, out):
        class Table:
            entries = {b"FileVersion": b"7.1.0 (acme build)", b"ProductVersion": "7.1"}

        class Entry:
            Key = b"StringFileInfo"
            StringTable = [Table()]

        pe.FileInfo = [[Entry()]]
        pe.VS_FIXEDFILEINFO = None
        real(pe, size, out)

    monkeypatch.setattr(pemod, "_with_pefile", with_strings)
    f = pe_facts(_write(tmp_path, pe_with_pdb("a.pdb")))
    assert (f["file_version"], f["product_version"]) == ("7.1.0 (acme build)", "7.1")
    assert f["version_info"] == {"FileVersion": "7.1.0 (acme build)", "ProductVersion": "7.1"}


# ------------------------------------------------------------------------------- Authenticode

def test_damaged_certificate_table_is_an_error_not_a_crash(tmp_path):
    table = bytearray(_table())
    table[20:40] = b"\xff" * 20  # inside the PKCS#7 DER
    f = pe_facts(_write(tmp_path, _signed_pe(bytes(table))))
    assert f["signed"] is True and f["signer"] is None
    assert any(e.startswith("authenticode: ") for e in f["errors"])


def _pkcs7_table(*certs_and_signer) -> bytes:
    leaf, key, *extra = certs_and_signer
    b = pkcs7.PKCS7SignatureBuilder().set_data(b"digest").add_signer(leaf, key, hashes.SHA256())
    for c in extra:
        b = b.add_certificate(c)
    der = b.sign(Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature])
    return struct.pack("<IHH", 8 + len(der), 0x200, 2) + der


def test_leaf_without_eku_is_the_signer():
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = _cert(_name("Acme Firmware", "Acme Devices"), _name("Acme Firmware", "Acme Devices"), key, key)
    assert authenticode_signer(_pkcs7_table(leaf, key)) == {
        "subject_cn": "Acme Firmware", "subject_o": "Acme Devices", "issuer_cn": "Acme Firmware", "serial": "1"}


def test_only_a_timestamping_certificate_gives_no_signer():
    key = ec.generate_private_key(ec.SECP256R1())
    tsa = _cert(_name("Acme Timestamping"), _name("Acme Timestamping"), key, key, [ExtendedKeyUsageOID.TIME_STAMPING])
    assert authenticode_signer(_pkcs7_table(tsa, key)) is None


def test_certificate_table_length_checks():
    t = _table()
    assert authenticode_signer(struct.pack("<IHH", 4, 0x200, 2) + t[8:]) is None  # length below the header
    assert authenticode_signer(struct.pack("<IHH", len(t) + 1, 0x200, 2) + t[8:]) is None  # past the table
