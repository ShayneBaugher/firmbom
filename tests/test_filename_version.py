"""Firmware releases named in file names."""

from __future__ import annotations

from pathlib import Path

from firmbom.compose.compose import filename_version
from firmbom.scan import scan

from test_build_paths import _tar


def test_filename_version():
    assert filename_version("AcmeTuner_Rev3Firmware_v9.12.05.bin") == "9.12.05"
    assert filename_version("dsp-fw-2.3.bin") == "2.3"
    assert filename_version("iwlwifi-8000C-36.ucode") is None  # API counter, not a release
    assert filename_version("modem_1.2_to_1.3.bin") is None  # ambiguous
    assert filename_version("libfoo.so.1.2") is None
    assert filename_version("fw.bin") is None


def test_firmware_group_takes_shared_filename_version(tmp_path: Path):
    blob = bytes(range(256)) * 64
    img = tmp_path / "img.tar"
    _tar(img, {"/lib/firmware/acmeradio/RadioA_v4.2.7.bin": blob,
               "/lib/firmware/acmeradio/RadioB_v4.2.7.bin": blob[::-1]})
    r = scan(img, tmp_path / "w", isolate=False)
    c = next(c for c in r.components if c.name == "acmeradio")
    assert c.version == "4.2.7" and c.properties["firmbom:version_basis"] == "file name"


def test_unknown_library_real_name_is_its_abi_version(tmp_path: Path):
    """libacmenav.so.3.2.1: most libraries number their real name by ABI (libtool current.age.revision), not
    by release - across the OpenWrt x86_64 feed the two agreed for about a quarter of them."""
    lib = b"\x7fELF\x01\x01\x01" + bytes(9) + b"\x03\x00\x28\x00" + bytes(32) + b"acme navigation\x00" + bytes(700)
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libacmenav.so.3.2.1": lib, "/usr/lib/libacmenav.so.3": lib + b"\x01"})
    r = scan(img, tmp_path / "w", isolate=False)
    c = next(c for c in r.components if any(f.endswith("/libacmenav.so.3.2.1") for f in c.files))
    assert c.version is None and c.properties["firmbom:abi_version"] == "3.2.1"

def test_open_source_library_real_name_is_its_abi_version(tmp_path: Path):
    """libtool real names of known projects carry the ABI version (libxml2.so.16.1.3 is libxml2 2.15.x)."""
    lib = b"\x7fELF\x01\x01\x01" + bytes(9) + b"\x03\x00\x28\x00" + bytes(32) + b"plain code\x00" + bytes(700)
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libxml2.so.16.1.3": lib})
    r = scan(img, tmp_path / "w", isolate=False)
    c = next(c for c in r.components if any(f.endswith("/libxml2.so.16.1.3") for f in c.files))
    assert c.version is None and c.properties["firmbom:abi_version"] == "16.1.3"

def test_release_numbered_libraries_keep_their_real_name_version(tmp_path: Path):
    lib = b"\x7fELF\x01\x01\x01" + bytes(9) + b"\x03\x00\x28\x00" + bytes(32) + b"line editing\x00" + bytes(700)
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libreadline.so.8.3": lib})
    r = scan(img, tmp_path / "w", isolate=False)
    c = next(c for c in r.components if any(f.endswith("/libreadline.so.8.3") for f in c.files))
    assert c.version == "8.3"

def test_multiarch_libraries_carry_abi_versions_and_group_apart(tmp_path: Path):
    """A distribution's multiarch directory is as generic as lib/: its libraries stay apart, and their real
    names carry ABI versions, whatever numbers the library's own strings hold."""
    def lib(text: bytes) -> bytes:
        return b"\x7fELF\x01\x01\x01" + bytes(9) + b"\x03\x00\x28\x00" + bytes(32) + text + b"\x00" + bytes(700)
    d = "/usr/lib/x86_64-linux-gnu/"
    img = tmp_path / "img.tar"
    _tar(img, {d + "libacmea.so.1.1.0": lib(b"code a"), d + "libacmeb.so.0.4.2": lib(b"code b"),
               d + "libacmec.so.2.7.9": lib(b"acme c release\x002.7.9")})
    r = scan(img, tmp_path / "w", isolate=False)
    by = {c.name: c for c in r.components}
    assert {"libacmea", "libacmeb", "libacmec"} <= set(by), sorted(by)
    assert by["libacmea"].version is None and by["libacmea"].properties["firmbom:abi_version"] == "1.1.0"
    # the same number among the library's strings proves nothing (libapt-pkg.so.6.0.0 holds "6.0.0")
    assert by["libacmec"].version is None and by["libacmec"].properties["firmbom:abi_version"] == "2.7.9"

def test_release_inside_the_library_name(tmp_path: Path):
    lib = b"\x7fELF\x01\x01\x01" + bytes(9) + b"\x03\x00\x28\x00" + bytes(32) + b"acme code\x00" + bytes(700)
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libacmebfd-2.42-system.so": lib, "/usr/lib/libacmeapi-2.0.so": lib + b"\x01"})
    r = scan(img, tmp_path / "w", isolate=False)
    v = {f.rsplit("/", 1)[-1]: c.version for c in r.components for f in c.files}
    assert v["libacmebfd-2.42-system.so"] == "2.42" and v["libacmeapi-2.0.so"] is None, v