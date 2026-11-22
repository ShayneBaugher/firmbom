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


def test_library_takes_release_from_real_name(tmp_path: Path):
    lib = b"\x7fELF\x01\x01\x01" + bytes(9) + b"\x03\x00\x28\x00" + bytes(32) + b"acme navigation\x00" + bytes(700)
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libacmenav.so.3.2.1": lib, "/usr/lib/libacmenav.so.3": lib + b"\x01"})
    r = scan(img, tmp_path / "w", isolate=False)
    c = next(c for c in r.components if any(f.endswith("/libacmenav.so.3.2.1") for f in c.files))
    assert c.version == "3.2.1" and c.properties["firmbom:version_basis"] == "library file name"