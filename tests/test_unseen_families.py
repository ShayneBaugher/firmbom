"""eCos, RedBoot and the two ESP8266 SDK families (NONOS SDK, ESP8266_RTOS_SDK). The strings are the ones the
public sources compile in (eCos 3.0 packages/infra/v3_0/src/diag.cxx, packages/redboot/v3_0/src/version.c,
Espressif's ESP8266_NONOS_SDK lib/libmain.a, ESP8266_RTOS_SDK v1/v2 lib/libmain.a and v3 components/); the
surrounding bytes are invented and built at run time."""

from __future__ import annotations

import struct
from pathlib import Path

from firmbom.analyze.rules import index as S
from firmbom.scan import scan


def _hits(*texts: str) -> set[tuple[str, str | None]]:
    return {(h.sig, h.version) for h in S.get_database().scan(list(enumerate(texts)))}


def _sigs(*texts: str) -> set[str]:
    return {s for s, _v in _hits(*texts)}


# ---------------------------------------------------------------- ESP8266 NONOS SDK

NONOS_BOOT = ("SDK ver: %s compiled @ Oct  9 2021 09:52:05", "need boot 1.4+",
              "system param error, use last saved param!", "rf cal sector: %d", "Firmware ONLY supports ESP8266!!!")


def test_nonos_sdk_release_is_the_version_string_system_get_sdk_version_returns():
    assert ("esp8266_nonos_sdk", "3.0.5") in _hits(*NONOS_BOOT, "3.0.5(b29dcd3)")
    assert ("esp8266_nonos_sdk", "2.2.1") in _hits(*NONOS_BOOT, "2.2.1(6ab97e9)")
    # a development tree states so
    assert ("esp8266_nonos_sdk", "3.0.6-dev") in _hits(*NONOS_BOOT, "3.0.6-dev(072755c)")


def test_a_version_and_hash_string_alone_is_no_sdk():
    # "git describe"-style "version(hash)" strings are common: without the SDK's boot messages it is nobody's SDK
    assert "esp8266_nonos_sdk" not in _sigs("4.1.2(1a2b3c4)")
    assert "esp8266_nonos_sdk" not in _sigs("4.1.2(1a2b3c4)", "need boot 1.4+", "Firmware ONLY supports ESP8266!!!")


def test_a_version_and_hash_string_alone_gives_no_component(tmp_path: Path):
    img = tmp_path / "prog.bin"
    img.write_bytes(b"\xff" * 64 + b"\0some tool\0" + b"4.1.2(1a2b3c4)\0" + b"\xff" * 64)
    comps = scan(img, tmp_path / "w", isolate=False).components
    assert not [c for c in comps if c.name == "esp8266-nonos-sdk"], sorted((c.name, c.version) for c in comps)


def test_nonos_sdk_without_a_release_string_is_named_by_its_boot_messages():
    hits = _hits(*NONOS_BOOT)
    assert ("esp8266_nonos_sdk", None) in hits


def test_one_or_two_boot_messages_are_not_the_sdk():
    assert "esp8266_nonos_sdk" not in _sigs("need boot 1.4+", "Firmware ONLY supports ESP8266!!!")
    assert "esp8266_nonos_sdk" not in _sigs("rf cal sector: %d")


def test_release_shaped_strings_that_are_not_the_sdk_banner():
    for text in ("3.0.5", "v3.0.5(b29dcd3)", "3.0.5(b29dcd3) x", "3.0(b29dcd3)", "3.0.5(b29dcd)", "1.2.3 (abcdef0)"):
        assert "esp8266_nonos_sdk" not in _sigs(text), text


# ---------------------------------------------------------------- ESP8266_RTOS_SDK v1 / v2

def test_rtos_sdk_v1_v2_banner_states_the_release_and_the_bare_string_is_not_a_second_sdk():
    hits = _hits("OS SDK ver: 2.0.0(e271380) compiled @ Mar 30 2018 18:54:06", "2.0.0(e271380)", "need boot 1.4+")
    assert ("esp8266_rtos_sdk", "2.0.0") in hits


def test_rtos_sdk_dev_release_keeps_its_suffix():
    assert ("esp8266_rtos_sdk", "1.5.0-dev") in _hits("OS SDK ver: 1.5.0-dev(950076a) compiled @ Nov  4 2016 19:29:32")


def test_the_nonos_banner_is_not_the_rtos_sdk():
    assert "esp8266_rtos_sdk" not in _sigs("SDK ver: %s compiled @ Oct  9 2021 09:52:05", "3.0.5(b29dcd3)")


def test_rtos_sdk_supersedes_the_nonos_reading_of_the_same_file(tmp_path: Path):
    blob = (b"\x7fELF" + b"\0" * 60 + b"\0OS SDK ver: 2.0.0(e271380) compiled @ Mar 30 2018 18:54:06\0"
            b"2.0.0(e271380)\0Firmware ONLY supports ESP8266!!!\0need boot 1.4+\0" + b"\xff" * 64)
    img = tmp_path / "fw.bin"
    img.write_bytes(blob)
    comps = scan(img, tmp_path / "w", isolate=False).components
    names = {(c.name, c.version) for c in comps}
    assert ("esp8266-rtos-sdk", "2.0.0") in names, sorted(names, key=str)
    assert not any(c.name == "esp8266-nonos-sdk" for c in comps), sorted(names, key=str)


def test_nonos_image_end_to_end(tmp_path: Path):
    blob = (b"\xff" * 64 + b"\0" + b"\0".join(t.encode() for t in NONOS_BOOT) + b"\0" + b"3.0.4(9532ceb)\0"
            + b"\xff" * 64)
    img = tmp_path / "user1.bin"
    img.write_bytes(blob)
    comps = scan(img, tmp_path / "w", isolate=False).components
    got = [(c.name, c.version) for c in comps if c.name == "esp8266-nonos-sdk"]
    assert got == [("esp8266-nonos-sdk", "3.0.4")], sorted((c.name, c.version) for c in comps)


# ---------------------------------------------------------------- ESP8266_RTOS_SDK v3 (the IDF-style descriptor)

ESP_MAGIC = 0xABCD5432


def _pad(s: bytes, n: int) -> bytes:
    return s[:n].ljust(n, b"\0")


def _app_desc(project: bytes, version: bytes, idf: bytes) -> bytes:
    rec = (struct.pack("<II", ESP_MAGIC, 0) + b"\0" * 8 + _pad(version, 32) + _pad(project, 32)
           + _pad(b"12:00:00", 16) + _pad(b"Jan  1 2026", 16) + _pad(idf, 32) + b"\0" * 32)
    return rec.ljust(256, b"\0")


def _image_with_desc(load: int, idf: bytes) -> bytes:
    # an ESP image segment header (load address, size) directly before the descriptor that opens the segment
    return b"\xff" * 0x100 + struct.pack("<II", load, 4096) + _app_desc(b"acme_app", b"1", idf) + b"\xff" * 64


def test_descriptor_loaded_in_the_esp8266_flash_window_is_the_rtos_sdk_not_esp_idf(tmp_path: Path):
    img = tmp_path / "app.bin"
    img.write_bytes(_image_with_desc(0x40200010, b"v3.4-12-g1a2b3c4"))
    comps = scan(img, tmp_path / "w", isolate=False).components
    got = {(c.name, c.version) for c in comps}
    assert ("esp8266-rtos-sdk", "3.4") in got, sorted(got, key=str)
    assert "esp-idf" not in {c.name for c in comps}, sorted(got, key=str)
    assert ("acme_app", "1") in got


def test_descriptor_in_an_esp32_drom_segment_stays_esp_idf(tmp_path: Path):
    img = tmp_path / "app.bin"
    img.write_bytes(_image_with_desc(0x3F400020, b"v4.4.1"))
    comps = scan(img, tmp_path / "w", isolate=False).components
    got = {(c.name, c.version) for c in comps}
    assert ("esp-idf", "4.4.1") in got, sorted(got, key=str)
    assert "esp8266-rtos-sdk" not in {c.name for c in comps}


# ---------------------------------------------------------------- RedBoot

def test_redboot_banner_states_its_release_as_the_package_tag():
    # packages/redboot/v3_0/src/version.c: "<Non-certified> release, version <CYGPKG_REDBOOT> - built <time>, <date>"
    assert ("redboot", "3.0") in _hits("RedBoot(tm) bootstrap and debug environment [ROM]",
                                       "Non-certified release, version v3_0 - built 11:05:30, Mar 27 2009")
    assert ("redboot", "2.0.1") in _hits("non-certified release, version v2_0_1 - built 14:41:24, Mar 29 2003")


def test_redboot_banner_without_a_release_gives_no_version():
    assert ("redboot", None) in _hits("RedBoot(tm) bootstrap and debug environment [ROM]",
                                      "Non-certified release, version UNKNOWN - built 11:05:30, Mar 27 2009")
    assert not any(s == "redboot" and v for s, v in _hits("this release, version 3_0"))


def test_redboot_license_banner_and_prompt_are_redboots_without_the_banner():
    hits = _hits("RedBoot is free software, covered by the eCos license, derived from the", "RedBoot> ")
    assert ("redboot", None) in hits


# ---------------------------------------------------------------- eCos

def test_ecos_diag_printf_error_strings_name_ecos_without_a_release():
    # packages/infra/v3_0/src/diag.cxx _vprintf(): the strings every build that links diag_printf carries
    assert ("ecos", None) in _hits("<Bad format string: ", "<Not a string: 0x", "eCos GDB stubs - built ")
    assert ("ecos", None) in _hits("<Bad format string: ", "<Not a string: 0x", "BOOTP/DHCP failed on eth0")


def test_a_single_ecos_string_is_not_enough():
    assert "ecos" not in _sigs("<Bad format string: ")
    assert "ecos" not in _sigs("<Bad format string: ", "<Not a string: 0x")  # two of the five: below the threshold


def test_ecos_image_end_to_end_names_ecos_and_redboot(tmp_path: Path):
    strings = [b"<Bad format string: ", b"<Not a string: 0x", b"eCos GDB stubs - built ",
               b"Non-certified release, version v3_0 - built 11:05:30, Mar 27 2009",
               b"RedBoot(tm) bootstrap and debug environment [ROM]"]
    img = tmp_path / "redboot.bin"
    img.write_bytes(b"\xff" * 64 + b"\0" + b"\0".join(strings) + b"\0" + b"\xff" * 64)
    comps = scan(img, tmp_path / "w", isolate=False).components
    got = {(c.name, c.version) for c in comps}
    assert ("redboot", "3.0") in got, sorted(got, key=str)
    assert any(n == "ecos" for n, _v in got), sorted(got, key=str)
