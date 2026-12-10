"""Second-stage bootloader of an ESP-IDF image: the detector and its version basis.

Synthetic images only (Acme-free: the descriptor string is an invented version); no SDK data is used."""

from __future__ import annotations

import struct

from firmbom.analyze.detectors import firmware_meta as fm


def _bootloader_image(version: str, banner: bool = True, nseg: int = 1) -> bytes:
    """A synthetic second-stage bootloader: ESP image header, one segment whose data starts with a descriptor
    (4 bytes magic, 4 bytes, the IDF version string at image offset 0x28), then the checksum byte."""
    seg = b"\x50\x00\x00\x00\x01\x00\x00\x00" + version.encode("ascii").ljust(32, b"\x00")
    if banner:
        seg += b"I (%lu) %s: ESP-IDF %s 2nd stage bootloader\x00"
    seg += b"\x00" * (-len(seg) % 16)
    body = bytes([fm.ESP_IMAGE_MAGIC, nseg]) + b"\x00" * 22
    body += struct.pack("<II", 0x3FF00000, len(seg)) + seg
    acc = 0xEF
    for b in seg:
        acc ^= b
    pos = len(body)
    check = pos + (15 - pos) % 16
    return body + b"\x00" * (check - pos) + bytes([acc])


def test_bootloader_states_its_own_version_at_the_descriptor():
    img = _bootloader_image("v9.9.9")
    assert fm._esp_bootloader(img) == {"offset": 0, "stated": "9.9.9", "idf": "v9.9.9"}
    # the same image inside a merged flash dump, at 0x1000 (ESP32 layout)
    assert fm._esp_bootloader(b"\xff" * 0x1000 + img)["offset"] == 0x1000


def test_bootloader_needs_the_banner_and_a_valid_checksum():
    assert fm._esp_bootloader(_bootloader_image("v9.9.9", banner=False)) is None
    img = bytearray(_bootloader_image("v9.9.9"))
    img[0x30] ^= 0xFF  # a segment byte changed: the checksum no longer matches
    assert fm._esp_bootloader(bytes(img)) is None
    assert fm._esp_bootloader(b"\x7fELF" + b"\x00" * 100) is None
