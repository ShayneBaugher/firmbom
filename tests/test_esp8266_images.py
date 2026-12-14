"""ESP8266 V1 / V2 image containers (esptool/bin_image.py ESP8266ROMFirmwareImage and ESP8266V2FirmwareImage, the NONOS
SDK's tools/gen_appbin.py). The images are built here from the documented layout; the strings are the ones the public
SDK libraries compile in, the rest is invented."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

from firmbom import esp_image as E
from firmbom.analyze.detectors.firmware_meta import _esp8266_descriptor
from firmbom.scan import scan

IRAM, DRAM, IROM = 0x40100000, 0x3FFE8000, 0x40210000


def _xor(data: bytes, acc: int = 0xEF) -> int:
    for b in data:
        acc ^= b
    return acc


def _seg(load: int, data: bytes) -> bytes:
    assert len(data) % 4 == 0
    return struct.pack("<II", load, len(data)) + data


def _v1(segments: list[tuple[int, bytes]], entry: int = 0x40100004, *, magic: int = 0xE9, base: bytes = b"") -> bytes:
    """Common header, segments, padding and the checksum byte that ends the image on a 16-byte boundary. ``base``: what
    precedes the header in the file (a V2 image's first header and irom0 segment); the boundary counts from the start."""
    body = struct.pack("<BBBBI", magic, len(segments), 0, 0x40, entry) + b"".join(_seg(a, d) for a, d in segments)
    acc = 0xEF
    for _a, d in segments:
        acc = _xor(d, acc)
    pos = len(base) + len(body)
    pad = 15 - pos % 16
    return body + bytes(pad) + bytes([acc])


def _v2(irom: bytes, segments: list[tuple[int, bytes]], *, crc: bool = True) -> bytes:
    assert len(irom) % 16 == 0
    base = struct.pack("<BBBBI", 0xEA, 4, 0, 0x40, 0x40100004) + _seg(0, irom)
    img = base + _v1(segments, base=base)
    if not crc:
        return img
    c = zlib.crc32(img) & 0xFFFFFFFF
    c = c ^ 0xFFFFFFFF if c & 0x80000000 else c + 1  # esp8266_crc32
    return img + struct.pack("<I", c)


SEGS = [(IRAM, b"\x11\x22\x33\x44" * 40), (DRAM, b"data seg " * 8), (DRAM + 0x100, b"\x07" * 28)]
IROM0 = (b"irom0 text and rodata " * 20).ljust(512, b"\0")


# ---------------------------------------------------------------- the parser


def test_v1_image_segments_end_and_checksum():
    img = _v1(SEGS)
    p = E.parse_image(img)
    assert p is not None and p.version == 1 and p.end == len(img)
    assert [(s.load, s.size, s.kind) for s in p.segments] == [(IRAM, 160, "iram"), (DRAM, len(SEGS[1][1]), "dram"),
                                                              (DRAM + 0x100, 28, "dram")]
    assert p.entry == 0x40100004 and p.irom0 is None
    assert (len(img) - 1) % 16 == 15  # the checksum byte ends the image on a 16-byte boundary


def test_v1_image_ends_where_its_checksum_byte_is_not_at_the_file_end():
    img = _v1(SEGS)
    p = E.parse_image(img + b"\xff" * 4000)
    assert p is not None and p.end == len(img)


def test_v1_wrong_checksum_is_no_image():
    img = bytearray(_v1(SEGS))
    img[-1] ^= 0x01
    assert E.parse_image(bytes(img)) is None
    img = bytearray(_v1(SEGS))
    img[20] ^= 0x80  # a data byte
    assert E.parse_image(bytes(img)) is None


def test_v1_segment_must_fit_and_load_in_esp8266_memory():
    img = _v1(SEGS)
    assert E.parse_image(img[:100]) is None  # cut short
    assert E.parse_image(_v1([(0x1000, b"\0" * 64)])) is None  # a load address outside the chip's memory
    assert E.parse_image(_v1([(IRAM, b"\0" * 64)] * 17)) is None  # more than 16 segments


def test_v2_image_has_its_irom0_segment_first_and_a_verified_crc():
    img = _v2(IROM0, SEGS)
    p = E.parse_image(img)
    assert p is not None and p.version == 2 and p.end == len(img) and p.crc_ok is True
    assert [s.kind for s in p.segments] == ["irom0", "iram", "dram", "dram"]
    assert p.irom0.load == 0 and p.irom0.size == len(IROM0) and img[p.irom0.offset:p.irom0.offset + 8] == IROM0[:8]
    bad = bytearray(img)
    bad[-1] ^= 0xFF
    q = E.parse_image(bytes(bad))
    assert q is not None and q.crc_ok is False and q.end == len(img)  # the layout holds; the CRC is recorded
    no_crc = E.parse_image(_v2(IROM0, SEGS, crc=False))
    assert no_crc is not None and no_crc.crc_ok is None


def test_v2_needs_its_constant_count_and_an_irom0_stored_at_load_address_zero():
    img = bytearray(_v2(IROM0, SEGS))
    img[1] = 3
    assert E.parse_image(bytes(img)) is None
    img = bytearray(_v2(IROM0, SEGS))
    img[8:12] = struct.pack("<I", 0x40210000)
    assert E.parse_image(bytes(img)) is None
    img = bytearray(_v2(IROM0, SEGS))
    img[12:16] = struct.pack("<I", len(IROM0) - 8)  # not a multiple of 16: gen_appbin pads the irom0 segment to 16
    assert E.parse_image(bytes(img)) is None


def test_xor_fold_equals_the_byte_loop():
    for n in (0, 1, 2, 3, 7, 16, 255, 1000):
        data = bytes((i * 37 + 11) & 0xFF for i in range(n))
        assert E.xor_bytes(data) == _xor(data, 0)


def test_an_esp32_image_is_not_an_esp8266_one():
    # the 24-byte header's extended fields read as a first segment: wp_pin 0xEE ... a load address of 0xEE
    esp32 = struct.pack("<BBBBIBBBBHBHHBBBBB", 0xE9, 2, 2, 0x20, 0x40080000, 0xEE, 0, 0, 0, 5, 0, 0, 0xFFFF, 0, 0, 0, 0, 1)
    esp32 += _seg(0x3F400020, b"\0" * 64) + _seg(0x40080000, b"\0" * 64)
    assert E.parse_image(esp32) is None


# ---------------------------------------------------------------- a NONOS flash image


def _flash() -> bytes:
    boot = _v1([(IRAM, b"\x01\x02\x03\x04" * 20), (DRAM, b"boot v1.7 data\0\0")])
    user = _v2(IROM0, SEGS)
    flash = bytearray(b"\xff" * 0x20000)
    flash[0:len(boot)] = boot
    flash[0x1000:0x1000 + len(user)] = user
    flash[0x9000:0x9000 + len(user)] = user  # user2: the same bytes
    flash[0x1C000:0x1C080] = bytes(range(128))  # init data
    return bytes(flash)


def test_flash_image_lists_every_image_at_its_sector():
    f = _flash()
    imgs = E.scan_flash(f)
    assert [(i.offset, i.version) for i in imgs] == [(0, 1), (0x1000, 2), (0x9000, 2)]
    assert E.scan_flash(f[0x1000:]) != [] and E.scan_flash(b"\xff" * 0x2000) == []


def test_flash_image_is_split_per_image_and_region(tmp_path: Path):
    p = tmp_path / "flash.bin"
    p.write_bytes(_flash())
    r = scan(p, tmp_path / "w", isolate=False)
    kids = {n.path.rsplit("/", 1)[-1]: n for n in r.tree.nodes if n.path.startswith("flash.bin/")}
    assert set(kids) == {"image_000000.bin", "image_001000.bin", "image_009000.bin", "region_01c000.bin"}
    assert kids["image_001000.bin"].sha256 == kids["image_009000.bin"].sha256  # user1 and user2: one blob
    assert kids["image_001000.bin"].size == len(_v2(IROM0, SEGS))
    assert kids["image_001000.bin"].meta["esp_images"][0]["segments"][0]["kind"] == "irom0"
    assert kids["region_01c000.bin"].meta["flash_offset"] == "0x1c000"
    root = next(n for n in r.tree.nodes if n.path == "flash.bin")
    assert root.fmt == "esp-image" and len(root.meta["format_info"]["esp8266_images"]) == 3


def test_a_file_that_is_one_image_stays_whole(tmp_path: Path):
    """An SDK user1.bin is the application: its segments hold strings that only count together, so it is no container."""
    p = tmp_path / "user1.bin"
    p.write_bytes(_v2(IROM0, SEGS))
    r = scan(p, tmp_path / "w", isolate=False)
    assert [n.path for n in r.tree.nodes] == ["user1.bin"]


def test_the_sdk_release_string_and_boot_messages_are_read_together(tmp_path: Path):
    """In the SDK's images the release string sits in a data segment and the boot messages in irom0."""
    boot = b"\0".join([b"SDK ver: %s compiled @ Oct  9 2021 09:52:05", b"need boot 1.4+",
                       b"system param error, use last saved param!", b"rf cal sector: %d",
                       b"Firmware ONLY supports ESP8266!!!"]) + b"\0"
    irom = boot.ljust((len(boot) + 15) // 16 * 16 + 64, b"\0")
    rel = b"3.0.4(9532ceb)\0\0"
    p = tmp_path / "user1.bin"
    p.write_bytes(_v2(irom, [(IRAM, b"\x11\x22\x33\x44" * 40), (DRAM, rel)]))
    comps = scan(p, tmp_path / "w", isolate=False).components
    assert ("esp8266-nonos-sdk", "3.0.4") in {(c.name, c.version) for c in comps}, sorted(c.name for c in comps)


# ---------------------------------------------------------------- the RTOS-SDK-v3 descriptor rule

ESP_MAGIC = 0xABCD5432


def _desc() -> bytes:
    pad = lambda s, n: s[:n].ljust(n, b"\0")  # noqa: E731
    rec = (struct.pack("<II", ESP_MAGIC, 0) + b"\0" * 8 + pad(b"1", 32) + pad(b"acme_app", 32) + pad(b"12:00:00", 16)
           + pad(b"Jan  1 2026", 16) + pad(b"v3.4", 32) + b"\0" * 32)
    return rec.ljust(256, b"\0")


def _ext_image(first_load: int, second_load: int) -> tuple[bytes, int]:
    """A 24-byte-header image (the ESP8266 RTOS SDK v3 layout): the descriptor opens the first segment."""
    first = _desc() + b"\xff" * 64
    second = b"\xaa" * 128
    hdr = struct.pack("<BBBBI", 0xE9, 2, 2, 0x20, 0x40100004) + b"\xee" + bytes(15)
    return hdr + _seg(first_load, first) + _seg(second_load, second), 24 + 8


def test_descriptor_rule_reads_the_segment_chain_of_the_image():
    img, off = _ext_image(0x40200010, 0x3FFE8000)
    assert _esp8266_descriptor(img, off)
    esp32, off = _ext_image(0x3F400020, 0x3FFE8000)  # DROM: an ESP32 build
    assert not _esp8266_descriptor(esp32, off)
    # a descriptor that does not start a segment is not the first-in-the-flash-window one, whatever precedes it
    img2, off2 = _ext_image(0x40200010, 0x3FFE8000)
    assert not _esp8266_descriptor(img2, off2 + 8)


def test_descriptor_rule_in_a_v1_v2_image_is_its_irom0_segment():
    irom = _desc().ljust(512, b"\0")
    img = _v2(irom, SEGS)
    p = E.parse_image(img)
    assert _esp8266_descriptor(img, p.irom0.offset)
    assert not _esp8266_descriptor(img, p.segments[1].offset)


def test_descriptor_rule_falls_back_to_the_header_before_it_in_a_larger_file():
    blob = b"\xff" * 0x100 + struct.pack("<II", 0x40200010, 4096) + _desc()
    assert _esp8266_descriptor(blob, 0x108)
    blob = b"\xff" * 0x100 + struct.pack("<II", 0x3F400020, 4096) + _desc()
    assert not _esp8266_descriptor(blob, 0x108)
