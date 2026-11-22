"""USB DFU firmware files: DFU 1.0 suffix and STM32 DfuSe containers."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

from firmbom.analyze.detectors.firmware_meta import dfu_suffix
from firmbom.scan import scan


def _suffix(body: bytes, vid: int, pid: int, dev: int = 0xFFFF, bcd: int = 0x0100) -> bytes:
    s = struct.pack("<HHHH", dev, pid, vid, bcd) + b"UFD" + bytes([16])
    return body + s + struct.pack("<I", zlib.crc32(body + s) ^ 0xFFFFFFFF)


def _dfuse(elements: list[tuple[int, bytes]], name: bytes = b"Internal Flash") -> bytes:
    elems = b"".join(struct.pack("<II", a, len(d)) + d for a, d in elements)
    target = b"Target" + bytes([0]) + struct.pack("<I", 1) + name.ljust(255, b"\0") + struct.pack(
        "<II", len(elems), len(elements)) + elems
    body = b"DfuSe" + bytes([1]) + struct.pack("<IB", 11 + len(target), 1) + target
    return _suffix(body, 0x0483, 0xDF11, 0x0200, 0x011A)


def test_suffix():
    f = _suffix(b"\x00" * 100, 0x1915, 0x521F, 0x0102)
    assert dfu_suffix(f[-16:], zlib.crc32(f[:-4]) ^ 0xFFFFFFFF) == {"vid": 0x1915, "pid": 0x521F,
                                                                    "bcd_device": 0x0102, "dfuse": False}
    bad = bytearray(f)
    bad[5] ^= 1
    assert dfu_suffix(bytes(bad[-16:]), zlib.crc32(bytes(bad[:-4])) ^ 0xFFFFFFFF) is None


def test_dfu_component(tmp_path: Path):
    p = tmp_path / "radio_app.dfu"
    p.write_bytes(_suffix(b"\x10\x20" * 2000, 0x1915, 0x521F, 0x0102))
    c = next(c for c in scan(p, tmp_path / "w", isolate=False).components if c.name == "radio_app")
    assert c.supplier == "Nordic Semiconductor" and c.version == "1.02"
    assert c.properties["firmbom:usb_id"] == "1915:521f"


def test_dfuse_elements_extracted(tmp_path: Path):
    zlib_banner = b" deflate 1.2.13 Copyright 1995-2022 Jean-loup Gailly and Mark Adler \0" + bytes(64)
    p = tmp_path / "sensor.dfu"
    p.write_bytes(_dfuse([(0x08000000, b"\x00\x50\x00\x20" + bytes(400)), (0x08004000, zlib_banner)]))
    r = scan(p, tmp_path / "w", isolate=False)
    c = next(c for c in r.components if c.name == "sensor")
    assert c.supplier == "STMicroelectronics" and c.properties["firmbom:dfu_format"] == "DfuSe"
    assert any(x.name == "zlib" and x.version == "1.2.13" for x in r.components)
    assert any(n.path.endswith("08004000.bin") for n in r.tree.nodes)
