"""Rockchip update.img (RKFW wrapping RKAF) is unpacked into its partitions."""

from __future__ import annotations

import struct
from pathlib import Path

from firmbom.scan import scan

from test_build_paths import _tar


def _rkaf(parts: list[tuple[str, str, bytes]]) -> bytes:
    hdr_len = 140 + 112 * 16 + 0x74
    data = b""
    entries = b""
    pos = hdr_len
    for name, fname, blob in parts:
        entries += (name.encode().ljust(32, b"\0") + fname.encode().ljust(60, b"\0")
                    + struct.pack("<5I", 0, pos + len(data), 0, len(blob), len(blob)))
        data += blob
    entries = entries.ljust(112 * 16, b"\0")
    total = hdr_len + len(data)
    hdr = (b"RKAF" + struct.pack("<I", total) + b"rk3399-hu".ljust(34, b"\0") + b"RK3399".ljust(30, b"\0")
           + b"ACME".ljust(56, b"\0") + struct.pack("<3I", 0, 0x01020003, len(parts)) + entries + b"\0" * 0x74)
    return hdr + data


def _rkfw(loader: bytes, image: bytes) -> bytes:
    head = bytearray(0x66)
    head[:4] = b"RKFW"
    struct.pack_into("<H", head, 4, 0x66)
    struct.pack_into("<4I", head, 0x19, 0x66, len(loader), 0x66 + len(loader), len(image))
    return bytes(head) + loader + image


def test_rockchip_update_img(tmp_path: Path):
    rootfs_tar = tmp_path / "inner.tar"
    _tar(rootfs_tar, {"/etc/os-release": b"ID=acmeos\nVERSION_ID=4.2\n", "/usr/bin/tool": b"#!/bin/sh\n"})
    img = _rkfw(b"LDR" * 300, _rkaf([("parameter", "parameter.txt", b"FIRMWARE_VER:8.1\n"),
                                      ("rootfs", "Image/rootfs.tar", rootfs_tar.read_bytes())]))
    p = tmp_path / "update.img"
    p.write_bytes(img)
    r = scan(p, tmp_path / "w", isolate=False)
    assert ("acmeos", "4.2") in {(c.name, c.version) for c in r.components}
