"""Vendor update packages (Rockchip RKFW/RKAF, Amlogic) are unpacked into their partitions."""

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


def _aml(items: list[tuple[str, str, bytes]], version: int = 2) -> bytes:
    tlen, isize = {1: (32, 128), 2: (256, 576)}[version]
    pos = 64 + isize * len(items)
    table, data = b"", b""
    for main, sub, blob in items:
        e = struct.pack("<IIQQQ", 0, 0, 0, pos + len(data), len(blob)) + main.encode().ljust(tlen, b"\0") \
            + sub.encode().ljust(tlen, b"\0")
        table += e.ljust(isize, b"\0")
        data += blob
    total = pos + len(data)
    hdr = struct.pack("<3IQII", 0, version, 0x27B51956, total, 4, len(items)).ljust(64, b"\0")
    return hdr + table + data


def test_amlogic_upgrade_package(tmp_path: Path):
    inner = tmp_path / "inner.tar"
    _tar(inner, {"/etc/os-release": b"ID=amlos\nVERSION_ID=9\n"})
    for version in (1, 2):
        p = tmp_path / f"aml{version}.img"
        p.write_bytes(_aml([("USB", "DDR", b"\x01" * 600), ("PARTITION", "system", inner.read_bytes())], version))
        r = scan(p, tmp_path / f"w{version}", isolate=False)
        assert ("amlos", "9") in {(c.name, c.version) for c in r.components}


def _npk(files: dict[str, bytes], rootfs: bytes) -> bytes:
    """A RouterOS package: SquashFS part (21) and a zlib FileContainer part (4) of 30-byte-header records."""
    import zlib
    recs = b""
    for name, data in files.items():
        recs += struct.pack("<HH20xIH", 0o100755, 0, len(data), len(name)) + name.encode() + data
    parts = b""
    for typ, data in ((21, rootfs), (4, zlib.compress(recs))):
        parts += struct.pack("<HI", typ, len(data)) + data
    return struct.pack("<II", 0xBAD0F11E, len(parts)) + parts


def test_routeros_package_files_outside_the_squashfs(tmp_path: Path):
    """RouterOS 7 keeps boot/kernel and bin/bash in the package's FileContainer: each is scanned under its own
    name, and the kernel (a loader stub carrying its image xz-compressed, no plain banner) is unpacked."""
    import lzma
    rootfs = tmp_path / "rootfs.tar"
    _tar(rootfs, {"/etc/os-release": b"ID=routeros\nVERSION_ID=7.16.2\n"})
    elf = b"\x7fELF\x01\x02\x01" + bytes(57)
    kernel = elf + bytes(0x2000) + lzma.compress(b"\0Linux version 5.6.3 (agent@ci) (gcc version 11.1.0 (GCC)) #2 "
                                                  b"Tue Nov 26 12:44:39 UTC 2024\0" + bytes(4096), format=lzma.FORMAT_XZ)
    kernel += bytes((1 << 20) - len(kernel) + 16)
    tool = elf + b"\0OpenSSL 1.1.1w  11 Sep 2023\0" + bytes(256)
    p = tmp_path / "routeros-7.16.2-mipsbe.npk"
    p.write_bytes(_npk({"boot/kernel": kernel, "bin/tool": tool}, rootfs.read_bytes()))
    r = scan(p, tmp_path / "w", isolate=False)
    found = {(c.name, c.version): c.files for c in r.components}
    # the package's root file system here is a tar, not a SquashFS: the handler rejects it (no squashfs magic), so
    # only the FileContainer's files are scanned (emitted under npk-files/)
    assert any(f.endswith("npk-files/bin/tool") for f in found[("openssl", "1.1.1w")]), sorted(found)
    assert any("npk-files/boot/kernel/" in f for f in found[("linux_kernel", "5.6.3")])


def test_a_kernel_loader_with_a_load_segment_is_carved_not_laid_out_as_flash(tmp_path: Path):
    """RouterOS 7's mipsbe boot/kernel is an ET_EXEC loader with one small PT_LOAD and no kernel sections; its
    image follows xz-compressed. It is a kernel (carved for that image), not bare-metal firmware whose load
    segments make a flash image (which would leave the compressed kernel and initramfs unread)."""
    import lzma
    stub = b"\x24\x02\x00\x01" * 64
    ehdr = (b"\x7fELF\x01\x02\x01" + bytes(9)
            + struct.pack(">HHIIIIIHHHHHH", 2, 8, 1, 0x80000000, 52, 0, 0, 52, 32, 1, 40, 0, 0))
    phdr = struct.pack(">8I", 1, 0x100, 0x80000000, 0x80000000, len(stub), len(stub), 5, 0x10)
    kernel = (ehdr + phdr).ljust(0x100, b"\0") + stub
    kernel += bytes(0x2000) + lzma.compress(b"\0Linux version 5.6.3 (agent@ci) (gcc version 11.1.0 (GCC)) #2 "
                                            b"Tue Nov 26 12:44:39 UTC 2024\0" + bytes(4096), format=lzma.FORMAT_XZ)
    kernel += bytes((1 << 20) - len(kernel) + 16)
    rootfs = tmp_path / "rootfs.tar"
    _tar(rootfs, {"/etc/os-release": b"ID=routeros\nVERSION_ID=7.16.2\n"})
    p = tmp_path / "routeros-7.16.2-mipsbe.npk"
    p.write_bytes(_npk({"boot/kernel": kernel}, rootfs.read_bytes()))
    r = scan(p, tmp_path / "w", isolate=False)
    found = {(c.name, c.version): c.files for c in r.components}
    assert any("npk-files/boot/kernel/" in f for f in found.get(("linux_kernel", "5.6.3"), [])), sorted(found)


def test_rockchip_update_img(tmp_path: Path):
    rootfs_tar = tmp_path / "inner.tar"
    _tar(rootfs_tar, {"/etc/os-release": b"ID=acmeos\nVERSION_ID=4.2\n", "/usr/bin/tool": b"#!/bin/sh\n"})
    img = _rkfw(b"LDR" * 300, _rkaf([("parameter", "parameter.txt", b"FIRMWARE_VER:8.1\n"),
                                      ("rootfs", "Image/rootfs.tar", rootfs_tar.read_bytes())]))
    p = tmp_path / "update.img"
    p.write_bytes(img)
    r = scan(p, tmp_path / "w", isolate=False)
    assert ("acmeos", "4.2") in {(c.name, c.version) for c in r.components}
