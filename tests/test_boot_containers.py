"""Boot-chain and router wrappers (Arm FIP, MediaTek header, SEAMA, Netgear CHK, Huawei UPDATE.APP)."""

from __future__ import annotations

import struct
from pathlib import Path

from firmbom.scan import scan

from test_build_paths import _tar

BL31 = bytes.fromhex("47d4086d4cfe98469b952950cbbd5a00")
BL33 = bytes.fromhex("d6d0eea7fcead54b97829934f234b6e4")
ODD = bytes.fromhex("00112233445566778899aabbccddeeff")


def _paths(r) -> set[str]:
    return {n.path.split("/", 1)[1] for n in r.tree.nodes if "/" in n.path}


def _fip(images: list[tuple[bytes, bytes]]) -> bytes:
    pos = 16 + 40 * (len(images) + 1)
    table, data = b"", b""
    for uuid, blob in images:
        table += uuid + struct.pack("<QQQ", pos + len(data), len(blob), 0)
        data += blob
    table += bytes(16) + struct.pack("<QQQ", pos + len(data), 0, 0)
    return struct.pack("<IIQ", 0xAA640001, 0x12345678, 0) + table + data


def test_arm_fip_images_named_by_fiptool_option(tmp_path: Path):
    p = tmp_path / "fip.bin"
    p.write_bytes(_fip([(BL31, b"\x11" * 300), (BL33, b"U-Boot 2023.04 (Jan 01 2024)\0" + b"\x22" * 300),
                        (ODD, b"\x33" * 50)]))
    r = scan(p, tmp_path / "w", isolate=False)
    paths = _paths(r)
    assert any(x.endswith("soc-fw.bl31") for x in paths)
    assert any(x.endswith("nt-fw.bl33") for x in paths)
    assert any(x.endswith("00112233-4455-6677-8899-aabbccddeeff") for x in paths)
    assert ("u-boot", "2023.04") in {(c.name, c.version) for c in r.components}


def test_mtk_header_seama_chk_and_update_app(tmp_path: Path):
    inner = tmp_path / "inner.tar"
    _tar(inner, {"/etc/os-release": b"ID=wrapos\nVERSION_ID=3\n"})
    body = inner.read_bytes()

    mtk = struct.pack("<II", 0x58881688, len(body)) + b"ROOTFS".ljust(32, b"\0")
    mtk = mtk.ljust(512, b"\xff") + body

    meta = b"dev=/dev/mtdblock/2\0type=firmware\0"
    seama = struct.pack(">IHHI", 0x5EA3A417, 0, len(meta), len(body)) + b"\0" * 16 + meta + body

    board = b"U12H139T00_NETGEAR\0"
    hlen = 40 + len(board)
    chk = (b"*#$^" + struct.pack(">I", hlen) + b"\0" * 8 + struct.pack(">4I", 0, 0, len(body), 0)
           + struct.pack(">II", 0, 0) + board + body)

    hdr = struct.pack("<III", 0xA55AAA55, 98, 1) + b"HW7x27xx" + struct.pack("<II", 0, len(body))
    hdr += b"2024.01.01".ljust(16, b"\0") + b"12.00.00".ljust(16, b"\0") + b"SYSTEM".ljust(16, b"\0")
    hdr += b"\0" * 16 + struct.pack("<HHH", 0, 4096, 0)
    app = bytes(92) + hdr + body

    for name, blob, child in (("mtk.img", mtk, "rootfs.bin"), ("fw.seama", seama, "firmware.bin"),
                              ("fw.chk", chk, "kernel.bin"), ("UPDATE.APP", app, "system.img")):
        p = tmp_path / name
        p.write_bytes(blob)
        r = scan(p, tmp_path / f"w-{name}", isolate=False)
        assert any(x.endswith(child) for x in _paths(r)), (name, sorted(_paths(r))[:10])
        assert ("wrapos", "3") in {(c.name, c.version) for c in r.components}, name


def test_seama_seal_and_truncated_fip_are_not_claimed(tmp_path: Path):
    from firmbom.extract.handlers.boot_containers import Fip, Seama
    p = tmp_path / "x.bin"
    p.write_bytes(struct.pack(">IHHI", 0x5EA3A417, 0, 0, 0) + b"\0" * 64)
    with open(p, "rb") as f:
        assert Seama().probe(f, 0, p.stat().st_size) is None
    blob = _fip([(BL31, b"\x11" * 300)])
    p.write_bytes(blob[:-100])  # image runs past the end
    with open(p, "rb") as f:
        assert Fip().probe(f, 0, p.stat().st_size) is None
