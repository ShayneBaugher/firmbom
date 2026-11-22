"""U-Boot environment blocks."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

from firmbom.analyze.detectors.uboot_env import find_envs
from firmbom.scan import scan

from test_build_paths import _tar

VARS = [b"arch=arm", b"baudrate=115200", b"bootargs=console=ttyS0,115200 root=/dev/mmcblk0p2 rootwait",
        b"bootcmd=run distro_bootcmd", b"bootdelay=2", b"verify=n"]


def _env(size: int = 0x2000, redundant: bool = False, pad: bytes = b"\0", vars_=VARS) -> bytes:
    data = b"\0".join(vars_) + b"\0\0"
    area = data + pad * (size - (5 if redundant else 4) - len(data))
    return struct.pack("<I", zlib.crc32(area)) + (b"\x01" if redundant else b"") + area


def test_find_envs():
    (off, size, red, pairs), = find_envs(_env())
    assert (off, size, red) == (0, 0x2000, False) and dict(pairs)["bootdelay"] == "2"
    flash = b"\xff" * 0x40000 + _env(0x4000, redundant=True) + b"\xff" * 0x1000
    (off, size, red, _), = find_envs(flash)
    assert (off, size, red) == (0x40000, 0x4000, True)
    # the header glued to a first pair whose key characters the CRC bytes could extend
    crcish = _env(vars_=[b"bootcmd=boot"] + VARS[:2])
    assert find_envs(b"\x00" * 0x100 + crcish)[0][0] == 0x100
    bad = bytearray(_env())
    bad[10] ^= 0x20
    assert find_envs(bytes(bad)) == []


def test_env_component(tmp_path: Path):
    img = tmp_path / "fw.tar"
    _tar(img, {"/dev-dumps/mtd3-u-boot-env.bin": _env()})
    r = scan(img, tmp_path / "w", isolate=False)
    c = next(c for c in r.components if c.name == "u-boot-env")
    p = c.properties
    assert c.type == "data" and p["firmbom:uboot_env_bootdelay"] == "2" and p["firmbom:uboot_env_verify"] == "n"
    assert "bootdelay >= 0" in p["firmbom:uboot_env_findings"] and "verify=n" in p["firmbom:uboot_env_findings"]
    assert "bootcmd" in p["firmbom:uboot_env_variables"].split(", ")
