"""Yocto image-buildinfo: distro, machine and layer revisions."""

from __future__ import annotations

from pathlib import Path

from firmbom.analyze.detectors.os_release import yocto_layers
from firmbom.scan import scan

from test_build_paths import _tar

BUILDINFO = b"""-----------------------
Build Configuration:  |
-----------------------
DISTRO = poky
DISTRO_VERSION = 4.0.15
MACHINE = raspberrypi4-64
TARGET_SYS = aarch64-poky-linux
-----------------------
Layer Revisions:      |
-----------------------
meta              = kirkstone:4f2b3d9c1a0e -- modified
meta-poky         = kirkstone:4f2b3d9c1a0e
meta-raspberrypi  = kirkstone:9a8b7c6d5e4f
"""


def test_yocto_layers():
    assert yocto_layers(BUILDINFO.decode()) == [("meta", "kirkstone:4f2b3d9c1a0e (modified)"),
                                                 ("meta-poky", "kirkstone:4f2b3d9c1a0e"),
                                                 ("meta-raspberrypi", "kirkstone:9a8b7c6d5e4f")]


def test_buildinfo_component(tmp_path: Path):
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/etc/buildinfo": BUILDINFO, "/etc/hostname": b"rpi\n"})
    c = next(c for c in scan(img, tmp_path / "w", isolate=False).components if c.name == "poky")
    assert c.version == "4.0.15"
    assert c.properties["firmbom:machine"] == "raspberrypi4-64"
    assert c.properties["firmbom:layer:meta-raspberrypi"] == "kirkstone:9a8b7c6d5e4f"
    assert c.properties["firmbom:yocto_target_sys"] == "aarch64-poky-linux"
