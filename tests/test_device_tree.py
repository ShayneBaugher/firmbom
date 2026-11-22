"""Board/SoC identity from device trees, grouped per SoC."""

from __future__ import annotations

from pathlib import Path

from firmbom.scan import scan

from test_build_paths import _tar
from test_secure_boot import _fdt


def _board(model: str, *compatible: str) -> bytes:
    return _fdt({"props": {"model": model.encode() + b"\0",
                           "compatible": b"".join(c.encode() + b"\0" for c in compatible)},
                 "children": {"cpus": {"props": {}, "children": {}}}})


def test_device_trees_grouped_per_soc(tmp_path: Path):
    overlay = _fdt({"props": {"compatible": b"brcm,bcm2835\0"},
                    "children": {"fragment@0": {"props": {}, "children": {}}}})
    img = tmp_path / "boot.tar"
    _tar(img, {
        "/boot/bcm2711-rpi-4-b.dtb": _board("Raspberry Pi 4 Model B", "raspberrypi,4-model-b", "brcm,bcm2711"),
        "/boot/bcm2711-rpi-400.dtb": _board("Raspberry Pi 400", "raspberrypi,400", "brcm,bcm2711"),
        "/boot/bcm2710-rpi-3-b.dtb": _board("Raspberry Pi 3 Model B", "raspberrypi,3-model-b", "brcm,bcm2837"),
        "/boot/overlays/i2c.dtbo": overlay,
    })
    devs = {c.name: c for c in scan(img, tmp_path / "w", isolate=False).components if c.type == "device"}
    assert sorted(devs) == ["brcm,bcm2711", "brcm,bcm2837"]
    d = devs["brcm,bcm2711"]
    assert d.supplier == "brcm"
    assert d.properties["firmbom:dt_models"] == "Raspberry Pi 4 Model B; Raspberry Pi 400"
    assert d.properties["firmbom:dt_boards"] == "2"
