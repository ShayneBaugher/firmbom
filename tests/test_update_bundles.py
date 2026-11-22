"""SWUpdate, RAUC and Mender update metadata; Ubuntu Core snaps."""

from __future__ import annotations

import json
from pathlib import Path

from firmbom.scan import scan

from test_build_paths import _tar

SW_DESCRIPTION = b"""software =
{
    version = "2.4.1";
    description = "Gateway firmware";
    hardware-compatibility: [ "1.0", "1.2" ];
    images: (
        {
            filename = "rootfs.ext4.gz";
            device = "/dev/mmcblk0p2";
            name = "rootfs";
            version = "2.4.1-r0";
        }
    );
}
"""
RAUC = b"""[update]
compatible=acme-gateway
version=2024.05
build=20240501123000

[image.rootfs]
filename=rootfs.ext4
sha256=00
"""
MENDER = json.dumps({"payloads": [{"type": "rootfs-image"}],
                     "artifact_provides": {"artifact_name": "release-7", "rootfs-image.version": "7.0.3"},
                     "artifact_depends": {"device_type": ["raspberrypi4"]}}).encode()
SNAP_YAML = b"name: mosquitto\nversion: '2.0.18'\nsummary: MQTT broker\nbase: core22\ngrade: stable\nconfinement: strict\n" \
            b"apps:\n  mosquitto:\n    command: launcher.sh\n"
SNAP_MANIFEST = b"snapcraft-version: 8.0\nprimed-stage-packages:\n- libssl3=3.0.2-0ubuntu1.15\n- libwrap0:arm64=7.6.q-31build2\n" \
                b"build-packages:\n- gcc=4:11.2.0-1ubuntu1\n"


def test_update_metadata_and_snaps(tmp_path: Path):
    img = tmp_path / "bundle.tar"
    _tar(img, {
        "/gw-2.4.1.swu.d/sw-description": SW_DESCRIPTION,
        "/rauc/manifest.raucm": RAUC,
        "/mender/header-info": MENDER,
        "/snaps/mosquitto/meta/snap.yaml": SNAP_YAML,
        "/snaps/mosquitto/snap/manifest.yaml": SNAP_MANIFEST,
        "/snaps/mosquitto/usr/sbin/mosquitto": b"#!bin\n",
    })
    comps = scan(img, tmp_path / "w", isolate=False).components
    by = {c.name: c for c in comps}
    sw = by["gw-2.4.1.swu.d"]
    assert sw.version == "2.4.1"
    assert sw.properties["firmbom:update_images"] == "rootfs 2.4.1-r0"
    assert sw.properties["firmbom:hardware_compatibility"] == "1.0, 1.2"
    assert by["acme-gateway"].version == "2024.05" and by["acme-gateway"].properties["firmbom:update_format"] == "rauc"
    assert by["release-7"].version == "7.0.3"
    assert by["release-7"].properties["firmbom:hardware_compatibility"] == "raspberrypi4"
    m = by["mosquitto"]
    assert m.version == "2.0.18" and m.type == "application"
    assert any(f.endswith("/usr/sbin/mosquitto") for f in m.files)
    debs = {c.name: c.version for c in comps if c.properties.get("firmbom:snap") == "mosquitto"}
    assert debs == {"libssl3": "3.0.2-0ubuntu1.15", "libwrap0": "7.6.q-31build2"}
