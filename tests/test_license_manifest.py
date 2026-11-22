"""Yocto license.manifest on an image without a package database."""

from __future__ import annotations

from pathlib import Path

from firmbom.analyze.detectors.embedded_sbom import parse_license_manifest
from firmbom.scan import scan

from test_build_paths import _tar

MANIFEST = b"""PACKAGE NAME: busybox
PACKAGE VERSION: 1.36.1
RECIPE NAME: busybox
LICENSE: GPL-2.0-only & bzip2-1.0.4

PACKAGE NAME: libssl3
PACKAGE VERSION: 3.2.1
RECIPE NAME: openssl
LICENSE: Apache-2.0

"""


def test_parse_license_manifest():
    recs = parse_license_manifest(MANIFEST.decode())
    assert [(r["name"], r["version"], r["recipe"]) for r in recs] == [
        ("busybox", "1.36.1", "busybox"), ("libssl3", "3.2.1", "openssl")]


def test_manifest_declares_packages(tmp_path: Path):
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/etc/hostname": b"x\n", "/usr/share/common-licenses/license.manifest": MANIFEST})
    by = {c.name: c for c in scan(img, tmp_path / "w", isolate=False).components}
    ssl = by["libssl3"]
    assert ssl.version == "3.2.1" and ssl.licenses == ["Apache-2.0"]
    assert ssl.properties.get("firmbom:source_package") == "openssl"
    assert ssl.properties.get("firmbom:declared_only") == "true"
    assert by["busybox"].version == "1.36.1"
