"""Accuracy gate: a scan of an image whose contents are known must keep its recall, precision and exact versions.

The image is built from strings alone (no package database), so this measures detection, not parsing. The floors
are what the scanner reaches today; a change that lowers them fails the build. Extend IMAGE and TRUTH together."""

from __future__ import annotations

import json
from pathlib import Path

from firmbom.cli import main
from firmbom.scan import scan, write_outputs

ELF = b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x03\x00\x3e\x00\x01\x00\x00\x00" + bytes(40)
IMAGE = {
    "lib/libcrypto.so.1.1": b"OpenSSL 1.1.1w  11 Sep 2023",
    "lib/libz.so.1": b" deflate 1.2.13 Copyright 1995-2022 Jean-loup Gailly ",
    "usr/bin/dnsmasq": b"Dnsmasq version 2.89  Copyright (c) 2000-2023 Simon Kelley",
    "usr/sbin/dropbear": b"Dropbear v2022.83",
}
# what the image really contains (one component, lighttpd, is deliberately absent from the image: a miss)
TRUTH = [("openssl", "1.1.1w"), ("zlib", "1.2.13"), ("dnsmasq", "2.89"), ("dropbear", "2022.83"),
         ("lighttpd", "1.4.71")]


def _build(tmp_path: Path) -> tuple[Path, Path]:
    root = tmp_path / "root"
    for rel, text in IMAGE.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(ELF + bytes(64) + text + bytes(64))
    res = scan(root, tmp_path / "w", isolate=False)
    out = tmp_path / "out"
    written = write_outputs(res, out, ["cyclonedx"])
    truth = tmp_path / "truth.cdx.json"
    truth.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "library", "name": n, "version": v} for n, v in TRUTH]}))
    return truth, written["cyclonedx"]


def test_detection_floors(tmp_path: Path, capsys):
    truth, sbom = _build(tmp_path)
    floors = ["--min-recall", "0.8", "--min-precision", "0.8", "--min-f1", "0.8", "--min-version-exact", "1.0"]
    assert main(["compare", str(truth), str(sbom), *floors]) == 0, capsys.readouterr()
    # the gate bites: a floor above what a one-component miss allows fails
    assert main(["compare", str(truth), str(sbom), "--min-recall", "0.9"]) == 3
