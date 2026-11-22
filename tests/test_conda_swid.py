"""conda environments (conda-meta) and ISO/IEC 19770-2 SWID tags."""

from __future__ import annotations

import json
from pathlib import Path

from firmbom.scan import scan

from test_build_paths import _tar

SWID = b"""<?xml version="1.0" encoding="UTF-8"?>
<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="Acme Gateway OS"
  tagId="com.acme.gateway-os-4.2" version="4.2.1" versionScheme="multipartnumeric">
  <Entity name="Acme Devices &amp; Co" regid="acme.example" role="tagCreator softwareCreator"/>
</SoftwareIdentity>
"""
SWID_SUPPLEMENTAL = b"""<SoftwareIdentity name="Acme extra" tagId="x" version="1" supplemental="true">
<Entity name="Acme" regid="acme.example" role="tagCreator"/></SoftwareIdentity>"""


def test_conda_package_owns_its_files_and_swid_tag(tmp_path: Path):
    meta = {"name": "zstd", "version": "1.5.6", "build": "ha6fb4c9_0", "build_number": 0,
            "channel": "https://conda.anaconda.org/conda-forge/", "subdir": "linux-64", "license": "BSD-3-Clause",
            "files": ["lib/libzstd.so.1.5.6", "bin/zstd"]}
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/opt/env/conda-meta/zstd-1.5.6-ha6fb4c9_0.json": json.dumps(meta).encode(),
               "/opt/env/conda-meta/history": b"==> 2024-01-01 <==\n",
               "/opt/env/lib/libzstd.so.1.5.6": b"\x7fELF" + bytes(600),
               "/opt/env/bin/zstd": b"#!/bin/sh\n" + bytes(600),
               "/usr/lib/swidtag/acme.example/com.acme.gateway-os-4.2.swidtag": SWID,
               "/usr/lib/swidtag/acme.example/extra.swidtag": SWID_SUPPLEMENTAL})
    r = scan(img, tmp_path / "w", isolate=False)
    z = next(c for c in r.components if (c.purl or "").startswith("pkg:conda/zstd@"))
    assert z.version == "1.5.6" and z.licenses == ["BSD-3-Clause"]
    assert z.properties["firmbom:conda_channel"] == "https://conda.anaconda.org/conda-forge"
    assert sorted(f.split("/opt/env/", 1)[1] for f in z.files) == ["bin/zstd", "lib/libzstd.so.1.5.6"]
    s = [c for c in r.components if (c.purl or "").startswith("pkg:swid/")]
    assert [(c.name, c.version, c.supplier) for c in s] == [("Acme Gateway OS", "4.2.1", "Acme Devices & Co")]
    assert s[0].purl.startswith("pkg:swid/acme.example/")
    assert s[0].properties["firmbom:swid_tagid"] == "com.acme.gateway-os-4.2"
