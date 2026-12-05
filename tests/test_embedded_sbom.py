"""SBOMs shipped inside the image: declarations reconciled with what was detected."""

from __future__ import annotations

import json
from pathlib import Path

from firmbom.analyze.detectors.embedded_sbom import parse_cpe, parse_purl, sbom_packages
from firmbom.scan import scan

from test_build_paths import _tar

SPDX = {
    "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": "acme-image",
    "documentDescribes": ["SPDXRef-image"],
    "packages": [
        {"SPDXID": "SPDXRef-image", "name": "acme-image", "versionInfo": "4.2"},
        {"SPDXID": "SPDXRef-bb", "name": "busybox", "versionInfo": "1.36.1", "licenseDeclared": "GPL-2.0-only",
         "supplier": "Organization: OpenEmbedded ()"},
        {"SPDXID": "SPDXRef-z", "name": "zlib", "versionInfo": "1.3", "licenseDeclared": "Zlib",
         "externalRefs": [{"referenceCategory": "SECURITY", "referenceType": "cpe23Type",
                           "referenceLocator": "cpe:2.3:a:zlib:zlib:1.3:*:*:*:*:*:*:*"}]},
    ],
}
CDX = {
    "bomFormat": "CycloneDX", "specVersion": "1.5",
    "metadata": {"component": {"type": "firmware", "name": "acme-fw"}},
    "components": [{"type": "library", "name": "openssl", "version": "3.0.13", "purl": "pkg:deb/debian/openssl@3.0.13",
                    "licenses": [{"license": {"id": "Apache-2.0"}}],
                    "components": [{"type": "library", "name": "libcrypto", "version": "3.0.13"}]}],
}


def test_parsers():
    assert parse_purl("pkg:npm/%40scope/thing@1.0?x=1") == ("npm", "@scope", "thing")
    assert parse_purl("pkg:deb/debian/openssl@3") == ("deb", "debian", "openssl")
    assert parse_purl("nonsense") is None
    assert parse_cpe("cpe:2.3:a:zlib:zlib:1.3:*:*:*:*:*:*:*") == ("zlib:zlib", "a")
    assert parse_cpe("cpe:2.3:a:*:zlib:*") is None
    fmt, pkgs = sbom_packages(CDX)
    assert fmt == "cyclonedx" and [p["name"] for p in pkgs] == ["openssl", "libcrypto"]
    assert sbom_packages({"x": 1}) is None
    # firmbom's own output found in a scanned directory is not a vendor declaration
    assert sbom_packages({**CDX, "metadata": {"tools": {"components": [{"name": "firmbom"}]}}}) is None
    assert sbom_packages({**SPDX, "creationInfo": {"creators": ["Tool: firmbom-0.9"]}}) is None


SPDX3 = {
    "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
    "@graph": [
        {"type": "software_Sbom", "spdxId": "urn:sbom", "rootElement": ["urn:image"]},
        {"type": "software_Package", "spdxId": "urn:image", "name": "acme-image", "software_packageVersion": "4.2"},
        {"type": "software_Package", "spdxId": "urn:curl", "name": "curl", "software_packageVersion": "8.5.0",
         "software_packageUrl": "pkg:generic/curl@8.5.0",
         "externalIdentifier": [{"type": "ExternalIdentifier", "externalIdentifierType": "cpe23",
                                 "identifier": "cpe:2.3:a:haxx:curl:8.5.0:*:*:*:*:*:*:*"}]},
        {"type": "Relationship", "spdxId": "urn:rel"},
    ],
}


def test_spdx3_json_ld():
    fmt, pkgs = sbom_packages(SPDX3)
    assert fmt == "spdx"
    by = {p["name"]: p for p in pkgs}
    assert by["acme-image"]["root"] is True and by["curl"]["root"] is False
    assert by["curl"]["version"] == "8.5.0" and by["curl"]["purl"] == "pkg:generic/curl@8.5.0"
    assert by["curl"]["cpe"].startswith("cpe:2.3:a:haxx:curl:8.5.0")


def test_declared_version_that_disagrees_is_flagged_on_the_detected_component(tmp_path: Path):
    status = (b"Package: busybox\nVersion: 1.35.0-r0\nSource: busybox_1.35.0.bb\nStatus: install ok installed\n"
              b"Architecture: arm\n\n")
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/etc/hostname": b"x\n", "/usr/lib/opkg/status": status,
               "/usr/share/sbom/acme-image.spdx.json": json.dumps(SPDX).encode()})  # declares busybox 1.36.1
    by = {c.version: c for c in scan(img, tmp_path / "w", isolate=False).components if c.name == "busybox"}
    bb = by["1.35.0-r0"]  # what is installed stands; the declaration is a separate declared-only entry
    assert "1.36.1" in bb.properties["firmbom:declared_version_conflict"]
    assert by["1.36.1"].properties["firmbom:declared_only"] == "true"


def test_declared_packages_are_reconciled(tmp_path: Path):
    status = (b"Package: busybox\nVersion: 1.36.1-r0\nSource: busybox_1.36.1.bb\nStatus: install ok installed\n"
              b"Architecture: arm\n\nPackage: busybox-syslog\nVersion: 1.36.1-r0\nSource: busybox_1.36.1.bb\n"
              b"Status: install ok installed\nArchitecture: arm\n\n")
    img = tmp_path / "rootfs.tar"
    _tar(img, {
        "/etc/hostname": b"x\n",
        "/usr/lib/opkg/status": status,
        "/usr/share/sbom/acme-image.spdx.json": json.dumps(SPDX).encode(),
        "/opt/acme/bom.json": json.dumps(CDX).encode(),
    })
    comps = scan(img, tmp_path / "w", isolate=False).components
    by = {(c.name, c.version): c for c in comps}
    bb = by[("busybox", "1.36.1-r0")]
    assert bb.properties["firmbom:declared_in"].endswith("/usr/share/sbom/acme-image.spdx.json")
    assert "firmbom:declared_only" not in bb.properties
    assert any(e.method == "embedded-sbom" for e in bb.evidence)
    z = by[("zlib", "1.3")]
    assert z.properties["firmbom:declared_only"] == "true" and z.cpe.startswith("cpe:2.3:a:zlib:zlib:1.3")
    o = by[("openssl", "3.0.13")]
    assert o.purl == "pkg:deb/debian/openssl@3.0.13" and o.properties["firmbom:declared_only"] == "true"
    assert ("acme-image", "4.2") not in by  # the document's own subject
    assert ("libcrypto", "3.0.13") in by  # nested CycloneDX components count
