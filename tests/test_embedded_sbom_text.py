"""SBOMs shipped inside the image in SPDX tag-value and CycloneDX XML syntax."""

from __future__ import annotations

from pathlib import Path

from firmbom.analyze.detectors.embedded_sbom_text import parse_document, parse_tag_value
from firmbom.scan import scan

from test_build_paths import _tar

# spdx/spdx-examples software/example6/spdx2.2/example6-lib.spdx (first package blocks, trimmed)
SPDX_REAL = b"""SPDXVersion: SPDX-2.2
DataLicense: CC0-1.0
SPDXID: SPDXRef-DOCUMENT
DocumentName: go-lib
DocumentNamespace: https://swinslow.net/spdx-examples/example6/go-lib-v2
Creator: Person: Steve Winslow (steve@swinslow.net)
Created: 2021-08-26T01:55:00Z

##### Package representing the Go distribution

PackageName: go-1.15
SPDXID: SPDXRef-Package-godist
PackageFileName: go_6715.snap
PackageVersion: 1.15.4
PackageSupplier: Organization: Canonical Ltd.
PackageOriginator: Organization: Google LLC
PackageDownloadLocation: NOASSERTION
FilesAnalyzed: false
PackageChecksum: SHA256: 0d6e1420facd978e532eae7bd5cb6378b65522c12fa9dcf682129e698c34d1b2
PackageHomePage: https://golang.org/
PackageSourceInfo: installed using Ubuntu snap file, see https://snapcraft.io/go
PackageLicenseConcluded: NOASSERTION
PackageLicenseDeclared: LicenseRef-Golang-BSD-plus-Patents
PackageCopyrightText: Copyright (c) 2009 The Go Authors. All rights reserved.
PackageSummary: Ubuntu snap distribution of Golang v1.15.4 linux/amd64

Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-Package-godist

##### Package representing the Go compiler

PackageName: go
SPDXID: SPDXRef-Package-go-compiler
PackageFileName: go
PackageVersion: 1.15.4
PackageDownloadLocation: NOASSERTION
FilesAnalyzed: false
PackageChecksum: SHA256: 4448b9e62b3c364a073808e22643985d9f49c4ad44aa11d8e4a17c49600a7c3a
PackageLicenseConcluded: NOASSERTION
PackageLicenseDeclared: NOASSERTION
PackageCopyrightText: NOASSERTION

Relationship: SPDXRef-Package-godist CONTAINS SPDXRef-Package-go-compiler

PackageName: go.fmt
SPDXID: SPDXRef-Package-go.fmt
PackageVersion: 1.15.4
PackageDownloadLocation: NOASSERTION
FilesAnalyzed: false
PackageLicenseConcluded: NOASSERTION
PackageLicenseDeclared: NOASSERTION
PackageCopyrightText: NOASSERTION
PackageComment: This represents the fmt standard library, not the gofmt command.

Relationship: SPDXRef-Package-godist CONTAINS SPDXRef-Package-go.fmt
"""

# hand-written in the tag-value syntax of the SPDX 2.3 specification (ExternalRef, purpose, multi-line text)
SPDX_SYNTH = b"""SPDXVersion: SPDX-2.3
DataLicense: CC0-1.0
SPDXID: SPDXRef-DOCUMENT
DocumentName: acme-fw
DocumentNamespace: https://example.com/acme-fw
Created: 2024-01-01T00:00:00Z

PackageName: acme-fw
SPDXID: SPDXRef-acme
PackageVersion: 4.2
PackageDownloadLocation: NOASSERTION
FilesAnalyzed: false

Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-acme

PackageName: zlib
SPDXID: SPDXRef-zlib
PackageVersion: 1.3
PackageSupplier: Organization: Acme Libs
PackageDownloadLocation: NOASSERTION
PrimaryPackagePurpose: LIBRARY
PackageLicenseConcluded: NOASSERTION
PackageLicenseDeclared: Zlib
PackageDescription: <text>
PackageVersion: 9.9.9
</text>
ExternalRef: PACKAGE-MANAGER purl pkg:generic/zlib@1.3
ExternalRef: SECURITY cpe23Type cpe:2.3:a:zlib:zlib:1.3:*:*:*:*:*:*:*

PackageName: openssl
SPDXID: SPDXRef-openssl
PackageVersion: NOASSERTION
PackageDownloadLocation: NOASSERTION
PackageLicenseConcluded: Apache-2.0
PackageLicenseDeclared: NOASSERTION
"""

# trimmed from cdx-laravel-7.12.0 bom.1.1.xml (spdx.org CycloneDX examples: CycloneDX/bom-examples SBOM/laravel-7.12.0)
CDX_REAL = b"""<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.1" version="1">
  <components>
    <component type="library">
      <group><![CDATA[asm89]]></group>
      <name><![CDATA[stack-cors]]></name>
      <version><![CDATA[1.3.0]]></version>
      <description><![CDATA[Cross-origin resource sharing library and stack middleware]]></description>
      <licenses>
        <license>
          <id><![CDATA[MIT]]></id>
        </license>
      </licenses>
      <purl><![CDATA[pkg:composer/asm89/stack-cors@1.3.0]]></purl>
    </component>
  </components>
</bom>
"""

# nested components, a licence expression, a supplier and no purl (synthetic, CycloneDX 1.4 XML)
CDX_SYNTH = b"""<?xml version="1.0"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.4" version="1">
  <metadata><component type="application"><name>acme-fw</name><version>1</version></component></metadata>
  <components>
    <component type="library" bom-ref="core">
      <group>org.acme</group>
      <name>core</name>
      <version>2.0</version>
      <licenses><expression>Apache-2.0 OR MIT</expression></licenses>
      <supplier><name>Acme</name></supplier>
      <components>
        <component type="library"><name>inner</name><version>0.1</version></component>
      </components>
    </component>
  </components>
</bom>
"""

CDX_BOMB = b"""<?xml version="1.0"?>
<!DOCTYPE bom [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]>
<bom xmlns="http://cyclonedx.org/schema/bom/1.4"><components><component type="library">
<name>&b;</name><version>1</version></component></components></bom>
"""


def _scan(tmp_path: Path, files: dict[str, bytes]):
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/etc/hostname": b"x\n", **files})
    return scan(img, tmp_path / "w", isolate=False).components


def test_spdx_tag_value_real_example():
    fmt, pkgs = parse_document(SPDX_REAL)
    assert fmt == "spdx"
    assert [(p["name"], p["version"], p["root"]) for p in pkgs] == [
        ("go-1.15", "1.15.4", True), ("go", "1.15.4", False), ("go.fmt", "1.15.4", False)]
    assert pkgs[0]["supplier"] == "Canonical Ltd." and pkgs[0]["licenses"] == ["LicenseRef-Golang-BSD-plus-Patents"]
    assert pkgs[1]["licenses"] == []  # NOASSERTION is not a licence


def test_spdx_tag_value_fields():
    pkgs, described = parse_tag_value(SPDX_SYNTH.decode())
    assert described == {"SPDXRef-acme"}
    by = {p["name"]: p for p in pkgs}
    z = by["zlib"]
    assert z["version"] == "1.3"  # the PackageVersion inside <text> is not a field
    assert z["purl"] == "pkg:generic/zlib@1.3" and z["cpe"] == "cpe:2.3:a:zlib:zlib:1.3:*:*:*:*:*:*:*"
    assert z["purpose"] == "LIBRARY" and z["supplier"] == "Organization: Acme Libs"
    assert by["openssl"].get("version") == "NOASSERTION"


def test_cyclonedx_xml_real_example():
    fmt, pkgs = parse_document(CDX_REAL)
    assert fmt == "cyclonedx"
    assert pkgs == [{"name": "stack-cors", "version": "1.3.0", "purl": "pkg:composer/asm89/stack-cors@1.3.0",
                     "cpe": None, "licenses": ["MIT"], "supplier": None, "type": "library", "root": False}]


def test_cyclonedx_xml_nested_group_expression():
    fmt, pkgs = parse_document(CDX_SYNTH)
    by = {p["name"]: p for p in pkgs}
    assert set(by) == {"org.acme/core", "inner"}  # metadata.component is the product, not a component
    assert by["org.acme/core"]["licenses"] == ["Apache-2.0 OR MIT"] and by["org.acme/core"]["supplier"] == "Acme"
    assert by["inner"]["version"] == "0.1"


def test_doctype_and_entities_are_refused():
    assert parse_document(CDX_BOMB) is None


def test_end_to_end_spdx_and_cyclonedx(tmp_path: Path):
    comps = _scan(tmp_path, {"/usr/share/spdx/acme-fw.spdx": SPDX_SYNTH, "/usr/share/sbom/bom.xml": CDX_SYNTH})
    zlib = next(c for c in comps if c.name == "zlib")
    assert zlib.version == "1.3" and zlib.purl == "pkg:generic/zlib@1.3"
    assert zlib.files == [] and zlib.properties["firmbom:declared_only"] == "true"
    assert zlib.properties["firmbom:declared_in"].endswith("/usr/share/spdx/acme-fw.spdx")
    assert zlib.licenses == ["Zlib"] and zlib.supplier == "Acme Libs"
    assert not any(c.name == "acme-fw" for c in comps)  # the document's subject is not reported
    core = next(c for c in comps if c.name == "org.acme/core")
    assert core.version == "2.0" and core.properties["firmbom:declared_only"] == "true"


def test_end_to_end_real_spdx_example(tmp_path: Path):
    comps = _scan(tmp_path, {"/usr/share/spdx/go-lib.spdx": SPDX_REAL})
    by = {c.name: c for c in comps if c.name in ("go", "go.fmt")}
    assert by["go.fmt"].version == "1.15.4" and by["go.fmt"].properties["firmbom:declared_only"] == "true"
    assert "go-1.15" not in {c.name for c in comps}


def test_end_to_end_real_cyclonedx_example(tmp_path: Path):
    comps = _scan(tmp_path, {"/var/www/vendor/bom.xml": CDX_REAL})
    c = next(c for c in comps if c.name == "stack-cors")
    assert c.version == "1.3.0" and c.purl == "pkg:composer/asm89/stack-cors@1.3.0"


def test_malformed_inputs_yield_nothing(tmp_path: Path):
    assert parse_document(b"") is None
    assert parse_document(bytes(range(256)) * 16) is None  # garbage
    assert parse_document(SPDX_REAL.decode().encode("utf-16")) is None  # wrong encoding for tag-value
    assert parse_document(SPDX_REAL[:200]) is not None  # truncated tag-value: parsed as far as it goes, no raise
    comps = _scan(tmp_path, {
        "/usr/share/sbom/empty.spdx": b"",
        "/usr/share/sbom/garbage.spdx": bytes(range(256)) * 16,
        "/usr/share/sbom/trunc.xml": CDX_REAL[:120],
        "/usr/share/sbom/latin1.xml": CDX_REAL.replace(b"stack-cors", b"caf\xe9"),  # Latin-1 under UTF-8
        "/usr/share/sbom/bomb.xml": CDX_BOMB,
        "/usr/share/sbom/huge.spdx": b"SPDXVersion: SPDX-2.3\nPackageName: " + b"x" * 300000 + b"\nPackageVersion: 1\n",
    })
    assert not any(c.name.startswith(("aaaa", "caf")) or len(c.name) > 256 for c in comps)


def test_hostile_version_is_dropped(tmp_path: Path):
    doc = b"SPDXVersion: SPDX-2.3\nPackageName: huge\nSPDXID: SPDXRef-h\nPackageVersion: " + b"9" * 5000 + b"\n"
    comps = _scan(tmp_path, {"/usr/share/spdx/huge.spdx": doc})
    h = next(c for c in comps if c.name == "huge")
    assert h.version is None  # an absurd version string is not a version

