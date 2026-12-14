"""SBOM writers (CycloneDX 1.6 and 1.7, SPDX 2.3 and 3.0.1) and the sbom operations (import, compare, merge,
validate): determinism, shuffle invariance, schema validity, and round trips."""

from __future__ import annotations

import copy
import json
import random
from pathlib import Path

import pytest

from firmbom.sbomtools import sbom_ops
from firmbom.model import Component, Evidence
from firmbom.output.cyclonedx import to_cyclonedx
from firmbom.output.spdx import to_spdx
from firmbom.output.spdx3 import to_spdx3


def _components() -> tuple[Component, list[Component], dict[str, list[str]]]:
    root = Component(bom_ref="fw-root", name="router-fw", version="1.0", type="firmware", origin="firmware",
                     hashes={"SHA-256": "1" * 64})
    ssl = Component(
        bom_ref="openssl-3", name="openssl", version="3.0.8", type="library", origin="open-source",
        supplier="OpenSSL Software Foundation", licenses=["Apache-2.0"], purl="pkg:generic/openssl@3.0.8",
        cpe="openssl:openssl:3.0.8", hashes={"SHA-256": "a" * 64}, confidence=0.9,
        evidence=[Evidence("signature:openssl", "banner", location="/usr/lib/libssl.so.3",
                           quote="OpenSSL 3.0.8 7 Feb 2023", confidence=0.9),
                  Evidence("package-db:opkg", "opkg status", location="/usr/lib/opkg/status", confidence=0.95)],
        files=["/usr/lib/libssl.so.3"])
    zlib = Component(bom_ref="zlib-4", name="zlib", version="1.2.13", type="library", origin="open-source",
                     licenses=["Zlib"], files=["/lib/libz.so"],
                     evidence=[Evidence("elf:soname", "soname libz.so.1", location="/lib/libz.so")])
    busy = Component(bom_ref="busybox-5", name="busybox", version="1.36.1", type="application",
                     origin="open-source", licenses=["GPL-2.0-only"], purl="pkg:generic/busybox@1.36.1",
                     evidence=[Evidence("busybox", "banner", location="/bin/busybox", quote="BusyBox v1.36.1")])
    vendor = Component(bom_ref="vendor-x-7", name="vendorlib", version="2.1", type="library", origin="proprietary",
                       licenses=["LicenseRef-proprietary"],
                       evidence=[Evidence("signature:vendor", "vendor string")])
    ssl.contains = ["zlib-4"]  # zlib is built into libssl: nested in CycloneDX, CONTAINS in SPDX
    deps = {"busybox-5": ["zlib-4"], "openssl-3": ["zlib-4"]}
    return root, [ssl, zlib, busy, vendor], deps


def _writers(comps: list[Component], root: Component, deps: dict[str, list[str]]) -> dict[str, str]:
    return {
        "cdx16": json.dumps(to_cyclonedx(comps, root, deps, {}, None, spec_version="1.6"), indent=1),
        "cdx17": json.dumps(to_cyclonedx(comps, root, deps, {}, None, spec_version="1.7"), indent=1),
        "spdx23": json.dumps(to_spdx(comps, root, deps, "router-fw"), indent=1),
        "spdx3": json.dumps(to_spdx3(comps, root, deps, "router-fw"), indent=1),
    }


def _shuffled(comps: list[Component], seed: int) -> list[Component]:
    rng = random.Random(seed)
    out = copy.deepcopy(comps)
    rng.shuffle(out)
    for c in out:
        rng.shuffle(c.evidence)
        rng.shuffle(c.files)
    return out


def test_writers_are_byte_identical_across_runs():
    root, comps, deps = _components()
    first = _writers(comps, root, deps)
    again = _writers(copy.deepcopy(comps), copy.deepcopy(root), deps)
    assert first == again


@pytest.mark.parametrize("seed", range(25))
def test_writers_ignore_candidate_order(seed):
    root, comps, deps = _components()
    base = _writers(comps, root, deps)
    assert _writers(_shuffled(comps, seed), root, deps) == base


def test_cyclonedx_1_7_is_selectable_and_1_6_is_default():
    root, comps, deps = _components()
    assert to_cyclonedx(comps, root, deps, {}, None)["specVersion"] == "1.6"
    assert to_cyclonedx(comps, root, deps, {}, None, spec_version="1.7")["specVersion"] == "1.7"
    with pytest.raises(ValueError):
        to_cyclonedx(comps, root, deps, {}, None, spec_version="2.0")


def test_embedded_copy_is_nested_in_cyclonedx_and_contained_in_spdx():
    root, comps, deps = _components()
    cdx = to_cyclonedx(comps, root, deps, {}, None)
    top = {c["bom-ref"]: c for c in cdx["components"]}
    assert "zlib-4" not in top
    assert [c["bom-ref"] for c in top["openssl-3"]["components"]] == ["zlib-4"]
    spdx = to_spdx(comps, root, deps, "router-fw")
    ids = {p["name"]: p["SPDXID"] for p in spdx["packages"]}
    assert any(r["relationshipType"] == "CONTAINS" and r["spdxElementId"] == ids["openssl"]
               and r["relatedSpdxElement"] == ids["zlib"] for r in spdx["relationships"])
    s3 = to_spdx3(comps, root, deps, "router-fw")["@graph"]
    assert any(e.get("type") == "Relationship" and e.get("relationshipType") == "contains"
               for e in s3)


def test_schema_validity_of_every_writer():
    pytest.importorskip("jsonschema")
    from firmbom.sbomtools import schemas

    root, comps, deps = _components()
    assert schemas.errors("cyclonedx-1.6", json.loads(_writers(comps, root, deps)["cdx16"])) == []
    assert schemas.errors("cyclonedx-1.7", json.loads(_writers(comps, root, deps)["cdx17"])) == []
    assert schemas.errors("spdx-2.3", json.loads(_writers(comps, root, deps)["spdx23"])) == []
    assert schemas.errors("spdx-3.0.1", json.loads(_writers(comps, root, deps)["spdx3"])) == []


def test_schema_check_detects_violations():
    pytest.importorskip("jsonschema")
    from firmbom.sbomtools import schemas

    assert schemas.errors("cyclonedx-1.6", {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": "x"})


def test_import_reads_tag_value_and_json_spdx_alike(tmp_path: Path):
    root, comps, deps = _components()
    spdx_json = tmp_path / "a.spdx.json"
    spdx_json.write_text(json.dumps(to_spdx(comps, root, deps, "router-fw")), encoding="utf-8")
    tag = tmp_path / "b.spdx"
    tag.write_text("\n".join([
        "SPDXVersion: SPDX-2.3", "DataLicense: CC0-1.0", "SPDXID: SPDXRef-DOCUMENT", "DocumentName: tv",
        "PackageName: openssl", "SPDXID: SPDXRef-openssl", "PackageVersion: 3.0.8",
        "PackageSupplier: Organization: OpenSSL Software Foundation (ops@example.org)",
        "PackageLicenseDeclared: Apache-2.0", "PackageLicenseConcluded: NOASSERTION",
        "ExternalRef: PACKAGE-MANAGER purl pkg:generic/openssl@3.0.8",
        "PackageChecksum: SHA256: " + "a" * 64,
        "PackageComment: <text>multi line\nSPDXID: not-a-package</text>",
        "Relationship: SPDXRef-openssl CONTAINS SPDXRef-zlib",
    ]) + "\n", encoding="utf-8")
    j = sbom_ops.read_sbom(spdx_json)
    t = sbom_ops.read_sbom(tag)
    jo = next(c for c in j.components if c.name == "openssl")
    to = next(c for c in t.components if c.name == "openssl")
    assert (to.version, to.purl, to.supplier, to.licenses, to.sha256) == (
        jo.version, jo.purl, jo.supplier, jo.licenses, jo.sha256) == (
        "3.0.8", "pkg:generic/openssl@3.0.8", "OpenSSL Software Foundation", ["Apache-2.0"], "a" * 64)
    assert [c.name for c in t.components] == ["openssl"]
    assert ("SPDXRef-openssl", "CONTAINS", "SPDXRef-zlib") in t.relationships


def test_round_trip_export_import_compare_is_empty(tmp_path: Path):
    root, comps, deps = _components()
    cdx = tmp_path / "sbom.cdx.json"
    cdx.write_text(json.dumps(to_cyclonedx(comps, root, deps, {}, None)), encoding="utf-8")
    spdx = tmp_path / "sbom.spdx.json"
    spdx.write_text(json.dumps(to_spdx(comps, root, deps, "router-fw")), encoding="utf-8")
    original = sbom_ops.from_components(comps, root, deps)
    for path in (cdx, spdx):
        r = sbom_ops.compare(original, sbom_ops.read_sbom(path))
        assert r["differences"] == 0, r
        assert r["relationships_added"] == 0 and r["relationships_removed"] == 0, r
    cross = sbom_ops.compare(sbom_ops.read_sbom(cdx), sbom_ops.read_sbom(spdx))
    assert cross["differences"] == 0, cross


def test_compare_reports_added_removed_version_and_licence_changes():
    root, comps, deps = _components()
    a = sbom_ops.from_components(comps, root, deps)
    changed = copy.deepcopy(comps)
    changed[0].version = "3.0.9"  # openssl: version change (its purl no longer matches)
    changed[0].purl = None
    changed[0].cpe = None
    changed[2].licenses = ["MIT"]  # busybox: licence change, matched by purl
    changed = [c for c in changed if c.name != "vendorlib"] + [
        Component(bom_ref="new-1", name="newthing", version="0.1", type="library", origin="open-source")]
    b = sbom_ops.from_components(changed, root, deps)
    r = sbom_ops.compare(a, b)
    # openssl lost its purl and cpe, so its new version matches nothing: removed 3.0.8 and added 3.0.9
    assert [x["name"] for x in r["removed"]] == ["openssl", "vendorlib"]
    assert [x["name"] for x in r["added"]] == ["newthing", "openssl"]
    bus = next(x for x in r["changed"] if x["name"] == "busybox")
    assert bus["matched_by"] == "purl" and set(bus["changes"]) == {"licenses"}
    assert r["differences"] == len(r["added"]) + len(r["removed"]) + len(r["changed"])


def test_merge_names_sources_and_reports_unsupported_claims_and_omissions():
    root, comps, deps = _components()
    scan = sbom_ops.from_components(comps, root, deps)
    supplier = sbom_ops.SbomDoc(format="cyclonedx-1.6", name="vendor.cdx.json", components=[
        # same purl as the binary, but the supplier states another version: matched, with a conflict
        sbom_ops.SbomComponent(key="s1", name="openssl", version="3.0.9", purl="pkg:generic/openssl@3.0.8",
                               supplier="OpenSSL Software Foundation"),
        # name and version only, the binary has another version: not supported by the binary
        sbom_ops.SbomComponent(key="s2", name="busybox", version="1.35.0"),
        sbom_ops.SbomComponent(key="s3", name="ghostlib", version="9.9", licenses=["MIT"]),
    ])
    r = sbom_ops.merge(supplier, scan)
    matched = {m["name"]: m for m in r["matched"]}
    ssl = matched["openssl"]
    assert ssl["matched_by"] == "purl"
    assert ssl["fields"]["version"] == {"value": "3.0.8", "source": "firmbom"}  # the binary's version is kept
    assert ssl["fields"]["supplier"]["source"] == "firmbom"
    assert ssl["conflicts"] and ssl["conflicts"][0]["field"] == "version"
    assert ssl["firmbom_evidence"]
    unsupported = {u["name"]: u for u in r["supplier_claims_not_supported"]}
    assert set(unsupported) == {"busybox", "ghostlib"}
    assert unsupported["busybox"]["binary_same_name"][0]["version"] == "1.36.1"
    assert unsupported["busybox"]["binary_same_name"][0]["evidence"]
    omitted = {o["name"] for o in r["binary_components_omitted_by_supplier"]}
    assert omitted == {"zlib", "vendorlib", "busybox"}
    assert all(o["firmbom_evidence"] for o in r["binary_components_omitted_by_supplier"])
    assert r["counts"]["supplier_only"] == 2 and r["counts"]["conflicts"] >= 1


def test_derived_vex_links_back_to_its_sbom_with_a_bom_link():
    pytest.importorskip("jsonschema")
    from firmbom.sbomtools import schemas
    from firmbom.sbomtools.bundle import _derived_vex

    root, comps, deps = _components()
    sbom = to_cyclonedx(comps, root, deps, {}, None)
    vulns = [{"bom-ref": "vuln:CVE-2099-0001", "id": "CVE-2099-0001", "affects": [{"ref": "openssl-3"}]}]
    vex = _derived_vex(sbom, vulns)
    assert vex["serialNumber"] != sbom["serialNumber"]
    link = vex["metadata"]["component"]["externalReferences"][0]
    assert link["type"] == "bom"
    assert link["url"] == f"urn:cdx:{sbom['serialNumber'].removeprefix('urn:uuid:')}/{sbom['version']}"
    assert _derived_vex(sbom, vulns) == vex  # same scan, same VEX
    assert schemas.errors("cyclonedx-1.6", vex) == []


FIXTURES = Path(__file__).resolve().parent / "fixtures" / "sbom"


@pytest.mark.parametrize("name", ["cdx-vex-cisa-case7.json", "cdx-vex-case6.json", "cdx-cbom-with-dependencies.json"])
def test_third_party_fixture_reads_compares_and_validates(name):
    path = FIXTURES / name
    doc = sbom_ops.read_sbom(path)
    assert doc.components or doc.format
    assert sbom_ops.compare(doc, doc)["differences"] == 0
    assert sbom_ops.merge(doc, doc)["counts"]["firmbom_only"] == 0
    pytest.importorskip("jsonschema")
    assert sbom_ops.validate(path)["valid"] is True


def test_unsupported_format_is_a_clean_error(tmp_path: Path):
    spdx3 = tmp_path / "x.spdx3.json"
    spdx3.write_text(json.dumps({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": []}),
                     encoding="utf-8")
    with pytest.raises(ValueError):
        sbom_ops.read_sbom(spdx3)


def test_validate_reports_schema_result(tmp_path: Path):
    pytest.importorskip("jsonschema")
    root, comps, deps = _components()
    good = tmp_path / "good.cdx.json"
    good.write_text(json.dumps(to_cyclonedx(comps, root, deps, {}, None, spec_version="1.7")), encoding="utf-8")
    assert sbom_ops.validate(good)["valid"] is True
    bad = tmp_path / "bad.cdx.json"
    bad.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": "x"}), encoding="utf-8")
    r = sbom_ops.validate(bad)
    assert r["valid"] is False and r["schema_errors"]
