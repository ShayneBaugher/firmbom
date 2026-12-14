"""Supplier SBOM check (``firmbom sbom check``): each verdict, the reverse direction, identity matching edge cases,
version normalisation, determinism, the CycloneDX 1.6 annotations and the command line."""

from __future__ import annotations

import json
import random
from pathlib import Path

import pytest

from firmbom.sbomtools import schemas
from firmbom.sbomtools import sbom_ops
from firmbom.sbomtools import supplier_check as sc


def _scan_comp(ref: str, name: str, version: str | None = None, *, tier: str = "confirmed", purl: str | None = None,
               cpe: str | None = None, source: str | None = None, sha: str | None = None, ctype: str = "library",
               location: str | None = None) -> dict:
    props = {"firmbom:tier": tier}
    if source:
        props["firmbom:source_package"] = source
    comp = {"bom_ref": ref, "name": name, "version": version, "type": ctype, "purl": purl, "cpe": cpe,
            "properties": props,
            "evidence": [{"method": "signature:" + name, "location": location or f"rootfs/usr/lib/{name}.so",
                          "detail": "test"}]}
    if sha:
        comp["hashes"] = {"SHA-256": sha}
    return comp


def _scan_dir(tmp_path: Path, comps: list[dict], tree: list[dict] | None = None,
              vulns: list[dict] | None = None) -> Path:
    d = tmp_path / "scan"
    d.mkdir(parents=True, exist_ok=True)
    doc = {"root": {"name": "router-fw"}, "components": comps}
    if vulns is not None:
        doc["vulnerabilities"] = {"findings": vulns}
    (d / "scan.json").write_text(json.dumps(doc), encoding="utf-8")
    if tree is not None:
        (d / "tree.jsonl").write_text("\n".join(json.dumps(r) for r in tree) + "\n", encoding="utf-8")
    return d


def _claim(key: str, name: str, version: str | None = None, *, purl: str | None = None, cpe: str | None = None,
           sha: str | None = None, ctype: str = "library") -> sbom_ops.SbomComponent:
    return sbom_ops.SbomComponent(key=key, name=name, version=version, purl=purl, cpe=cpe, sha256=sha, type=ctype)


def _check(tmp_path: Path, claims: list[sbom_ops.SbomComponent], comps: list[dict], *, tree=None, vulns=None,
           info=None) -> dict:
    scan = sc.load_scan(_scan_dir(tmp_path, comps, tree=tree, vulns=vulns))
    doc = sbom_ops.SbomDoc(format="cyclonedx-1.6", name="supplier", components=claims)
    return sc.check(doc, scan, info or {})


def _row(result: dict, key: str) -> dict:
    return next(r for r in result["claims"] if r["key"] == key)


# --- verdicts ---------------------------------------------------------------------------------------

def test_confirmed_by_purl_with_the_same_version(tmp_path):
    comps = [_scan_comp("openssl-1", "openssl", "3.0.8", purl="pkg:generic/openssl@3.0.8")]
    res = _check(tmp_path, [_claim("c1", "openssl", "3.0.8", purl="pkg:generic/openssl@3.0.8")], comps)
    row = _row(res, "c1")
    assert row["verdict"] == sc.CONFIRMED
    assert row["matched_by"] == "purl"
    assert row["binary"]["bom_ref"] == "openssl-1"
    assert res["summary"]["confirmed_share"] == 1.0


def test_version_differs_reports_both_versions_and_the_evidence_path(tmp_path):
    comps = [_scan_comp("zlib-1", "zlib", "1.2.13", location="rootfs/lib/libz.so.1.2.13")]
    res = _check(tmp_path, [_claim("c1", "zlib", "1.3.1")], comps)
    row = _row(res, "c1")
    assert row["verdict"] == sc.VERSION_DIFFERS
    assert row["claimed_version"] == "1.3.1"
    assert row["binary_version"] == "1.2.13"
    assert row["binary"]["evidence"] == [{"method": "signature:zlib", "location": "rootfs/lib/libz.so.1.2.13"}]
    assert res["summary"]["contradicted"] == 1


def test_likely_tier_counts_as_identity(tmp_path):
    comps = [_scan_comp("busy-1", "busybox", "1.36.1", tier="likely")]
    row = _row(_check(tmp_path, [_claim("c1", "busybox", "1.36.1")], comps), "c1")
    assert row["verdict"] == sc.CONFIRMED
    assert row["binary"]["tier"] == "likely"


def test_hash_matches_a_file_of_the_image(tmp_path):
    sha = "ab" * 32
    comps = [_scan_comp("ssh-1", "dropbear", "2022.83", sha=sha)]
    tree = [{"kind": "file", "path": "rootfs/usr/sbin/dropbear", "sha256": sha, "component": "ssh-1"}]
    res = _check(tmp_path, [_claim("c1", "Acme SSH", sha=sha)], comps, tree=tree)
    row = _row(res, "c1")
    assert row["verdict"] == sc.HASH_MATCHES
    assert row["hash_match"] == {"location": "rootfs/usr/sbin/dropbear", "owner": "ssh-1"}
    # the component the hash names is accounted for: not in the reverse list
    assert all(m["bom_ref"] != "ssh-1" for m in res["missing_from_sbom"])


def test_hash_without_a_file_is_not_a_match(tmp_path):
    res = _check(tmp_path, [_claim("c1", "Acme Thing", sha="cd" * 32)], [], tree=[])
    assert _row(res, "c1")["verdict"] == sc.NOT_FOUND


def test_lead_only_names_a_claim_no_identity_settles(tmp_path):
    comps = [_scan_comp("lead-1", "gnupg", None, tier="lead")]
    res = _check(tmp_path, [_claim("c1", "gnupg", "2.4.9")], comps)
    row = _row(res, "c1")
    assert row["verdict"] == sc.LEAD_ONLY
    assert row["binary"]["tier"] == "lead"
    # a lead is not a component of the reverse list either
    assert res["missing_from_sbom"] == []


def test_not_found_with_no_evidence_of_kind(tmp_path):
    # a generic purl with no hash and no shared-object name does not show its kind: no evidence either way
    res = _check(tmp_path, [_claim("c1", "Acme Widget Lib 1", "1.0.0", purl="pkg:generic/acme-widget-lib-1@1.0.0")],
                 [_scan_comp("z", "zlib", "1.2.13")])
    row = _row(res, "c1")
    assert row["verdict"] == sc.NOT_FOUND
    assert row["kind_known_detectable"] is False
    assert row["reason"] is None
    assert res["summary"]["contradicted"] == 0
    assert res["summary"]["no_evidence_kind_unknown"] == 1
    assert res["summary"]["not_found_kind_known"] == 0
    # the same absence where the claim shows a kind (a library with a file hash) is a contradiction
    res = _check(tmp_path / "k", [_claim("c1", "Acme Widget Lib 1", "1.0.0", sha="ef" * 32)],
                 [_scan_comp("z", "zlib", "1.2.13")])
    assert _row(res, "c1")["kind_known_detectable"] is True
    assert res["summary"]["contradicted"] == 1
    assert res["summary"]["no_evidence_kind_unknown"] == 0


@pytest.mark.parametrize("name, purl, sha, ctype, known", [
    ("Acme Thing", None, "ab" * 32, "library", True),          # CycloneDX library with a file hash
    ("Acme Thing", None, None, "application", False),         # a kind without a hash does not show a file
    ("Acme Thing", "pkg:pypi/acme-thing@1.0", None, "library", True),   # a code-shipping ecosystem
    ("Acme Thing", "pkg:deb/debian/acme-thing@1.0", None, "library", False),  # a binary package may be data only
    ("libacme1", None, None, "library", True),                # a shared-library name
    ("acme.so.1", None, None, "library", True),               # a shared-object file name
    ("acme", None, None, "library", False),
])
def test_kind_known_detectable_rules(tmp_path, name, purl, sha, ctype, known):
    row = _row(_check(tmp_path, [_claim("c1", name, "1.0", purl=purl, sha=sha, ctype=ctype)], []), "c1")
    assert row["verdict"] == sc.NOT_FOUND
    assert row["kind_known_detectable"] is known


@pytest.mark.parametrize("claim, kind, scope, reason_part", [
    ("libacl-dev", None, None, "header-only"),
    ("libacl-headers", None, None, "header-only"),
    ("libacl-static", None, None, "static library"),
    ("acl-doc", None, None, "documentation"),
    ("gcc-native", None, None, "host build tool"),
    ("Acme Schema", "data", None, "data"),
    ("Acme Model", "machine-learning-model", None, "machine-learning model"),
    ("Acme Cert", "cryptographic-asset", None, "cryptographic asset"),
    ("Acme Test Helper", None, "excluded", "test or build dependency"),
])
def test_not_found_undetectable_names_its_reason(tmp_path, claim, kind, scope, reason_part):
    key = "c1"
    info = {key: {"scope": scope}} if scope else {}
    res = _check(tmp_path, [_claim(key, claim, "1.0", ctype=kind or "library")], [], info=info)
    row = _row(res, key)
    assert row["verdict"] == sc.NOT_FOUND_UNDETECTABLE
    assert reason_part in row["reason"]
    assert res["summary"]["contradicted"] == 0


def test_a_dev_claim_is_not_identified_by_its_runtime_package(tmp_path):
    # libacl-dev ships headers; the runtime package libacl is in the image. The claim is not confirmed by it.
    comps = [_scan_comp("acl-1", "libacl", "2.3.1", purl="pkg:generic/libacl@2.3.1")]
    row = _row(_check(tmp_path, [_claim("c1", "libacl-dev", "2.3.1")], comps), "c1")
    assert row["verdict"] == sc.NOT_FOUND_UNDETECTABLE


def test_a_claim_with_no_version_is_confirmed_by_identity(tmp_path):
    comps = [_scan_comp("z", "zlib", "1.2.13")]
    row = _row(_check(tmp_path, [_claim("c1", "zlib")], comps), "c1")
    assert row["verdict"] == sc.CONFIRMED
    assert "no version claimed" in row["detail"]


def test_a_binary_with_no_version_confirms_identity_without_contradiction(tmp_path):
    comps = [_scan_comp("z", "zlib", None)]
    row = _row(_check(tmp_path, [_claim("c1", "zlib", "1.2.13")], comps), "c1")
    assert row["verdict"] == sc.CONFIRMED


def test_a_versionless_duplicate_does_not_excuse_a_different_version(tmp_path):
    comps = [_scan_comp("lua-a", "lua", None), _scan_comp("lua-b", "lua", "5.4.6")]
    row = _row(_check(tmp_path, [_claim("c1", "lua", "105.4.6")], comps), "c1")
    assert row["verdict"] == sc.VERSION_DIFFERS
    assert row["binary_version"] == "5.4.6"


def test_a_version_that_agrees_beats_a_differing_duplicate(tmp_path):
    comps = [_scan_comp("lua-a", "lua", "5.3.6"), _scan_comp("lua-b", "lua", "5.4.6")]
    row = _row(_check(tmp_path, [_claim("c1", "lua", "5.4.6")], comps), "c1")
    assert row["verdict"] == sc.CONFIRMED
    assert row["binary"]["bom_ref"] == "lua-b"


# --- identity matching ------------------------------------------------------------------------------

def test_cpe_vendor_and_product_match_across_cpe_versions(tmp_path):
    comps = [_scan_comp("ssl-1", "openssl", "3.0.8", cpe="cpe:2.3:a:openssl:openssl:3.0.8:*:*:*:*:*:*:*")]
    row = _row(_check(tmp_path, [_claim("c1", "OpenSSL library", "3.0.8", cpe="cpe:/a:openssl:openssl:3.0.8")],
                      comps), "c1")
    assert row["verdict"] == sc.CONFIRMED
    assert row["matched_by"] == "cpe"


def test_cpe_with_another_vendor_does_not_match(tmp_path):
    comps = [_scan_comp("ssl-1", "openssl", "3.0.8", cpe="cpe:2.3:a:openssl:openssl:3.0.8:*:*:*:*:*:*:*")]
    row = _row(_check(tmp_path, [_claim("c1", "Acme TLS", "3.0.8", cpe="cpe:2.3:a:acme:openssl:3.0.8:*:*:*:*:*:*:*")],
                      comps), "c1")
    assert row["verdict"] == sc.NOT_FOUND


def test_purl_type_and_namespace_must_match_for_the_purl_level(tmp_path):
    comps = [_scan_comp("acl-1", "acl", "2.3.1", purl="pkg:generic/acl@2.3.1")]
    # a different purl type: the name level still identifies it, the matched_by says so
    row = _row(_check(tmp_path, [_claim("c1", "acl", "2.3.1", purl="pkg:deb/debian/acl@2.3.1-1")], comps), "c1")
    assert row["verdict"] == sc.CONFIRMED
    assert row["matched_by"] == "name"


def test_lib_prefix_and_release_digits_are_dropped_for_the_name(tmp_path):
    comps = [_scan_comp("acl-1", "acl", "2.3.1")]
    row = _row(_check(tmp_path, [_claim("c1", "libacl1", "2.3.1")], comps), "c1")
    assert row["verdict"] == sc.CONFIRMED


def test_source_package_identifies_a_binary_package(tmp_path):
    # the binary's program gpg belongs to the source package gnupg (firmbom:source_package)
    comps = [_scan_comp("gnupg-1", "gnupg", "2.4.9", source="gnupg")]
    claim = _claim("c1", "gpg", "2.4.9")
    row = _row(_check(tmp_path, [claim], comps, info={"c1": {"source_package": "gnupg"}}), "c1")
    assert row["verdict"] == sc.CONFIRMED
    assert row["matched_by"] == "source-package"
    # without the source the same claim is not identified
    row = _row(_check(tmp_path, [claim], comps), "c1")
    assert row["verdict"] == sc.NOT_FOUND


def test_a_source_package_claim_identifies_its_binary_package_components(tmp_path):
    comps = [_scan_comp("ssl-1", "libssl3", "3.0.8", source="openssl")]
    row = _row(_check(tmp_path, [_claim("c1", "openssl", "3.0.8")], comps), "c1")
    assert row["verdict"] == sc.CONFIRMED


def test_a_binary_suffix_is_dropped_only_as_the_stripped_name_level(tmp_path):
    comps = [_scan_comp("tool-1", "tool", "1.0")]
    row = _row(_check(tmp_path, [_claim("c1", "tool-bin", "1.0")], comps), "c1")
    assert row["verdict"] == sc.CONFIRMED
    assert row["matched_by"] == "stripped-name"


@pytest.mark.parametrize("claimed, binary, same", [
    ("1.2.3-1ubuntu1.30", "1.2.3", True),
    ("7.81.0-1ubuntu1.30", "7.81.0", True),
    ("2.9.0-1~deb13u1", "2.9.0", True),
    ("6.5+20250216-2", "6.5.20250216", True),
    ("2.3+ubuntu1", "2.3", True),
    ("1:3.8-0ubuntu2.1", "3.8", True),
    ("3.10.2-r0", "3.10.2", True),
    ("1.0-rc1", "1.0-rc2", False),
    ("102.3.1", "2.3.1", False),
    ("2.3.1", "2.3.1", True),
])
def test_version_comparison_ignores_distribution_revisions(tmp_path, claimed, binary, same):
    comps = [_scan_comp("c-1", "pkg", binary)]
    row = _row(_check(tmp_path, [_claim("c1", "pkg", claimed)], comps), "c1")
    assert (row["verdict"] == sc.CONFIRMED) is same


# --- the reverse direction --------------------------------------------------------------------------

def test_reverse_lists_confirmed_and_likely_components_the_supplier_lacks(tmp_path):
    comps = [
        _scan_comp("a", "alpha", "1.0"),
        _scan_comp("b", "beta", "2.0", tier="likely"),
        _scan_comp("c", "gamma", "3.0"),
        _scan_comp("l", "delta", None, tier="lead"),
    ]
    res = _check(tmp_path, [_claim("c1", "alpha", "1.0")], comps)
    missing = [m["bom_ref"] for m in res["missing_from_sbom"]]
    assert missing == ["b", "c"]  # sorted by name; the lead is not listed
    assert res["missing_from_sbom"][0]["tier"] == "likely"
    assert res["summary"]["missing_from_sbom"] == 2


def test_reverse_carries_the_vulnerability_count_when_the_scan_has_findings(tmp_path):
    comps = [_scan_comp("a", "alpha", "1.0"), _scan_comp("b", "beta", "2.0")]
    vulns = [{"id": "CVE-1", "component": "b"}, {"id": "CVE-2", "component": "b"}]
    res = _check(tmp_path, [], comps, vulns=vulns)
    by_ref = {m["bom_ref"]: m for m in res["missing_from_sbom"]}
    assert by_ref["b"]["vulnerabilities"] == 2
    assert by_ref["a"]["vulnerabilities"] == 0
    assert res["scan"]["vulnerability_findings"] is True


def test_reverse_has_no_vulnerability_count_without_findings(tmp_path):
    res = _check(tmp_path, [], [_scan_comp("a", "alpha", "1.0")])
    assert res["missing_from_sbom"][0]["vulnerabilities"] is None
    assert res["scan"]["vulnerability_findings"] is False


def test_a_claim_covers_every_component_it_identifies(tmp_path):
    comps = [_scan_comp("x", "gnupg", "2.4.9", source="gnupg"), _scan_comp("y", "gnupg-agent", "2.4.9", source="gnupg")]
    # the product's sibling binary package (same source) is accounted for by the same claim
    res = _check(tmp_path, [_claim("c1", "gnupg", "2.4.9")], comps)
    assert res["missing_from_sbom"] == []


# --- summary, load, determinism -----------------------------------------------------------------------

def test_summary_counts_every_verdict(tmp_path):
    comps = [_scan_comp("a", "alpha", "1.0"), _scan_comp("b", "beta", "2.0")]
    claims = [_claim("c1", "alpha", "1.0"), _claim("c2", "beta", "9.9"), _claim("c3", "Acme X", "1"),
              _claim("c4", "libfoo-dev", "1")]
    s = _check(tmp_path, claims, comps)["summary"]
    assert s["claims"] == 4
    assert s["verdicts"] == {sc.CONFIRMED: 1, sc.VERSION_DIFFERS: 1, sc.HASH_MATCHES: 0,
                             sc.NOT_FOUND: 1, sc.NOT_FOUND_UNDETECTABLE: 1, sc.LEAD_ONLY: 0}
    assert s["confirmed_share"] == 0.25
    assert s["contradicted"] == 1  # the version; the absence has no kind shown
    assert s["no_evidence_kind_unknown"] == 1
    assert s["undetectable_reasons"] == {"header-only package (development files; no shipped binary carries them)": 1}


def test_an_empty_supplier_has_no_share(tmp_path):
    s = _check(tmp_path, [], [_scan_comp("a", "alpha", "1.0")])["summary"]
    assert s["confirmed_share"] is None
    assert s["missing_from_sbom"] == 1


def test_load_scan_requires_a_components_list(tmp_path):
    d = tmp_path / "bad"
    d.mkdir()
    (d / "scan.json").write_text(json.dumps({"root": {}}), encoding="utf-8")
    with pytest.raises(ValueError, match="not a firmbom scan.json"):
        sc.load_scan(d)


def test_the_output_is_identical_for_shuffled_inputs(tmp_path):
    comps = [_scan_comp(f"r{i}", f"pkg{i}", f"{i}.0", source=f"src{i % 3}") for i in range(12)]
    claims = [_claim(f"c{i}", f"pkg{i}", f"{i}.0") for i in range(12)] + [_claim("cx", "Acme Q", "1")]
    first = json.dumps(_check(tmp_path / "a", claims, comps), sort_keys=True)
    rng = random.Random(7)
    for seed in range(3):
        cs = list(comps)
        ks = list(claims)
        rng.shuffle(cs)
        rng.shuffle(ks)
        again = json.dumps(_check(tmp_path / f"s{seed}", ks, cs), sort_keys=True)
        assert again == first
    assert json.dumps(_check(tmp_path / "again", claims, comps), sort_keys=True) == first


def test_markdown_renders_the_summary_and_the_sections(tmp_path):
    res = _check(tmp_path, [_claim("c1", "zlib", "1.3.1")], [_scan_comp("z", "zlib", "1.2.13")])
    md = sc.to_markdown(res)
    assert md.startswith("# Supplier SBOM check: supplier against router-fw")
    assert "## version_differs (1)" in md
    assert "| zlib | 1.3.1 | zlib 1.2.13 |" in md


def _deb(name: str, version: str, source: str | None = None, tier: str = "confirmed") -> dict:
    c = _scan_comp(f"deb-{name}", name, version, tier=tier, purl=f"pkg:deb/debian/{name}@{version}", source=source)
    return c


def test_package_level_a_sibling_binary_package_does_not_account_for_this_one(tmp_path):
    # both sides name binary packages: the scan's util-linux binary is not in the SBOM, although the SBOM lists its
    # source (through the sibling libmount1, built from util-linux)
    comps = [_deb("util-linux", "2.38", source="util-linux")]
    claim = _claim("c1", "libmount1", "2.38", purl="pkg:deb/debian/libmount1@2.38")
    res = _check(tmp_path, [claim], comps, info={"c1": {"source_package": "util-linux"}})
    assert _row(res, "c1")["verdict"] == sc.CONFIRMED
    assert len(res["missing_from_sbom"]) == 1
    m = res["missing_from_sbom"][0]
    assert m["verdict"] == sc.MISSING_BINARY_PACKAGE
    assert m["listed_source"] == "util-linux"
    assert m["via_claim"] == "libmount1"
    assert res["summary"]["missing_binary_package"] == 1
    assert res["summary"]["missing_from_sbom"] == 0


def test_package_level_the_same_binary_package_accounts_for_it(tmp_path):
    comps = [_deb("libmount1", "2.38", source="util-linux")]
    claim = _claim("c1", "libmount1", "2.38", purl="pkg:deb/debian/libmount1@2.38")
    assert _check(tmp_path, [claim], comps)["missing_from_sbom"] == []


def test_package_level_with_no_source_in_the_sbom_is_plain_missing(tmp_path):
    # libacme1 is no sibling of util-linux (the alias table would make libmount1 one): nothing lists the source
    comps = [_deb("util-linux", "2.38", source="util-linux")]
    claim = _claim("c1", "libacme1", "2.38", purl="pkg:deb/debian/libacme1@2.38")
    m = _check(tmp_path, [claim], comps)["missing_from_sbom"]
    assert [x["verdict"] for x in m] == [sc.MISSING_FROM_SBOM]
    assert "listed_source" not in m[0]


def test_product_level_when_the_claim_has_no_binary_identity(tmp_path):
    # the SBOM names the product only: a binary package of it accounts for the product
    comps = [_deb("util-linux", "2.38", source="util-linux")]
    claim = _claim("c1", "util-linux", "2.38")
    assert _check(tmp_path, [claim], comps)["missing_from_sbom"] == []


def test_crypto_assets_are_counted_and_listed_only_on_request(tmp_path):
    comps = [_scan_comp("zlib-1", "zlib", "1.2.13"),
             _scan_comp("cert-1", "Acme Root CA", None, ctype="cryptographic-asset", tier="confirmed")]
    claims = [_claim("c1", "zlib", "1.2.13")]
    res = _check(tmp_path, claims, comps)
    assert res["missing_from_sbom"] == []
    assert res["summary"]["crypto_assets_not_in_sbom"] == 1
    scan = sc.load_scan(_scan_dir(tmp_path, comps))
    doc = sbom_ops.SbomDoc(format="cyclonedx-1.6", name="supplier", components=claims)
    listed = sc.check(doc, scan, {}, include_crypto=True)
    assert [m["name"] for m in listed["missing_from_sbom"]] == ["Acme Root CA"]
    assert listed["summary"]["crypto_assets_not_in_sbom"] == 1
    assert listed["options"]["include_crypto"] is True


# --- CycloneDX annotations ----------------------------------------------------------------------------

def _supplier_cdx16(tmp_path: Path, extra: list[dict] | None = None) -> Path:
    comps = [
        {"bom-ref": "pkg-zlib", "type": "library", "name": "zlib", "version": "1.3.1",
         "purl": "pkg:generic/zlib@1.3.1"},
        {"bom-ref": "pkg-acme", "type": "library", "name": "Acme Widget", "version": "1.0",
         "properties": [{"name": "firmbom:source_package", "value": "acme-widget"}]},
    ]
    if extra:
        comps += extra
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
           "metadata": {"timestamp": "2026-12-01T00:00:00Z"}, "components": comps}
    p = tmp_path / "supplier.cdx.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    return p


def test_annotations_validate_against_the_cyclonedx_1_6_schema(tmp_path, monkeypatch):
    pytest.importorskip("jsonschema")
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    sup = _supplier_cdx16(tmp_path)
    scan_dir = _scan_dir(tmp_path, [_scan_comp("z", "zlib", "1.2.13")])
    result, text = sc.run(sup, scan_dir, annotate_to=tmp_path / "out.cdx.json")
    doc = json.loads(text)
    assert schemas.errors("cyclonedx-1.6", doc) == []
    subjects = {a["subjects"][0]: a for a in doc["annotations"]}
    assert set(subjects) == {"pkg-zlib", "pkg-acme"}
    assert subjects["pkg-zlib"]["annotator"] == {"organization": {"name": "firmbom"}}
    assert subjects["pkg-zlib"]["timestamp"] == "2026-12-01T00:00:00Z"
    assert subjects["pkg-zlib"]["text"].startswith("firmbom supplier check: version_differs.")
    assert subjects["pkg-acme"]["text"].startswith("firmbom supplier check: not_found.")
    # the supplier's own content is kept
    assert doc["components"][0]["name"] == "zlib"


def test_annotations_use_source_date_epoch_when_set(tmp_path, monkeypatch):
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "0")
    sup = _supplier_cdx16(tmp_path)
    _, text = sc.run(sup, _scan_dir(tmp_path, []), annotate_to=tmp_path / "o.json")
    assert json.loads(text)["annotations"][0]["timestamp"] == "1970-01-01T00:00:00Z"


def test_annotations_keep_existing_annotations(tmp_path):
    sup = _supplier_cdx16(tmp_path)
    raw = json.loads(sup.read_text(encoding="utf-8"))
    raw["annotations"] = [{"subjects": ["pkg-zlib"], "annotator": {"organization": {"name": "vendor"}},
                           "timestamp": "2026-01-01T00:00:00Z", "text": "vendor note"}]
    sup.write_text(json.dumps(raw), encoding="utf-8")
    _, text = sc.run(sup, _scan_dir(tmp_path, []), annotate_to=tmp_path / "o.json")
    ann = json.loads(text)["annotations"]
    assert ann[0]["text"] == "vendor note"
    assert len(ann) == 3


def test_annotations_need_a_cyclonedx_1_6_supplier(tmp_path):
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
           "components": [{"bom-ref": "x", "type": "library", "name": "zlib", "version": "1.3"}]}
    p = tmp_path / "s15.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(ValueError, match="CycloneDX 1.6"):
        sc.run(p, _scan_dir(tmp_path, []), annotate_to=tmp_path / "o.json")


def test_claims_without_a_bom_ref_are_not_annotated(tmp_path):
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
           "metadata": {"timestamp": "2026-12-01T00:00:00Z"},
           "components": [{"type": "library", "name": "zlib", "version": "1.3"}]}
    p = tmp_path / "nref.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    _, text = sc.run(p, _scan_dir(tmp_path, []), annotate_to=tmp_path / "o.json")
    assert "annotations" not in json.loads(text) or json.loads(text)["annotations"] == []


# --- command line -------------------------------------------------------------------------------------

def test_cli_writes_json_markdown_and_annotations(tmp_path, capsys):
    from firmbom.cli import main

    sup = _supplier_cdx16(tmp_path)
    scan_dir = _scan_dir(tmp_path, [_scan_comp("z", "zlib", "1.2.13")])
    out_json = tmp_path / "check.json"
    assert main(["sbom", "check", str(sup), str(scan_dir), "--out", str(out_json)]) == 0
    report = json.loads(out_json.read_text(encoding="utf-8"))
    assert report["summary"]["verdicts"][sc.VERSION_DIFFERS] == 1
    out_md = tmp_path / "check.md"
    assert main(["sbom", "check", str(sup), str(scan_dir), "--format", "md", "--out", str(out_md)]) == 0
    assert out_md.read_text(encoding="utf-8").startswith("# Supplier SBOM check")
    annotated = tmp_path / "annotated.cdx.json"
    assert main(["sbom", "check", str(sup), str(scan_dir), "--annotate", str(annotated),
                 "--out", str(tmp_path / "x.json")]) == 0
    assert schemas.errors("cyclonedx-1.6", json.loads(annotated.read_text(encoding="utf-8"))) == []


def test_cli_reports_a_bad_scan_with_exit_2(tmp_path, capsys):
    from firmbom.cli import main

    sup = _supplier_cdx16(tmp_path)
    empty = tmp_path / "empty"
    empty.mkdir()
    assert main(["sbom", "check", str(sup), str(empty)]) == 2
    assert "firmbom:" in capsys.readouterr().err


def test_check_is_byte_identical_across_runs_through_the_cli(tmp_path):
    from firmbom.cli import main

    sup = _supplier_cdx16(tmp_path)
    scan_dir = _scan_dir(tmp_path, [_scan_comp("z", "zlib", "1.2.13")])
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    main(["sbom", "check", str(sup), str(scan_dir), "--out", str(a)])
    main(["sbom", "check", str(sup), str(scan_dir), "--out", str(b)])
    assert a.read_bytes() == b.read_bytes()
