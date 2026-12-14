"""Version coordinates, advisory scope and remediation regressions using synthetic package records."""

import json
import lzma
import zipfile
from dataclasses import asdict

from firmbom.analyze.detectors import pkg_dpkg, pkg_rpm
from firmbom.analyze.facts import FactCache
from firmbom.analyze.view import ScanView
from firmbom.cli import _sbom_components
from firmbom.compose.compose import build_components
from firmbom.sbomtools.diff import diff
from firmbom.output.vulns import cdx_vulnerabilities
from firmbom.vex_io import entries_from_findings, read_document, revise, write_document
from firmbom.vulns import match
from firmbom.vulns.db import build, open_db
from firmbom.vulns.match import Subject, subjects_from_components
from firmbom.applic import match_all
from test_pkgdb import make_sqlite, rpm_blob, scan_dir
from test_vuln_cve5 import _bundle, _record


def _cpe(name, version="*", target="*"):
    return f"cpe:2.3:a:acme:{name}:{version}:*:*:*:*:{target}:*:*"


def _criterion(name, version="*", target="*", **bounds):
    return {"vulnerable": True, "criteria": _cpe(name, version, target), **bounds}


def _nvd_item(cid, *criteria):
    return {"id": cid, "vulnStatus": "Analyzed", "configurations": [
        {"nodes": [{"operator": "OR", "cpeMatch": list(criteria)}]}]}


def _osv(cid, name, ecosystem, *ranges, versions=()):
    return {"id": cid, "affected": [{"package": {"name": name, "ecosystem": ecosystem},
                                    "ranges": list(ranges), "versions": versions}]}


def _range(kind, start, fixed):
    return {"type": kind, "events": [{"introduced": start}, {"fixed": fixed}]}


def _db(tmp_path, *, nvd=(), osv=(), cve5=()):
    paths = {}
    if nvd:
        n = tmp_path / "acme-nvd.json.xz"
        with lzma.open(n, "wt", encoding="utf-8") as f:
            json.dump({"timestamp": "2099-01-01T00:00:00", "cve_items": nvd}, f)
        paths["nvd"] = [n]
    if osv:
        z = tmp_path / "acme-osv.zip"
        with zipfile.ZipFile(z, "w") as archive:
            for i, row in enumerate(osv):
                archive.writestr(f"{i}.json", json.dumps(row))
        paths["osv"] = [z]
    if cve5:
        paths["cve5"] = _bundle(tmp_path, {r["cveMetadata"]["cveId"] + ".json": r for r in cve5})
    db = tmp_path / "acme.sqlite"
    build(db, **paths)
    return open_db(db)


def _components(tmp_path, detector, files):
    view = ScanView(scan_dir(tmp_path, files))
    facts = FactCache(view)
    return build_components(view, facts, detector(view, facts))[0]


def _from_saved_scan(tmp_path, components):
    path = tmp_path / "scan.json"
    path.write_text(json.dumps({"components": [asdict(c) for c in components]}), encoding="utf-8")
    return _sbom_components(path)[0]


def test_rpm_uses_source_and_binary_feed_coordinates(tmp_path):
    raw = "acme-core-lib-1.2-3.el9.src.rpm"
    comps = _components(tmp_path, pkg_rpm.detect_rpm, {
        "etc/os-release": "ID=rocky\nVERSION_ID=9.3\n",
        "var/lib/rpm/rpmdb.sqlite": make_sqlite(tmp_path / "rpm.sqlite", [
            rpm_blob("acme-tools", "2.0", "3.el9", srpm=raw),
            rpm_blob("acme-missing", "1.0", "2.el9"), ]),
    })
    tool = next(c for c in comps if c.name == "acme-tools")
    assert tool.version == "2.0-3.el9"
    assert tool.properties["firmbom:rpm_sourcerpm"] == raw
    assert tool.properties["firmbom:source_package"] == "acme-core-lib"
    assert tool.properties["firmbom:source_version"] == "1.2-3.el9"
    with _db(tmp_path, osv=[
        _osv("CVE-2099-1101", "acme-core-lib", "Rocky Linux:9", _range("ECOSYSTEM", "0", "1.2-4.el9")),
        _osv("CVE-2099-1102", "acme-tools", "Rocky Linux:9", _range("ECOSYSTEM", "0", "2.0-4.el9")),
    ]) as con:
        live = match_all(con, subjects_from_components(comps)[0], os_id="rocky", os_version="9.3")
        stored = _from_saved_scan(tmp_path, comps)
        assert live == match_all(con, subjects_from_components(stored)[0], os_id="rocky", os_version="9.3")
        assert {(f["id"], f["version"]) for f in live["findings"]} == {
            ("CVE-2099-1101", "1.2-3.el9"), ("CVE-2099-1102", "2.0-3.el9")}
        assert live["summary"]["matched_osv"] == 2
        assert live["summary"]["osv_package_covered"] == 1
        assert live["summary"]["osv_no_package_entry"] == 1
        old = Subject("acme-old", "acme-tools", tool.version, "pkg:rpm/rocky/acme-tools@2.0-3.el9", None,
                      source_package=raw)
        assert {f["id"] for f in match_all(con, [old], os_id="rocky", os_version="9.3")["findings"]} == {
            "CVE-2099-1101", "CVE-2099-1102"}


def test_debian_source_revision_survives_composition_and_supplier_purl(tmp_path):
    comps = _components(tmp_path, pkg_dpkg.detect_dpkg, {
        "etc/os-release": "ID=debian\nVERSION_ID=12\n",
        "var/lib/dpkg/status": "Package: acme-tools\nVersion: 2.2-1+b1\nSource: acmelib (2.2-1)\n",
    })
    (tool,) = comps
    assert tool.version == "2.2-1+b1"
    assert tool.properties["firmbom:source_version"] == "2.2-1"
    with _db(tmp_path, osv=[
        _osv("CVE-2099-1201", "acmelib", "Debian:12", _range("ECOSYSTEM", "0", "2.2-1+b1")),
    ]) as con:
        def assess(components):
            return match_all(con, subjects_from_components(components)[0], os_id="debian", os_version="12")

        live = assess(comps)
        (finding,) = live["findings"]
        assert finding["version"] == "2.2-1"
        assert finding["affected_versions"] == {tool.bom_ref: "2.2-1+b1"}
        (cdx,) = cdx_vulnerabilities(live["findings"])
        assert cdx["affects"] == [{"ref": tool.bom_ref, "versions": [
            {"version": "2.2-1+b1", "status": "affected"}]}]
        saved = _from_saved_scan(tmp_path, comps)
        assert live == assess(saved)
        saved[0]["properties"] = {"firmbom:source_package": "acmelib"}
        assert live == assess(saved)  # the qualifier has the source version even when the property names the source
        saved[0]["properties"]["firmbom:source_version"] = "2.2-2"
        conflict = assess(saved)
        assert conflict["findings"] == []
        assert conflict["version_issues"][0]["reason"] == "version_conflict"


def test_supplier_wildcard_cpe_uses_validated_upstream_release(tmp_path):
    p = tmp_path / "supplier.cdx.json"
    p.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [
        {"bom-ref": ref, "name": "acmelib", "version": version, "cpe": _cpe("acmelib", cver), "purl": purl}
        for ref, version, cver, purl in [
            ("acme-valid", "1", "*", None),
            ("acme-distro", "1.1-1", "*", "pkg:deb/debian/acmelib@1.1-1"),
            ("acme-build", "4c83c4e1b", "*", None),
            ("acme-revision", "1.2.3-7", "*", "pkg:generic/acmelib@1.2.3-7"),
            ("acme-conflict", "1", "3", None),
        ]
    ]}), encoding="utf-8")
    with _db(tmp_path, nvd=[_nvd_item("CVE-2099-1501", _criterion("acmelib", versionEndExcluding="2"))]) as con:
        result = match_all(con, subjects_from_components(_sbom_components(p)[0])[0])
    assert [f["component"] for f in result["findings"]] == ["acme-valid"]
    assert result["version_issues"] == [{"component": "acme-conflict", "reason": "version_conflict",
                                        "versions": {"cpe": "3", "component": "1"}}]


def test_osv_semver_prereleases_explicit_releases_and_unknown_order(tmp_path):
    with _db(tmp_path, osv=[
        _osv("CVE-2099-1901", "acmelib", "npm", _range("SEMVER", "0", "1.2.3"), versions=["2.0.0"]),
        _osv("CVE-2099-1902", "com.acme:acmelib", "Maven", _range("ECOSYSTEM", "0", "2.0")),
        _osv("CVE-2099-1903", "acmelib", "PyPI", _range("ECOSYSTEM", "0", "1!1.0")),
    ]) as con:
        result = match_all(con, [
            Subject("acme-pre", "acmelib", "1.2.3-1", "pkg:npm/acmelib@1.2.3-1", None),
            Subject("acme-build", "acmelib", "1.2.3+acme", "pkg:npm/acmelib@1.2.3%2Bacme", None),
            Subject("acme-listed", "acmelib", "2.0.0", "pkg:npm/acmelib@2.0.0", None),
            Subject("acme-unknown", "acmelib", "1.2", "pkg:maven/com.acme/acmelib@1.2", None),
            Subject("acme-pypi", "acmelib", "9.0", "pkg:pypi/acmelib@9.0", None),
        ])
    assert {f["component"] for f in result["findings"]} == {"acme-pre", "acme-listed", "acme-pypi"}
    assert result["indeterminate_ranges"] == [{"id": "CVE-2099-1902", "affects": ["acme-unknown"],
                                                "package": "com.acme:acmelib", "assessment": "unknown"}]
    from firmbom.core.vercmp import cmp_semver

    assert cmp_semver("1.2.3-acme.10", "1.2.3-acme.2") == 1
    assert cmp_semver("1.2.3-1", "1.2.3-acme") == -1
    assert cmp_semver("1.2.3-01", "1.2.3") is None


def test_remediation_rechecks_overlapping_ranges_and_exact_versions(tmp_path):
    cid = "CVE-2099-1121"
    nvd = [_nvd_item(cid, _criterion("acmelib", versionStartIncluding="1", versionEndExcluding="3"),
                     _criterion("acmelib", versionStartIncluding="1", versionEndExcluding="5"),
                     _criterion("acmelib", "5"),
                     _criterion("acmelib", versionStartIncluding="6", versionEndExcluding="8"))]
    osv = [
        _osv("CVE-2099-1122", "acmetool", "npm", _range("SEMVER", "0", "3.0.0"),
             _range("SEMVER", "1.0.0", "5.0.0"), versions=["5.0.0"]),
    ]
    with _db(tmp_path, nvd=nvd, osv=osv) as con:
        result = match_all(con, [
            Subject("acmelib", "acmelib", "2", None, _cpe("acmelib", "2")),
            Subject("acmetool", "acmetool", "2.0.0", "pkg:npm/acmetool@2.0.0", None),
        ])
        by_ref = {r["component"]: r for r in result["remediation"]}
        assert by_ref["acmelib"]["upgrade_to"] == "8" and by_ref["acmelib"]["clears"] == 1
        assert by_ref["acmelib"]["without_fix"] == 0
        assert by_ref["acmetool"]["upgrade_to"] is None and by_ref["acmetool"]["clears"] == 0
        assert by_ref["acmetool"]["without_fix"] == 0
        assert match_all(con, [Subject("acmelib", "acmelib", "8", None, _cpe("acmelib", "8"))])["findings"] == []
    nvd_hit = next(f for f in result["findings"] if f["id"] == cid)
    assert nvd_hit["range_end"] == nvd_hit["fixed"] == nvd_hit["fixed_in"] == "8"
    assert nvd_hit["fix_basis"] == "range_end"


def test_inclusive_upper_bound_has_no_inferred_fix(tmp_path):
    bounded, unbounded = "CVE-2099-1123", "CVE-2099-1124"
    with _db(tmp_path, nvd=[
        _nvd_item(bounded, _criterion("acmelib", versionEndIncluding="3")),
        _nvd_item(unbounded, _criterion("acmelib", versionStartIncluding="1")),
    ]) as con:
        result = match_all(con, [Subject("acmelib", "acmelib", "2", None, _cpe("acmelib", "2"))])
    findings = {f["id"]: f for f in result["findings"]}
    assert findings[bounded]["has_upper_bound"] and "fixed_in" not in findings[bounded]
    assert "has_upper_bound" not in findings[unbounded] and "fixed_in" not in findings[unbounded]
    (remediation,) = result["remediation"]
    assert remediation["without_fix"] == 1 and remediation["upgrade_to"] is None
    entries = entries_from_findings(result["findings"], {})
    text = write_document("csaf", *revise(entries, None, None, "2099-01-01T00:00:00Z", "acme"))
    doc = json.loads(text)
    assert {v["cve"]: v["remediations"][0]["category"] for v in doc["vulnerabilities"]} == {
        bounded: "mitigation", unbounded: "none_available",
    }
    assert write_document("csaf", *read_document(doc)) == text


def test_cna_explicit_unaffected_release_is_published_evidence(tmp_path):
    cid = "CVE-2099-1125"
    cna = {"cpes": [_cpe("acmelib")], "defaultStatus": "affected", "versions": [
        {"version": "1.0", "lessThan": "3.0", "status": "affected", "versionType": "semver",
         "changes": [{"at": "2.1", "status": "unaffected"}]},
    ]}
    with _db(tmp_path, nvd=[_nvd_item(cid)], cve5=[_record(cid, cna_affected=[cna])]) as con:
        result = match_all(con, [Subject("acmelib", "acmelib", "2.0", None, _cpe("acmelib", "2.0"))])
    (finding,) = result["findings"]
    assert finding["fixed"] == finding["fixed_in"] == "2.1" and finding["fix_basis"] == "published"
    assert "range_end" not in finding
    assert result["remediation"][0]["clears"] == 1


def test_fix_selection_checks_ranges_that_start_after_the_installed_release(tmp_path):
    cid = "CVE-2099-1126"
    nvd = _nvd_item(cid, _criterion("acmelib", versionEndExcluding="3"))
    cna = {"cpes": [_cpe("acmelib")], "defaultStatus": "unknown", "versions": [
        {"version": "3", "lessThan": "5", "status": "affected", "versionType": "semver"},
    ]}
    with _db(tmp_path, nvd=[nvd], cve5=[_record(cid, cna_affected=[cna])]) as con:
        result = match_all(con, [Subject("acmelib", "acmelib", "2", None, _cpe("acmelib", "2"))])
    (finding,) = result["findings"]
    assert finding["fixed"] == "5" and finding["fix_basis"] == "range_end"
    assert result["remediation"][0]["clears"] == 0


def test_diff_orders_distribution_versions_and_checks_source_fix_coordinates(tmp_path):
    paths = [tmp_path / "old.json", tmp_path / "new.json"]
    for path, binary, source, fixed in zip(paths, ("2.36-9+deb12u7", "2.36-9+deb12u10"),
                                            ("2.36-9+deb12u7", "2.36-9+deb12u8"), (False, True)):
        components = [
            {"bom_ref": "lib", "name": "acmelib", "version": binary, "purl": "pkg:deb/debian/acmelib",
             "properties": {"firmbom:source_version": source}},
            {"bom_ref": "tool", "name": "acmetool", "version": binary if not fixed else "3.0",
             "purl": "pkg:deb/debian/acmetool@2.36-9%2Bdeb12u" + ("7" if not fixed else "10"),
             "properties": {"firmbom:upstream_version": "3.0"}},
        ]
        findings = [] if fixed else [{"id": "CVE-2099-1301", "component": "lib", "name": "acmelib",
                                     "version": source, "source": "Debian:12", "fixed": "2.36-9+deb12u9"}]
        path.write_text(json.dumps({"components": components, "vulnerabilities": {"findings": findings}}),
                        encoding="utf-8")
    result = diff(*paths)
    assert {c["name"]: c["direction"] for c in result["changed"]} == {"acmelib": "upgraded", "acmetool": "changed"}
    assert result["vulnerabilities_fixed"] == []
    assert [f["id"] for f in result["vulnerabilities_no_longer_reported"]] == ["CVE-2099-1301"]


def test_cna_precedence_is_scoped_to_product_aliases_and_platform(tmp_path, monkeypatch):
    cids = [f"CVE-2099-180{i}" for i in range(1, 5)]
    monkeypatch.setattr(match, "_vendor_aliases", lambda: {("acme", "acmelib"): [("acme", "acmelib-legacy")]})
    nvd = [
        _nvd_item(cids[0], _criterion("acmetool", versionEndExcluding="2")),
        _nvd_item(cids[1], _criterion("acmelib-legacy", versionEndExcluding="2")),
        _nvd_item(cids[2], _criterion("acmelib", target="acmeruntime", versionEndExcluding="2")),
        {"id": cids[3], "vulnStatus": "Analyzed", "configurations": [{"operator": "AND", "nodes": [
            {"cpeMatch": [_criterion("acmelib", versionEndExcluding="2")]},
            {"cpeMatch": [{"vulnerable": False, "criteria": _cpe("acmeruntime")}]},
        ]}]},
    ]
    cna = [{"vendor": "Acme", "product": "acmelib", "cpes": [_cpe("acmelib")],
            "versions": [{"version": "3", "status": "affected"}]}]
    with _db(tmp_path, nvd=nvd, cve5=[_record(cid, cna_affected=cna) for cid in cids]) as con:
        result = match_all(con, [Subject("lib", "acmelib", "3", None, _cpe("ACMELIB", "3", "acmenative"))])
    assert {(f["id"], f["source"]) for f in result["findings"]} == {(cid, "cve5") for cid in cids if cid != cids[1]}
    (conflict,) = result["cve5_disagreements_unreported"]
    assert conflict["id"] == cids[1] and conflict["affects"] == ["lib"] and conflict["assessment"] == "unknown"
    assert conflict["claims"][0]["source"] == "CNA acme-cna"


def test_ecosystem_comparator_is_total_for_sorting():
    """A version the ecosystem order cannot read (non-SemVer npm, invalid PEP 440) still sorts, deterministically."""
    from functools import cmp_to_key

    from firmbom.vulns.match import _ordered
    from firmbom.core.vercmp import comparator
    for eco in ("npm", "PyPI", "Go"):
        cmp = comparator(eco)
        assert cmp("1.2", "1.10.0") in (-1, 0, 1)
        assert sorted(["1.10.0", "1.2", "1.2.0-beta"], key=cmp_to_key(cmp))
    assert _ordered(["1.0.0", "1.0", "1.0.0"], "npm") == _ordered(["1.0", "1.0.0"], "npm")
