"""Vulnerability matching: version ordering, OSV and NVD range semantics, and the database round trip."""

import json
import lzma
import sqlite3
import zipfile
from pathlib import Path

from firmbom.vulns.db import build, open_db
from firmbom.vulns.match import Subject, _cpe_affected, _osv_affected, match_all
from firmbom.vulns.versions import cmp_apk, cmp_dpkg, cmp_generic


def test_dpkg_order():
    assert cmp_dpkg("1:9.2p1-2+deb12u3", "1:9.2p1-2+deb12u2") == 1
    assert cmp_dpkg("1:9.2p1-2", "9.9") == 1  # the epoch decides
    assert cmp_dpkg("1.0~rc1-1", "1.0-1") == -1  # "~" sorts before the end
    assert cmp_dpkg("2.36-9+deb12u7", "2.36-9+deb12u10") == -1
    assert cmp_dpkg("1.2.3-1", "1.2.3-1") == 0
    assert cmp_dpkg("1.2.3a-1", "1.2.3-1") == 1


def test_apk_order():
    assert cmp_apk("8.4.0-r0", "8.3.0-r9") == 1
    assert cmp_apk("1.2.3_rc1-r0", "1.2.3-r0") == -1
    assert cmp_apk("1.2.3_p1-r0", "1.2.3-r0") == 1
    assert cmp_apk("1.2.3a-r0", "1.2.3-r0") == 1
    assert cmp_apk("1.2.3-r1", "1.2.3-r0") == 1
    assert cmp_apk("3.5.4-r0", "3.5.4-r0") == 0


def test_generic_order():
    assert cmp_generic("9.2p1", "9.2") == 1
    assert cmp_generic("9.3", "9.2p1") == 1
    assert cmp_generic("1.0.2k", "1.0.2") == 1
    assert cmp_generic("1.0.2k", "1.0.2l") == -1
    # patch letters a/b/c follow the release; a/b/c before a number are pre-releases
    assert cmp_generic("1.1.1b", "1.1.1") == 1
    assert cmp_generic("1.1.1a", "1.1.1b") == -1
    assert cmp_generic("1.0.2c", "1.0.2d") == -1
    assert cmp_generic("9c", "9") == 1
    assert cmp_generic("1.0a1", "1.0") == -1
    assert cmp_generic("1.0-b2", "1.0") == -1
    assert cmp_generic("1.0b1", "1.0a2") == 1
    assert _cpe_affected("1.1.1c", "*", "*", "1.1.1", None, None, "1.1.1d")[0] is True
    assert cmp_generic("3.0.0-rc1", "3.0.0") == -1
    assert cmp_generic("3.0.0-alpha", "3.0.0-beta") == -1
    assert cmp_generic("1.10", "1.9") == 1
    assert cmp_generic("1.0", "1.0.0") == 0
    assert cmp_generic("v2.4.1", "2.4.1") == 0
    assert cmp_generic("2023.03.1", "2022.12") == 1


def test_osv_range_semantics():
    rng = [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:9.2p1-2+deb12u3"}]}]
    assert _osv_affected("1:9.2p1-2+deb12u2", rng, [], cmp_dpkg) == (True, "1:9.2p1-2+deb12u3")
    assert _osv_affected("1:9.2p1-2+deb12u3", rng, [], cmp_dpkg)[0] is False
    # introduced later than the version: not affected; two ranges in one record
    two = [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.0"}, {"introduced": "2.0.0"},
                                         {"last_affected": "2.1.0"}]}]
    assert _osv_affected("0.9.0", two, [], cmp_generic)[0] is False
    assert _osv_affected("1.1.0", two, [], cmp_generic) == (True, "1.2.0")
    assert _osv_affected("1.5.0", two, [], cmp_generic)[0] is False
    assert _osv_affected("2.1.0", two, [], cmp_generic)[0] is True
    assert _osv_affected("2.1.1", two, [], cmp_generic)[0] is False
    # an explicit version list
    assert _osv_affected("1.4", [], ["1.3", "1.4"], cmp_generic)[0] is True


def test_nvd_criteria():
    assert _cpe_affected("8.3.0", "*", "*", None, None, None, "8.4.0") == (True, "< 8.4.0", "8.4.0")
    assert _cpe_affected("8.4.0", "*", "*", None, None, None, "8.4.0")[0] is False
    assert _cpe_affected("7.68.0", "*", "*", "7.69.0", None, None, "8.4.0")[0] is False
    assert _cpe_affected("9.2p1", "9.2", "p1", None, None, None, None)[0] is True
    assert _cpe_affected("9.2p2", "9.2", "p1", None, None, None, None)[0] is False
    assert _cpe_affected("1.0.2k", "1.0.2k", "*", None, None, None, None)[0] is True
    # "every version" (no range, version *) is too broad to report; "-" is not applicable
    assert _cpe_affected("1.0", "*", "*", None, None, None, None)[0] is False
    assert _cpe_affected("1.0", "-", "*", None, None, None, None)[0] is False
    # a snapshot name is no point in a range
    assert _cpe_affected("git-19.020.41695-6f6641d-1", "*", "*", None, None, "0.10.0", None)[0] is False


def _feeds(tmp_path: Path) -> tuple[Path, Path]:
    nvd = tmp_path / "nvd.json.xz"
    items = [
        {"id": "CVE-2099-0001", "published": "2099-01-01", "lastModified": "2099-01-02", "vulnStatus": "Analyzed",
         "descriptions": [{"lang": "en", "value": "Acme overflow."}],
         "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
             "baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
             "baseSeverity": "CRITICAL"}}]},
         "weaknesses": [{"description": [{"value": "CWE-787"}]}],
         "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
             {"vulnerable": True, "criteria": "cpe:2.3:a:acme:acmelib:*:*:*:*:*:*:*:*",
              "versionStartIncluding": "1.0", "versionEndExcluding": "1.4.2"},
             {"vulnerable": False, "criteria": "cpe:2.3:o:acme:acmeos:-:*:*:*:*:*:*:*"}]}]}]},
        {"id": "CVE-2099-0002", "vulnStatus": "Rejected", "descriptions": [], "configurations": []},
    ]
    with lzma.open(nvd, "wt", encoding="utf-8") as f:
        json.dump({"timestamp": "2099-01-03T00:00:00", "cve_items": items}, f)
    osv = tmp_path / "osv-Debian-all.zip"
    with zipfile.ZipFile(osv, "w") as z:
        z.writestr("DEBIAN-CVE-2099-0001.json", json.dumps({
            "id": "DEBIAN-CVE-2099-0001", "upstream": ["CVE-2099-0001"],
            "affected": [{"package": {"name": "acmelib", "ecosystem": "Debian:12"},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"},
                                                                       {"fixed": "1.3-2+deb12u1"}]}]}]}))
    return nvd, osv


def test_database_round_trip_and_matching(tmp_path: Path):
    nvd, osv = _feeds(tmp_path)
    db = tmp_path / "v.sqlite"
    counts = build(db, nvd=[nvd], osv=[osv])
    assert counts["cve"] == 1 and counts["cpe"] == 1 and counts["osv"] == 1  # rejected and platform rows dropped
    con = open_db(db)
    subs = [
        # identified from its strings: matched on the NVD range
        Subject("a", "acmelib", "1.3", "pkg:generic/acmelib@1.3", "cpe:2.3:a:acme:acmelib:1.3:*:*:*:*:*:*:*"),
        Subject("b", "acmelib", "1.4.2", "pkg:generic/acmelib@1.4.2", "cpe:2.3:a:acme:acmelib:1.4.2:*:*:*:*:*:*:*"),
        # Debian's package: the tracker decides (its backported fix 1.3-2+deb12u1), not the NVD's upstream range
        Subject("c", "libacme1", "1.3-2+deb12u1", "pkg:deb/debian/libacme1@1.3-2%2Bdeb12u1?arch=amd64",
                "cpe:2.3:a:acme:acmelib:1.3:*:*:*:*:*:*:*", source_package="acmelib"),
        Subject("d", "libacme1", "1.3-2", "pkg:deb/debian/libacme1@1.3-2?arch=amd64",
                "cpe:2.3:a:acme:acmelib:1.3:*:*:*:*:*:*:*", source_package="acmelib"),
        Subject("e", "acmelib", None, "pkg:generic/acmelib", "cpe:2.3:a:acme:acmelib:*:*:*:*:*:*:*:*"),
    ]
    r = match_all(con, subs, os_id="debian", os_version="12.8")
    got = {(f["component"], f["id"], f.get("fixed"), f["source"]) for f in r["findings"]}
    assert got == {("a", "CVE-2099-0001", "1.4.2", "nvd"), ("d", "CVE-2099-0001", "1.3-2+deb12u1", "Debian:12")}, got
    f = next(f for f in r["findings"] if f["component"] == "a")
    assert f["severity"] == "critical" and f["score"] == 9.8 and f["cwes"] == ["CWE-787"]
    s = r["summary"]
    assert s["unversioned"] == 1 and s["matched_osv"] == 2 and s["matched_nvd"] == 2
    assert s["distribution_tracker"] == "Debian:12"


def test_open_db_rejects_other_files(tmp_path: Path):
    p = tmp_path / "x.sqlite"
    sqlite3.connect(p).executescript("CREATE TABLE meta(key TEXT, value TEXT);")
    try:
        open_db(p)
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def test_cyclonedx_vulnerabilities_and_cli(tmp_path: Path, capsys):
    from firmbom.cli import main

    nvd, osv = _feeds(tmp_path)
    db = tmp_path / "v.sqlite"
    assert main(["vulndb", "build", "-o", str(db), "--nvd", str(nvd), "--osv", str(osv)]) == 0
    scan = tmp_path / "scan.json"
    scan.write_text(json.dumps({"components": [
        {"bom_ref": "k", "name": "acmelib", "version": "1.3", "purl": "pkg:generic/acmelib@1.3",
         "cpe": "cpe:2.3:a:acme:acmelib:1.3:*:*:*:*:*:*:*", "type": "library", "properties": {}},
        {"bom_ref": "m", "name": "acmelib-plugins", "version": "1.3", "purl": "pkg:generic/acmelib-plugins@1.3",
         "cpe": "cpe:2.3:a:acme:acmelib:1.3:*:*:*:*:*:*:*", "type": "library", "properties": {}}]}))
    out = tmp_path / "vex.cdx.json"
    assert main(["vulns", str(scan), "--vulndb", str(db), "--cyclonedx", str(out)]) == 0
    assert "vulnerabilities: 1 (1 critical)" in capsys.readouterr().out
    doc = json.loads(out.read_text())
    (v,) = doc["vulnerabilities"]
    assert v["id"] == "CVE-2099-0001" and v["ratings"][0]["method"] == "CVSSv31" and v["cwes"] == [787]
    # one finding for the shared code, reported on the component named like the project, affecting both
    assert [a["ref"] for a in v["affects"]] == ["k", "m"]
    assert v["recommendation"] == "acmelib: fixed in 1.4.2"