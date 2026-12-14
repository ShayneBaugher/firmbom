"""A CVE the NVD has not analysed yet still matches through the CNA's own CPEs and version ranges."""

from __future__ import annotations

import json
import lzma
from pathlib import Path

from firmbom.vulns.db import build, open_db
from firmbom.vulns.match import Subject
from firmbom.applic import match_all


def _item(cid, affected, configurations=None):
    return {"id": cid, "published": "2099-01-01", "lastModified": "2099-01-02",
            "vulnStatus": "Awaiting Analysis", "descriptions": [{"lang": "en", "value": cid}],
            "configurations": configurations or [], "affected": [{"source": "cna", "affectedData": affected}]}


def test_criteria_for_another_runtime_are_not_matched(tmp_path: Path):
    item = {"id": "CVE-2099-0401", "published": "2099-01-01", "lastModified": "2099-01-02", "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "en", "value": "x"}],
            "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
                {"vulnerable": True, "criteria": "cpe:2.3:a:acme:acmelib:*:*:*:*:*:node.js:*:*",
                 "versionEndExcluding": "9.0"}]}]}]}
    nvd = tmp_path / "nvd.json.xz"
    with lzma.open(nvd, "wt", encoding="utf-8") as f:
        json.dump({"timestamp": "2099-01-03T00:00:00", "cve_items": [item]}, f)
    db = tmp_path / "v.sqlite"
    build(db, nvd=[nvd])
    subs = [Subject("a", "acmelib", "1.0", "pkg:generic/acmelib@1.0", "cpe:2.3:a:acme:acmelib:1.0:*:*:*:*:*:*:*")]
    assert match_all(open_db(db), subs)["findings"] == []


def test_cna_ranges_stand_in_for_missing_nvd_criteria(tmp_path: Path):
    items = [
        _item("CVE-2099-0301", [{"vendor": "acme", "product": "acmelib", "defaultStatus": "unaffected",
                                 "cpes": ["cpe:2.3:a:acme:acmelib:*:*:*:*:*:*:*:*"],
                                 "versions": [{"version": "1.0", "lessThan": "1.4.2", "status": "affected",
                                               "versionType": "semver"},
                                              {"version": "2.1", "status": "affected"},
                                              {"version": "3.0", "status": "unaffected"}]}]),
        # a vendor/product name without CPEs cannot be mapped to a product: nothing is invented
        _item("CVE-2099-0302", [{"vendor": "acme", "product": "acmelib",
                                 "versions": [{"version": "0", "lessThan": "9.9", "status": "affected"}]}]),
        # the NVD's own criteria win when it has them
        _item("CVE-2099-0303", [{"vendor": "acme", "product": "acmelib",
                                 "cpes": ["cpe:2.3:a:acme:acmelib:*:*:*:*:*:*:*:*"],
                                 "versions": [{"version": "0", "lessThan": "9.9", "status": "affected"}]}],
              [{"nodes": [{"operator": "OR", "cpeMatch": [
                  {"vulnerable": True, "criteria": "cpe:2.3:a:acme:acmelib:*:*:*:*:*:*:*:*",
                   "versionEndExcluding": "1.1"}]}]}]),
    ]
    nvd = tmp_path / "nvd.json.xz"
    with lzma.open(nvd, "wt", encoding="utf-8") as f:
        json.dump({"timestamp": "2099-01-03T00:00:00", "cve_items": items}, f)
    db = tmp_path / "v.sqlite"
    build(db, nvd=[nvd])
    con = open_db(db)

    def hits(version):
        subs = [Subject("a", "acmelib", version, "pkg:generic/acmelib@" + version,
                        f"cpe:2.3:a:acme:acmelib:{version}:*:*:*:*:*:*:*")]
        return {f["id"] for f in match_all(con, subs)["findings"]}

    assert hits("1.2") == {"CVE-2099-0301"}  # in the CNA range; 0303 is the NVD's range 1.1 and below
    assert hits("1.4.2") == set()  # lessThan is exclusive
    assert hits("2.1") == {"CVE-2099-0301"}  # an exact affected version
    assert hits("3.0") == set()
    assert hits("1.0") == {"CVE-2099-0301", "CVE-2099-0303"}
