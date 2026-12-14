"""Alpine's secdb lists only fixed CVEs: the ones it never mentions are looked up in the NVD, the ones it
states are decided by it alone."""

from __future__ import annotations

import json
import lzma
import zipfile
from pathlib import Path

from firmbom.vulns.db import build, open_db
from firmbom.vulns.match import Subject
from firmbom.applic import match_all


def _item(cid: str):
    return {"id": cid, "published": "2099-01-01", "lastModified": "2099-01-02", "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "en", "value": cid}],
            "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
                "baseScore": 7.5, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                "baseSeverity": "HIGH"}}]},
            "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
                {"vulnerable": True, "criteria": "cpe:2.3:a:acme:acmelib:*:*:*:*:*:*:*:*",
                 "versionStartIncluding": "1.0", "versionEndExcluding": "2.0"}]}]}]}


def test_alpine_gap_cves_come_from_the_nvd_but_tracked_ones_stay_with_the_tracker(tmp_path: Path):
    nvd = tmp_path / "nvd.json.xz"
    with lzma.open(nvd, "wt", encoding="utf-8") as f:
        json.dump({"timestamp": "2099-01-03T00:00:00",
                   "cve_items": [_item("CVE-2099-0100"), _item("CVE-2099-0200")]}, f)
    osv = tmp_path / "osv-Alpine-all.zip"
    with zipfile.ZipFile(osv, "w") as z:
        # CVE-2099-0100 is fixed in 1.5-r1 (the image has 1.5-r2): the tracker says not affected
        z.writestr("ALPINE-CVE-2099-0100.json", json.dumps({
            "id": "ALPINE-CVE-2099-0100", "upstream": ["CVE-2099-0100"],
            "affected": [{"package": {"name": "acmelib", "ecosystem": "Alpine:v3.20"},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.5-r1"}]}]}]}))
    db = tmp_path / "v.sqlite"
    build(db, nvd=[nvd], osv=[osv])
    con = open_db(db)
    subs = [Subject("a", "acmelib", "1.5-r2", "pkg:apk/alpine/acmelib@1.5-r2?arch=x86_64",
                    "cpe:2.3:a:acme:acmelib:1.5:*:*:*:*:*:*:*", upstream_version="1.5")]
    r = match_all(con, subs, os_id="alpine", os_version="3.20.3")
    ids = {f["id"]: f for f in r["findings"]}
    assert "CVE-2099-0100" not in ids  # decided by the tracker (fixed)
    assert "CVE-2099-0200" in ids and ids["CVE-2099-0200"]["source"] == "nvd"
    assert "Alpine's security database" in ids["CVE-2099-0200"]["basis"]
