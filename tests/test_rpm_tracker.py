"""RPM distributions: rpmvercmp ordering and the Rocky/AlmaLinux security trackers."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

from firmbom.vulns.db import build, open_db
from firmbom.vulns.match import Subject
from firmbom.applic import match_all
from firmbom.vulns.versions import cmp_rpm, comparator


def test_rpmvercmp():
    assert cmp_rpm("1.0", "1.0") == 0
    assert cmp_rpm("1.0", "2.0") == -1 and cmp_rpm("2.0", "1.0") == 1
    assert cmp_rpm("1.0~rc1", "1.0") == -1
    assert cmp_rpm("1.0^git1", "1.0") == 1 and cmp_rpm("1.0^git1", "1.0.1") == -1
    assert cmp_rpm("1.0010", "1.9") == 1  # numeric runs compare as numbers
    assert cmp_rpm("1", "a") == 1 and cmp_rpm("a", "1") == -1  # a number is newer than letters
    assert cmp_rpm("1.2.3-4.el9", "1.2.3-4.el9_1") == -1
    assert cmp_rpm("1.2.3-4.el9", "1.2.3-10.el9") == -1
    assert cmp_rpm("1:1.0-1", "2.0-1") == 1  # an epoch outranks the version
    assert comparator("Rocky Linux:9") is cmp_rpm and comparator("AlmaLinux:8") is cmp_rpm


def test_rocky_tracker_decides_backported_fixes(tmp_path: Path):
    osv = tmp_path / "osv-Rocky Linux-all.zip"
    with zipfile.ZipFile(osv, "w") as z:
        z.writestr("RLSA-2099-0001.json", json.dumps({
            "id": "RLSA-2099:0001", "upstream": ["CVE-2099-0501"],
            "affected": [{"package": {"name": "acmelib", "ecosystem": "Rocky Linux:9"},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"},
                                                                       {"fixed": "0:1.2-3.el9_1"}]}]}]}))
    db = tmp_path / "v.sqlite"
    build(db, osv=[osv])
    con = open_db(db)

    def hits(ver):
        s = [Subject("a", "acmelib", ver, f"pkg:rpm/rocky/acmelib@{ver}?arch=x86_64", None)]
        return {f["id"] for f in match_all(con, s, os_id="rocky", os_version="9.3")["findings"]}

    assert hits("1.2-3.el9") == {"CVE-2099-0501"}  # before the fix
    assert hits("1.2-3.el9_1") == set()  # the fix: a backport the upstream version range cannot show
    assert hits("1.2-4.el9") == set()
