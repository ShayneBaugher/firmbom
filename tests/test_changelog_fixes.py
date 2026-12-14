"""CVE fixes stated by a package's own changelog resolve upstream-version findings."""

from __future__ import annotations

import gzip
import json
import zipfile
from pathlib import Path

from firmbom.analyze.changelog import fixed_cves
from firmbom.scan import scan
from firmbom.vulns.db import build, open_db
from firmbom.vulns.match import Subject
from firmbom.applic import match_all
from test_build_paths import _tar


def test_fixed_cves_leaves_out_denials_and_reverts():
    text = ("acme (1.0-3) x; urgency=high\n  * Fix CVE-2099-0001 and cve-2099-0002.\n"
            "  * CVE-2099-0003: not affected\n  * Revert the fix for CVE-2099-0002, it broke login\n"
            "- resolves: CVE-2099-0004\n")
    assert fixed_cves(text) == ["CVE-2099-0001", "CVE-2099-0004"]


def test_scan_records_the_changelog_of_a_dpkg_package(tmp_path: Path):
    status = (b"Package: acmelib\nStatus: install ok installed\nVersion: 1.2.3-4+vendor1\nArchitecture: arm64\n\n")
    log = gzip.compress(b"acmelib (1.2.3-4+vendor1) vendor; urgency=high\n\n  * Backport the fix for CVE-2099-0001\n")
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/etc/os-release": b'ID=acmeos\nVERSION_ID="1"\n', "/var/lib/dpkg/status": status,
               "/usr/share/doc/acmelib/changelog.Debian.gz": log,
               "/usr/share/doc/acmelib/copyright": b"Copyright 2020 Acme\nLicense: MIT\n"})
    comps = scan(img, tmp_path / "w", isolate=False).components
    acme = next(c for c in comps if c.name == "acmelib")
    assert acme.properties["firmbom:changelog_cves"] == "CVE-2099-0001"


def _db(tmp_path: Path):
    nvd = tmp_path / "nvd.json"
    nvd.write_text(json.dumps({"cve_items": [
        {"id": cid, "descriptions": [{"lang": "en", "value": "x"}], "metrics": {},
         "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "versionEndExcluding": "2.0",
                                                      "criteria": "cpe:2.3:a:acme:acmelib:*:*:*:*:*:*:*:*"}]}]}]}
        for cid in ("CVE-2099-0001", "CVE-2099-0009")]}))
    osv = tmp_path / "osv-Go-all.zip"
    with zipfile.ZipFile(osv, "w") as z:
        z.writestr("x.json", json.dumps({"id": "GO-1", "affected": []}))
    build(tmp_path / "v.sqlite", nvd=[nvd], osv=[osv])
    return open_db(tmp_path / "v.sqlite")


def test_the_stated_fix_is_resolved_and_the_rest_stays(tmp_path: Path):
    subject = Subject("a", "acmelib", "1.2.3-4", "pkg:deb/acmeos/acmelib@1.2.3-4",
                      "cpe:2.3:a:acme:acmelib:1.2.3:*:*:*:*:*:*:*", changelog_cves=frozenset({"CVE-2099-0001"}))
    res = match_all(_db(tmp_path), [subject])
    state = {f["id"]: (f.get("analysis") or {}).get("state") for f in res["findings"]}
    assert state == {"CVE-2099-0001": "resolved", "CVE-2099-0009": None}, res["findings"]
