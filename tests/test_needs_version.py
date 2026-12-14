"""W6: a component with no established release gets no affected finding; it is listed in needs_version with the
candidate releases (when a fingerprint gives some) and what would decide it. Names are invented (Acme)."""

from __future__ import annotations

from firmbom.vulns.match import Subject
from firmbom.applic import match_all

from test_review_defects import _acmelib, _nvd_item, _vulndb

CPE = "cpe:2.3:a:acme:acmelib:*:*:*:*:*:*:*:*"


def _db(tmp_path):
    return _vulndb(tmp_path, [_nvd_item("CVE-2099-3001", [_acmelib("2.0")])])


def test_versionless_component_without_candidates_has_no_finding(tmp_path):
    con = _db(tmp_path)
    r = match_all(con, [Subject("gen-1", "acmelib", None, None, CPE)])
    assert [f for f in r["findings"] if f["component"] == "gen-1"] == []
    assert r["summary"]["needs_version"] == 1
    (row,) = r["needs_version"]
    assert row["component"] == "gen-1" and row["name"] == "acmelib"
    assert "candidate_versions" not in row
    assert "version string" in row["decided_by"]


def test_candidate_releases_keep_the_findings_they_share(tmp_path):
    con = _db(tmp_path)
    s = Subject("gen-2", "acmelib", None, None, CPE, possible_versions=("1.0", "1.5"))
    r = match_all(con, [s])
    ids = [f["id"] for f in r["findings"] if f["component"] == "gen-2"]
    assert ids == ["CVE-2099-3001"], r["findings"]
    (row,) = r["needs_version"]
    assert row["candidate_versions"] == ["1.0", "1.5"] and "candidates" in row["decided_by"]


def test_stated_version_is_not_listed(tmp_path):
    con = _db(tmp_path)
    r = match_all(con, [Subject("ver-1", "acmelib", "1.0", None, "cpe:2.3:a:acme:acmelib:1.0:*:*:*:*:*:*:*")])
    assert r["needs_version"] == [] and r["summary"]["needs_version"] == 0
    assert any(f["component"] == "ver-1" for f in r["findings"])


def test_needs_version_list_is_deterministic(tmp_path):
    con = _db(tmp_path)
    subs = [Subject("b", "zeta", None, None, None), Subject("a", "acmelib", None, None, CPE)]
    one = match_all(con, subs)["needs_version"]
    two = match_all(con, list(reversed(subs)))["needs_version"]
    assert one == two and [x["component"] for x in one] == ["a", "b"]
