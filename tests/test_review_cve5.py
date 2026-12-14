"""CVE List V5 ``changes`` inside a version entry, and the candidate-release path's lower-bound rule and counters."""

from __future__ import annotations

import json
import lzma
import zipfile
from pathlib import Path

from firmbom.vulns import dbbuild as db_mod
from firmbom.vulns.db import build, open_db
from firmbom.vulns.match import Matcher, Subject, _cve5_row_verdict
from firmbom.applic import match_all

CHANGES = [{"version": "1.0", "lessThan": "2.0", "status": "affected", "versionType": "semver",
            "changes": [{"at": "1.5", "status": "unaffected"}]}]


# ------------------------------------------------------------------------------------------------ changes
def test_changes_set_the_status_from_their_release_on():
    ok, fixed, text = _cve5_row_verdict("1.2", "unknown", CHANGES)
    assert (ok, fixed) == (True, "1.5")
    assert "unaffected from 1.5" in text
    assert _cve5_row_verdict("1.5", "unknown", CHANGES)[0] is False
    assert _cve5_row_verdict("1.6", "unknown", CHANGES)[0] is False
    assert _cve5_row_verdict("1.9", "unknown", CHANGES)[0] is False
    assert _cve5_row_verdict("2.0", "unknown", CHANGES) == (None, None, "")  # outside the range, default unknown


def test_changes_are_ordered_and_a_regression_is_followed():
    e = [dict(CHANGES[0], changes=[{"at": "1.8", "status": "affected"}, {"at": "1.5", "status": "unaffected"}])]
    assert _cve5_row_verdict("1.2", "unknown", e)[:2] == (True, "1.5")
    assert _cve5_row_verdict("1.6", "unknown", e)[0] is False
    assert _cve5_row_verdict("1.9", "unknown", e)[:2] == (True, "2.0")  # broken again from 1.8, range ends at 2.0


def test_changes_that_cannot_be_ordered_abstain():
    for bad in ([{"at": "abc", "status": "unaffected"}], [{"at": "1.5", "status": "fixed"}], "1.5",
                [{"status": "unaffected"}]):
        assert _cve5_row_verdict("1.2", "unknown", [dict(CHANGES[0], changes=bad)]) == (None, None, "")
    assert _cve5_row_verdict("1.2", "unknown", [dict(CHANGES[0], versionType="git")]) == (None, None, "")
    single = [{"version": "1.2", "status": "affected", "changes": [{"at": "1.5", "status": "unaffected"}]}]
    assert _cve5_row_verdict("1.2", "unknown", single) == (None, None, "")


def test_unknown_change_at_the_release_abstains():
    e = [dict(CHANGES[0], changes=[{"at": "1.5", "status": "unknown"}])]
    assert _cve5_row_verdict("1.6", "unknown", e) == (None, None, "")
    assert _cve5_row_verdict("1.2", "unknown", e)[:2] == (True, "2.0")


# ------------------------------------------------------------------------------------------------ candidates
def _item(cid: str, product: str, **rng) -> dict:
    node = {"operator": "OR", "cpeMatch": [{"vulnerable": True,
                                             "criteria": f"cpe:2.3:a:acme:{product}:*:*:*:*:*:*:*:*", **rng}]}
    return {"id": cid, "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": "acme"}],
            "configurations": [{"nodes": [node]}]}


def _cve5_record(cid: str, product: str, versions: list) -> dict:
    return {"dataType": "CVE_RECORD", "dataVersion": "5.1",
            "cveMetadata": {"cveId": cid, "state": "PUBLISHED", "assignerShortName": "acme-cna",
                            "datePublished": "2099-02-01T00:00:00.000Z"},
            "containers": {"cna": {"providerMetadata": {"shortName": "acme-cna"},
                                   "descriptions": [{"lang": "en", "value": cid}],
                                   "affected": [{"vendor": "Acme", "product": product, "defaultStatus": "unknown",
                                                 "cpes": [f"cpe:2.3:a:acme:{product}:*:*:*:*:*:*:*:*"],
                                                 "versions": versions}]}}}


def _con(tmp_path: Path, monkeypatch):
    nvd = tmp_path / "nvd.json.xz"
    with lzma.open(nvd, "wt", encoding="utf-8") as f:
        json.dump({"cve_items": [
            _item("CVE-2099-0001", "acmelib", versionEndExcluding="3.0"),  # no lower bound: reported
            _item("CVE-2099-0002", "acmelib", versionStartIncluding="2.4", versionEndExcluding="3.0"),
            # the NVD says 1.0 up to 1.4; the CNA says up to 1.5 (both candidates): a disagreement, counted once
            _item("CVE-2099-0101", "widget", versionStartIncluding="1.0", versionEndExcluding="1.4"),
        ]}, f)
    inner = tmp_path / "cves.zip"
    with zipfile.ZipFile(inner, "w") as z:
        z.writestr("cves/2099/0xxx/CVE-2099-0101.json", json.dumps(_cve5_record("CVE-2099-0101", "widget", [
            {"version": "1.0", "lessThan": "1.5", "status": "affected", "versionType": "semver"}])))
        # not configured by the NVD: decided by the CNA's ranges, one bounded below and one not
        z.writestr("cves/2099/0xxx/CVE-2099-0201.json", json.dumps(_cve5_record("CVE-2099-0201", "gizmo", [
            {"version": "2.0", "lessThan": "2.2", "status": "affected", "versionType": "semver"}])))
        z.writestr("cves/2099/0xxx/CVE-2099-0202.json", json.dumps(_cve5_record("CVE-2099-0202", "gizmo", [
            {"version": "0", "lessThan": "2.2", "status": "affected", "versionType": "semver"}])))
    outer = tmp_path / "2099-02-03_all_CVEs_at_midnight.zip.zip"
    with zipfile.ZipFile(outer, "w") as z:
        z.write(inner, "cves.zip")
    monkeypatch.setattr(db_mod, "_cve5_product_map", lambda: {})
    db = tmp_path / "v.sqlite"
    build(db, nvd=[nvd], osv=[], cve5=outer)
    return open_db(db)


def _sub(product: str, possible: tuple[str, ...]) -> Subject:
    return Subject(product, product, None, f"pkg:generic/{product}", f"cpe:2.3:a:acme:{product}:*:*:*:*:*:*:*:*",
                   possible_versions=possible)


def test_a_range_with_a_lower_bound_is_not_claimed_through_candidates(tmp_path, monkeypatch):
    # every candidate is in 2.4 <= v < 3.0, but the true release can be older than every candidate (backports make
    # a release look newer): 2.3 would be unaffected
    r = match_all(_con(tmp_path, monkeypatch), [_sub("acmelib", ("2.4", "2.6"))])
    assert [f["id"] for f in r["findings"]] == ["CVE-2099-0001"], r["findings"]
    assert r["summary"]["candidate_lower_bound_not_reported"] == 1


def test_cve5_lower_bound_applies_too(tmp_path, monkeypatch):
    r = match_all(_con(tmp_path, monkeypatch), [_sub("gizmo", ("2.0", "2.1"))])
    assert [f["id"] for f in r["findings"]] == ["CVE-2099-0202"], r["findings"]
    assert r["summary"]["candidate_lower_bound_not_reported"] == 1


def test_a_floor_from_the_evidence_admits_a_bound_at_or_below_it(tmp_path, monkeypatch):
    m = Matcher(_con(tmp_path, monkeypatch))
    sub = _sub("acmelib", ("2.4", "2.6"))
    assert {f.id for f in m.candidates(sub, "acme", "acmelib", ("2.4", "2.6"), floor="2.4")} == \
        {"CVE-2099-0001", "CVE-2099-0002"}
    assert {f.id for f in m.candidates(sub, "acme", "acmelib", ("2.4", "2.6"), floor="2.3")} == {"CVE-2099-0001"}


def test_cve5_unreported_is_counted_once_per_component(tmp_path, monkeypatch):
    m = Matcher(_con(tmp_path, monkeypatch))
    m.candidates(_sub("widget", ("1.4.1", "1.4.2", "1.4.3")), "acme", "widget", ("1.4.1", "1.4.2", "1.4.3"))
    assert m.cve5_unreported == 1
