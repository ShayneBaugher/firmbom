"""An unversioned component with fingerprint candidate releases (firmbom:possible_versions) is matched on every
candidate: a CVE that affects all of them is reported (version "", the candidates listed), one that affects only
some is not."""

from __future__ import annotations

import json
import lzma
from pathlib import Path

from firmbom.vulns.db import build, open_db
from firmbom.vulns.match import Subject, subjects_from_components
from firmbom.applic import match_all


def _item(cid: str, **rng) -> dict:
    node = {"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:acme:acmelib:*:*:*:*:*:*:*:*",
                                             **rng}]}
    return {"id": cid, "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": "acme"}],
            "metrics": {"cvssMetricV31": [{"type": "Primary",
                                           "cvssData": {"baseScore": 7.5, "vectorString": "CVSS:3.1/x"}}]},
            "configurations": [{"nodes": [node]}]}


def _con(tmp_path: Path):
    nvd = tmp_path / "nvd.json.xz"
    with lzma.open(nvd, "wt", encoding="utf-8") as f:
        json.dump({"cve_items": [
            _item("CVE-2099-0001", versionEndExcluding="3.0"),  # every candidate
            _item("CVE-2099-0002", versionEndExcluding="2.5"),  # 2.4 only
            _item("CVE-2099-0003", versionStartIncluding="9.0"),  # none
        ]}, f)
    db = tmp_path / "v.sqlite"
    build(db, nvd=[nvd], osv=[])
    return open_db(db)


def _lib(possible: tuple[str, ...]) -> Subject:
    return Subject("a", "acmelib", None, "pkg:generic/acmelib", "cpe:2.3:a:acme:acmelib:*:*:*:*:*:*:*:*",
                   possible_versions=possible)


def test_cve_affecting_every_candidate_is_reported_with_the_candidates(tmp_path):
    r = match_all(_con(tmp_path), [_lib(("2.6", "2.4", "2.10"))])
    ids = [f["id"] for f in r["findings"]]
    assert ids == ["CVE-2099-0001"], r["findings"]
    f = r["findings"][0]
    assert "version" not in f  # no single release is claimed
    assert f["candidate_versions"] == ["2.4", "2.6", "2.10"]  # version order, not text order
    assert "every release" in f["basis"]
    assert r["summary"]["matched_candidates"] == 1 and r["summary"]["candidate_partial_not_reported"] == 1


def test_without_candidates_the_component_stays_unversioned(tmp_path):
    r = match_all(_con(tmp_path), [_lib(())])
    assert r["findings"] == [] and r["summary"]["unversioned"] == 1


def test_cyclonedx_affects_lists_the_candidates_as_a_range(tmp_path):
    from firmbom.output.vulns import cdx_vulnerabilities

    r = match_all(_con(tmp_path), [_lib(("2.4", "2.6"))])
    vulns = cdx_vulnerabilities(r["findings"])
    # no version established: the status is unknown, and the analysis says the release is not determined
    assert vulns[0]["affects"] == [{"ref": "a", "versions": [{"range": "vers:generic/2.4|2.6",
                                                              "status": "unknown"}]}]
    assert vulns[0]["analysis"] == {"state": "in_triage",
                                    "detail": "matched on candidate versions 2.4, 2.6; release not determined"}


def test_possible_versions_property_reaches_the_subject():
    comp = {"bom_ref": "a", "name": "acmelib", "version": None, "purl": "pkg:generic/acmelib",
            "cpe": "cpe:2.3:a:acme:acmelib:*:*:*:*:*:*:*:*", "type": "library",
            "properties": {"firmbom:possible_versions": "2.6,2.4"}}
    subs, _ = subjects_from_components([comp])
    assert subs[0].possible_versions == ("2.4", "2.6")
    many = {**comp, "properties": {"firmbom:possible_versions": ",".join(f"1.{i}" for i in range(41))}}
    assert subjects_from_components([many])[0][0].possible_versions == ()  # too many: no reading at all
