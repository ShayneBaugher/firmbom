"""V2 and K5: a distribution's package with no single version is judged by its tracker on the release's candidates.

Invented names throughout (acme-libc, acme-glibc source); the ecosystem string is the real Ubuntu 22.04 tracker id,
since the matcher names the tracker from os-release. Tiers: "affected" when every candidate has the CVE,
"possibly_affected" when only some do, nothing when no candidate does.
"""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

from firmbom.knowledge import known_files as kf
from firmbom.vulns.db import build, open_db
from firmbom.vulns.match import Subject, infer_distribution, upstream_of
from firmbom.applic import match_all

ECO = "Ubuntu:22.04:LTS"
CANDS = ("2.35-0ubuntu3.18", "2.35-0ubuntu3.19")


def _osv_record(cid: str, name: str, events: list[dict]) -> dict:
    return {"id": cid, "aliases": [cid], "summary": "acme", "published": "2026-01-01T00:00:00Z",
            "modified": "2026-01-01T00:00:00Z",
            "affected": [{"package": {"ecosystem": ECO, "name": name},
                          "ranges": [{"type": "ECOSYSTEM", "events": events}]}]}


def _con(tmp_path: Path):
    recs = [
        _osv_record("CVE-2099-0001", "acme-libc", [{"introduced": "0"}, {"fixed": "2.35-0ubuntu3.10"}]),  # below both
        _osv_record("CVE-2099-0002", "acme-libc", [{"introduced": "0"}, {"fixed": "2.35-0ubuntu3.19"}]),  # inside
        _osv_record("CVE-2099-0003", "acme-libc", [{"introduced": "0"}, {"fixed": "2.35-0ubuntu3.30"}]),  # above
        _osv_record("CVE-2099-0004", "acme-libc", [{"introduced": "0"}]),  # no fix
    ]
    z = tmp_path / "osv.zip"
    with zipfile.ZipFile(z, "w") as zf:
        for r in recs:
            zf.writestr(f"{r['id']}.json", json.dumps(r))
    db = tmp_path / "v.sqlite"
    build(db, nvd=[], osv=[z])
    return open_db(db)


def _deb(possible: tuple[str, ...] = (), version: str | None = None) -> Subject:
    return Subject("p", "acme-libc", version, "pkg:deb/ubuntu/acme-libc", None, source_package="acme-libc",
                   possible_versions=possible)


def _ids(r) -> dict[str, str | None]:
    return {f["id"]: f.get("tier") for f in r["findings"]}


def test_deb_with_candidates_is_tiered_by_the_tracker(tmp_path):
    r = match_all(_con(tmp_path), [_deb(CANDS)], os_id="ubuntu", os_version="22.04")
    got = _ids(r)
    assert got == {"CVE-2099-0002": "possibly_affected", "CVE-2099-0003": "affected", "CVE-2099-0004": "affected"}
    assert "CVE-2099-0001" not in got  # fixed at or below the lowest candidate: not reported
    assert r["summary"]["matched_distro_candidates"] == 1
    f = next(f for f in r["findings"] if f["id"] == "CVE-2099-0002")
    assert "version" not in f and f["candidate_versions"] == list(CANDS)
    assert "update level is unknown" in f["basis"]


def test_affected_tier_counts_only_what_every_candidate_has(tmp_path):
    r = match_all(_con(tmp_path), [_deb(CANDS)], os_id="ubuntu", os_version="22.04")
    affected = [f["id"] for f in r["findings"] if f.get("tier") in (None, "affected")]
    assert sorted(affected) == ["CVE-2099-0003", "CVE-2099-0004"]


def test_a_single_known_version_has_no_tier(tmp_path):
    subj = Subject("p", "acme-libc", "2.35-0ubuntu3.19", "pkg:deb/ubuntu/acme-libc@2.35-0ubuntu3.19", None,
                   source_package="acme-libc")
    r = match_all(_con(tmp_path), [subj], os_id="ubuntu", os_version="22.04")
    assert all("tier" not in f for f in r["findings"])
    assert {f["id"] for f in r["findings"]} == {"CVE-2099-0003", "CVE-2099-0004"}


def test_upstream_of_drops_epoch_and_revision():
    assert upstream_of("1:4.8.1-2ubuntu2") == "4.8.1"
    assert upstream_of("2.35-0ubuntu3.18") == "2.35"
    assert upstream_of("2.35") == "2.35"


def test_k5_infers_the_distribution_build_for_a_generic_component(tmp_path):
    generic = Subject("g", "acme-libc", "2.35", "pkg:generic/acme-libc@2.35", None)
    shipped = {"acme-libc": {"2.35-0ubuntu3.18", "2.35-0ubuntu3.19", "2.36-1"}}
    r = match_all(_con(tmp_path), [generic], os_id="ubuntu", os_version="22.04", distro_shipped=shipped)
    assert r["summary"]["distro_inferred"] == 1
    assert _ids(r) == {"CVE-2099-0002": "possibly_affected", "CVE-2099-0003": "affected",
                       "CVE-2099-0004": "affected"}
    f = next(f for f in r["findings"] if f["id"] == "CVE-2099-0003")
    assert f["candidate_versions"] == list(CANDS)  # 2.36-1 has another upstream version: not a candidate


def test_k5_does_not_infer_without_a_shipped_upstream_version(tmp_path):
    generic = Subject("g", "acme-libc", "2.40", "pkg:generic/acme-libc@2.40", None)
    shipped = {"acme-libc": {"2.35-0ubuntu3.18"}}
    r = match_all(_con(tmp_path), [generic], os_id="ubuntu", os_version="22.04", distro_shipped=shipped)
    assert r["summary"].get("distro_inferred", 0) == 0 and r["findings"] == []


def test_k5_infer_sets_the_candidates_and_the_key(tmp_path):
    generic = Subject("g", "acme-libc", "2.35", "pkg:generic/acme-libc@2.35", None)
    n = infer_distribution([generic], {"acme-libc": {"2.35-0ubuntu3.19", "2.35-0ubuntu3.18"}}, lambda s: ECO)
    assert n == 1
    assert generic.possible_versions == CANDS and generic.distro_inferred == (ECO, "acme-libc")


def test_k5_deb_without_version_narrows_to_its_recorded_upstream():
    deb = Subject("p", "acme-libc", None, "pkg:deb/ubuntu/acme-libc", None, source_package="acme-libc",
                  recorded_versions=("2.35-0ubuntu3.19",))
    shipped = {"acme-libc": {"2.35-0ubuntu3.18", "2.35-0ubuntu3.19", "2.36-1"}}
    assert infer_distribution([deb], shipped, lambda s: ECO) == 1
    assert deb.possible_versions == CANDS


def test_shipped_index_reads_source_versions_of_the_pack_records():
    db = kf.empty()
    db["files"]["aa" * 32] = {"name": "acme-libc", "version": "2.35-0ubuntu3.18", "type": "deb",
                              "source": "acme-glibc", "source_version": "2.35-0ubuntu3.18", "arch": "armhf"}
    db["files"]["bb" * 32] = {"alternatives": [
        {"name": "acme-libc", "version": "2.35-0ubuntu3.19", "type": "deb", "source": "acme-glibc",
         "source_version": "2.35-0ubuntu3.19"}], "name": "x"}
    db["files"]["cc" * 32] = "ambiguous"
    assert kf.shipped_index(db) == {"acme-glibc": {"2.35-0ubuntu3.18", "2.35-0ubuntu3.19"}}


def test_distribution_key_survives_a_save_and_load(tmp_path):
    db = kf.empty()
    db["files"]["dd" * 32] = {"name": "acme-libc", "version": "1.0", "type": "deb"}
    db["distribution"] = {"namespace": "ubuntu", "release": "jammy", "arch": "armhf", "version": "22.04"}
    p = tmp_path / "pack.json"
    kf.save(p, db)
    assert kf.load(p)["distribution"]["version"] == "22.04"


# --- the release record of a database (coordinator review) ---------------------------------------------------------

def _pack(dist: dict | None) -> dict:
    db = kf.empty()
    if dist is not None:
        db["distribution"] = dist
    return db


ACME_REL = {"namespace": "acme", "release": "one", "version": "1.0", "arch": "amd64"}


def test_merge_takes_the_release_from_the_part_that_states_it():
    """A build-ID database with no record merged with a pool database: the pool's release is the merged one."""
    merged = kf.merge(_pack(None), _pack(dict(ACME_REL)))
    assert merged["distribution"] == ACME_REL
    assert kf.merge(_pack(dict(ACME_REL)), _pack(None))["distribution"] == ACME_REL


def test_merge_of_two_architectures_of_one_release_keeps_the_release():
    merged = kf.merge(_pack(dict(ACME_REL)), _pack({**ACME_REL, "arch": "arm64"}))
    assert merged["distribution"] == {**ACME_REL, "arch": ""}


def test_merge_of_two_releases_states_no_release_and_stays_so():
    merged = kf.merge(_pack(dict(ACME_REL)), _pack({**ACME_REL, "release": "two", "version": "2.0"}))
    assert merged["distribution"] == {"mixed": True}
    assert kf.merge(merged, _pack(dict(ACME_REL)))["distribution"] == {"mixed": True}
    assert kf.merge(_pack(dict(ACME_REL)), merged)["distribution"] == {"mixed": True}


def test_stamp_writes_the_record_and_changes_no_entry(tmp_path):
    from firmbom.knowledge import distro_pool as dp

    db = kf.empty()
    db["files"]["a" * 64] = {"name": "acme-codec", "version": "1.0-1", "type": "deb", "namespace": "ubuntu"}
    p = tmp_path / "ubuntu2204-amd64.json"
    kf.save(p, db)
    rec = dp.stamp(p, "ubuntu", "jammy", "amd64")
    assert rec == {"namespace": "ubuntu", "release": "jammy", "version": "22.04", "arch": "amd64"}
    again = kf.load(p)
    assert again["distribution"] == rec and again["files"] == db["files"]
    import pytest
    with pytest.raises(ValueError):
        dp.stamp(p, "ubuntu", "acme-release", "amd64")