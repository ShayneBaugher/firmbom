"""V3: the scan's ``not_assessed`` list. Every component is either assessed (its match plan reached a database
lookup) or listed once with one reason code. Every project is invented ("acme"); the database is stubbed."""

from __future__ import annotations

import random
import types

from firmbom import scan as scan_mod
from firmbom.model import Component, Evidence, ORIGIN_OSS
from firmbom.output import cyclonedx
from firmbom.vulns import db as vdb
from firmbom.vulns import match as vmatch


def _comp(name: str, version: str | None = "1.0", *, tier: str = "confirmed", origin: str = ORIGIN_OSS,
          type_: str = "library", **props) -> Component:
    return Component(bom_ref=f"pkg:generic/{name}", name=name, version=version, type=type_, origin=origin,
                     files=[f"fw/usr/lib/{name}.so"], evidence=[Evidence("signature:acme", "test", confidence=0.9)],
                     confidence=0.9, properties={"firmbom:tier": tier, **props})


def test_reason_precedence_and_assessed_components():
    lead = _comp("bridge", tier="lead")
    crypto = _comp("acmecrypt", type_="cryptographic-asset")
    grouping = _comp("acmegroup", version=None, **{"firmbom:origin_basis": "unattributed-binaries"})
    unversioned = _comp("libacme", version=None)
    closed = _comp("acmekit", origin="proprietary")
    plain = _comp("acmeutil")
    matched = _comp("acmecodec")
    # a lead that is also unversioned still reads as a lead: the lead rule comes first
    lead_unversioned = _comp("acmelead", version=None, tier="lead")
    assert vmatch.not_assessed_reason(lead, None) == "lead"
    assert vmatch.not_assessed_reason(lead_unversioned, None) == "lead"
    assert vmatch.not_assessed_reason(crypto, None) == "cryptographic_asset"
    assert vmatch.not_assessed_reason(grouping, "unmatched") == "unattributed"
    assert vmatch.not_assessed_reason(unversioned, "unversioned") == "no_version"
    assert vmatch.not_assessed_reason(closed, "unmatched") == "proprietary"
    assert vmatch.not_assessed_reason(plain, "unmatched") == "no_vulnerability_identity"
    for how in ("osv", "osv_candidates", "nvd", "candidates"):
        assert vmatch.not_assessed_reason(matched, how) is None


def test_rows_sorted_by_name_then_ref_and_one_row_per_unassessed():
    comps = [_comp("libacme", version=None), _comp("acmeutil"), _comp("acmecodec"), _comp("bridge", tier="lead"),
             _comp("acmekit", origin="proprietary")]
    plans = {"pkg:generic/libacme": "unversioned", "pkg:generic/acmeutil": "unmatched",
             "pkg:generic/acmecodec": "nvd", "pkg:generic/acmekit": "unmatched"}
    rows = vmatch.not_assessed_rows(comps, plans)
    assert [(r["name"], r["reason"]) for r in rows] == [
        ("acmekit", "proprietary"), ("acmeutil", "no_vulnerability_identity"), ("bridge", "lead"),
        ("libacme", "no_version")]
    assert rows[0] == {"component": "pkg:generic/acmekit", "name": "acmekit", "version": "1.0",
                       "reason": "proprietary"}
    # the same components in any order give the same rows
    shuffled = list(comps)
    random.Random(7).shuffle(shuffled)
    assert vmatch.not_assessed_rows(shuffled, plans) == rows


def test_match_vulnerabilities_lists_components_the_match_left_out(monkeypatch, tmp_path):
    seen = {}

    def fake_match_all(con, subjects, plans=None, **kw):
        for s in subjects:
            plans[s.ref] = "unversioned" if not s.version else ("nvd" if s.name == "acmecodec" else "unmatched")
        seen["refs"] = sorted(s.ref for s in subjects)
        return {"findings": [], "summary": {"unversioned": 1, "matched_osv": 0, "matched_nvd": 1}, "remediation": [],
                "needs_version": []}

    monkeypatch.setattr(vdb, "open_db", lambda path: types.SimpleNamespace(close=lambda: None))
    monkeypatch.setattr(vdb, "meta", lambda con: {})
    monkeypatch.setattr(vmatch, "match_all", fake_match_all)

    class _Feed:  # the database is a stub here: every name counts as having an entry (no no_feed_entry claim)
        def __init__(self, con):
            pass

        def found(self, name):
            return True

        def describe(self, name):
            return ""

        def candidates(self, name):
            return []

    monkeypatch.setattr(vmatch, "FeedLookup", _Feed)
    comps = [_comp("acmecodec"), _comp("bridge", tier="lead"), _comp("libacme", version=None),
             _comp("acmekit", origin="proprietary"), _comp("acmeutil"), _comp("acmecrypt", type_="cryptographic-asset")]
    res = types.SimpleNamespace(
        components=comps, info={"platforms": "linux"}, kernel_configs=[], applicability_facts={},
        dependencies={}, root=types.SimpleNamespace(properties={}), vulnerabilities=None)
    out = scan_mod.match_vulnerabilities(res, tmp_path / "db.sqlite")
    assert "pkg:generic/bridge" not in seen["refs"] and "pkg:generic/acmecodec" in seen["refs"]
    assert [(r["name"], r["reason"]) for r in out["not_assessed"]] == [
        ("acmecrypt", "cryptographic_asset"), ("acmekit", "proprietary"), ("acmeutil", "no_vulnerability_identity"),
        ("bridge", "lead"), ("libacme", "no_version")]
    assert out["summary"]["not_assessed"] == {"lead": 1, "cryptographic_asset": 1, "no_version": 1,
                                              "proprietary": 1, "no_vulnerability_identity": 1}
    # every component of the scan is in exactly one place
    listed = {r["component"] for r in out["not_assessed"]}
    assert listed | {"pkg:generic/acmecodec"} == {c.bom_ref for c in comps}


def test_cyclonedx_carries_the_reason_only_when_given():
    c = _comp("acmeutil")
    with_reason = cyclonedx.component_json(c, not_assessed="no_vulnerability_identity")
    assert {"name": "firmbom:vuln:not_assessed", "value": "no_vulnerability_identity"} in with_reason["properties"]
    assert not any(p["name"] == "firmbom:vuln:not_assessed" for p in cyclonedx.component_json(c)["properties"])


def test_remediation_rows_have_no_not_assessed_fields():
    # the matcher's remediation rows are unchanged apart from the two new fields
    r = vmatch.remediation([vmatch.Finding(id="CVE-1", component="k", name="acmed", version="1.0", source="nvd",
                                           fixed="1.1")])
    assert r[0]["upgrade_to"] == "1.1" and "not_assessed" not in r[0]
