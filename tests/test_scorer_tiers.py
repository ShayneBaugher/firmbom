"""The lead policy of the scorers (bench/scorers/_tiers.py) and the CycloneDX output of a lead. Invented Acme names."""

from __future__ import annotations

import json

import pytest

from bench import scorecard
from bench.scorers import _tiers
from firmbom.model import Component, Evidence, ORIGIN_OSS
from firmbom.output.cyclonedx import component_json


def _comp(name: str, tier: str | None):
    props = {} if tier is None else {"firmbom:tier": tier}
    return {"bom_ref": f"pkg:generic/{name}", "name": name, "version": "1.0", "properties": props}


@pytest.fixture(autouse=True)
def _mode_off():
    _tiers.MODE["leads"] = False
    yield
    _tiers.MODE["leads"] = False


def test_tier_is_read_from_dict_and_cyclonedx_list_forms():
    assert _tiers.is_lead(_comp("acme-bridge", "lead"))
    assert not _tiers.is_lead(_comp("acme-codec", "confirmed"))
    cdx = {"name": "acme-bridge", "properties": [{"name": "firmbom:origin", "value": "unknown"},
                                                  {"name": "firmbom:tier", "value": "lead"}]}
    assert _tiers.is_lead(cdx)
    assert _tiers.tier_of({"properties": [{"name": "x", "value": "y"}]}) is None


def test_scan_from_before_tiers_has_no_leads_and_is_unchanged(tmp_path):
    """A scan made before tiers existed carries no firmbom:tier: nothing is a lead, so its results do not change."""
    old = {"components": [_comp("acme-codec", None), _comp("acme-net", None)]}
    p = tmp_path / "scan.json"
    p.write_text(json.dumps(old), encoding="utf-8")
    assert _tiers.load_scan(p) == old
    assert _tiers.lead_counts(tmp_path) == {}  # the scan sits at the top: no item directory holds a scan


def test_headline_leaves_leads_out_and_with_leads_keeps_them(tmp_path):
    doc = {"components": [_comp("acme-codec", "confirmed"), _comp("acme-bridge", "lead")]}
    p = tmp_path / "scan.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    assert [c["name"] for c in _tiers.load_scan(p)["components"]] == ["acme-codec"]
    _tiers.MODE["leads"] = True
    assert [c["name"] for c in _tiers.load_scan(p)["components"]] == ["acme-codec", "acme-bridge"]


def test_lead_counts_per_item(tmp_path):
    for item, tiers_ in (("acme-os-1", ["lead", "lead", "likely"]), ("acme-os-2", ["confirmed"])):
        d = tmp_path / item
        d.mkdir()
        (d / "scan.json").write_text(json.dumps({"components": [_comp("x", t) for t in tiers_]}), encoding="utf-8")
    assert _tiers.lead_counts(tmp_path) == {"acme-os-1": 2, "acme-os-2": 0}


def test_two_pass_writes_headline_with_leads_and_missed(tmp_path, monkeypatch):
    """A scorer that finds a unit only when leads count: the headline misses it and the result says so."""
    monkeypatch.setattr(scorecard, "results_dir", lambda split, commit: tmp_path / "results" / split / commit)
    runs = tmp_path / "runs"
    (runs / "acme-os-1").mkdir(parents=True)
    (runs / "acme-os-1" / "scan.json").write_text(json.dumps(
        {"components": [_comp("acme-codec", "confirmed"), _comp("acme-bridge", "lead")]}), encoding="utf-8")

    def fake_score(split, commit):
        comps = [c["name"] for c in _tiers.load_scan(runs / "acme-os-1" / "scan.json")["components"]]
        found = sorted(f"acme-os-1|{n}" for n in comps if n in ("acme-codec", "acme-bridge"))
        wrong = sum(1 for n in comps if n == "acme-bridge")
        metrics = {"Z.recall": len(found) / 2, "Z.wrong_rate": wrong / max(1, len(comps))}
        scorecard.save_result(split, commit, "Z", metrics, {"found_units": found, "components": len(comps)})
        return metrics

    m = _tiers.two_pass("Z", "tuning", "acme1234-w2", fake_score, runs, units_key="found_units")
    saved = json.loads((tmp_path / "results" / "tuning" / "acme1234-w2" / "Z.json").read_text(encoding="utf-8"))
    assert m == saved["metrics"] == {"Z.recall": 0.5, "Z.wrong_rate": 0.0}
    detail = saved["detail"]
    assert detail["components"] == 1  # the headline pass saw the default components only
    assert detail["with_leads"]["metrics"] == {"Z.recall": 1.0, "Z.wrong_rate": 0.5}
    assert detail["leads_per_item"] == {"acme-os-1": 1} and detail["leads_total"] == 1
    assert detail["missed_by_leads"] == ["acme-os-1|acme-bridge"]
    assert _tiers.MODE["leads"] is False


def test_cyclonedx_keeps_a_lead_with_its_tier_property():
    lead = Component(bom_ref="pkg:generic/acme-bridge", name="acme-bridge", version=None, type="application",
                     origin=ORIGIN_OSS, evidence=[Evidence("unattributed", "grouped", confidence=0.04)],
                     confidence=0.04, properties={"firmbom:tier": "lead"})
    js = component_json(lead)
    assert {"name": "firmbom:tier", "value": "lead"} in js["properties"]
    assert js["name"] == "acme-bridge"
