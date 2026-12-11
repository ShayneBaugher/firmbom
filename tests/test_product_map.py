"""V1: the reviewed product map (data/product_map.json) and its use: the lookup, the unmappable reason, the OSV
match plan and the CPE in compose. Every project is invented ("acme"); no database is opened."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from firmbom.vulns import match as vmatch
from firmbom.vulns import product_map as pm
from firmbom.vulns.match import Matcher, Subject

MAP_FILE = Path(pm.MAP_FILE)

SYNTHETIC = {
    "mapped": {
        "acmewidget": {"cpe": "acme:widget", "osv": None, "distro_source": None, "reviewed": True,
                       "basis": "invented: vendor page"},
        "acmeosv": {"cpe": None, "osv": ["Acme", "acme-osv"], "distro_source": None, "reviewed": True,
                    "basis": "invented: OSV package"},
    },
    "unmappable": {
        "acmeblob": {"reason": "vendor firmware blob, no public identity", "reviewed": True,
                     "basis": "invented: no CVE under any name"},
    },
}


@pytest.fixture(autouse=True)
def _reset_map():
    yield
    pm.set_active(None)


def _use(data):
    pm.set_active(data)


def _comp(name: str, version: str | None = "1.0", **kw) -> dict:
    return {"bom_ref": f"pkg:generic/{name}", "name": name, "version": version, "type": "library",
            "origin": "open-source", "properties": {"firmbom:tier": "confirmed"}, **kw}


def _load_raw() -> dict:
    """The data file as JSON, with any duplicated key refused (json.load would keep the last one silently)."""
    def pairs(items):
        keys = [k for k, _ in items]
        dup = {k for k in keys if keys.count(k) > 1}
        assert not dup, f"duplicate keys {sorted(dup)}"
        return dict(items)
    return json.loads(MAP_FILE.read_text(encoding="utf-8"), object_pairs_hook=pairs)


def test_data_file_is_well_formed_and_every_entry_reviewed():
    data = _load_raw()
    assert pm.validate(data) == []
    for section in ("mapped", "unmappable"):
        for key, entry in data[section].items():
            assert not key.startswith("_")
            assert entry["reviewed"] is True and entry["basis"].strip()


def test_data_file_keys_are_unique_after_normalisation():
    data = _load_raw()
    keys = [k for s in ("mapped", "unmappable") for k in data[s]]
    assert len(keys) == len({pm.norm(k) for k in keys})


def test_validate_reports_each_kind_of_problem():
    bad = {"mapped": {"Acme Widget": {"cpe": "acme:widget", "reviewed": True, "basis": "x"},
                      "acmeone": {"cpe": None, "osv": None, "reviewed": False, "basis": ""},
                      "acmetwo": {"cpe": "Acme:Widget:1", "osv": None, "reviewed": True, "basis": "x"},
                      "acmethree": {"cpe": None, "osv": ["Acme"], "reviewed": True, "basis": "x"},
                      "acmewidget": {"cpe": "acme:widget", "osv": None, "reviewed": True, "basis": "x"}},
           "unmappable": {"acmeblob": {"reason": "", "reviewed": True, "basis": "x"},
                          "acmewidget": {"reason": "r", "reviewed": True, "basis": "x"}}}
    text = "\n".join(pm.validate(bad))
    assert "not normalised" in text
    assert "not reviewed" in text
    assert "no basis" in text
    assert "neither cpe, osv nor distro_source" in text
    assert "cpe 'Acme:Widget:1'" in text
    assert "osv ['Acme']" in text
    assert "no reason" in text
    assert "both mapped and unmappable" in text


def test_distro_source_lookup_and_the_plan_judges_by_the_images_distribution():
    data = {"mapped": {"acmedistro": {"distro_source": "debian:acm-dist", "reviewed": True, "basis": "x"}},
            "unmappable": {}}
    _use(data)
    assert pm.distro_source_for("libacmedistro") == ("debian", "acm-dist")
    m = Matcher.__new__(Matcher)
    m.ecosystems = set()
    subj = Subject(ref="r", name="acmedistro", version="2.0", purl=None, cpe=None)
    assert m.plan(subj, "Debian:12") == ("osv", ("osv", "Debian:12", "acm-dist", "2.0"))
    # an image of another distribution does not judge it by Debian's tracker
    assert m.plan(subj, "Ubuntu:24.04:LTS") == ("unmatched", None)
    assert m.plan(subj, None) == ("unmatched", None)


def test_lookup_by_normalised_name_and_lib_prefix():
    _use(SYNTHETIC)
    assert pm.cpe_for("Acme-Widget") == "acme:widget"
    assert pm.cpe_for("libacmewidget") == "acme:widget"
    assert pm.cpe_for("acme_widget") == "acme:widget"
    assert pm.cpe_for("acmeother") is None
    assert pm.cpe_for(None) is None
    assert pm.osv_for("acmeosv") == ("Acme", "acme-osv")
    assert pm.osv_for("acmewidget") is None
    assert pm.unmappable_reason("ACMEBLOB") == "vendor firmware blob, no public identity"
    assert pm.unmappable_reason("acmewidget") is None


def test_set_active_none_goes_back_to_the_data_file():
    _use(SYNTHETIC)
    pm.set_active(None)
    assert pm.active() == _load_raw()


def test_reason_unmappable_only_for_listed_names_and_keeps_precedence():
    _use(SYNTHETIC)
    assert vmatch.not_assessed_reason(_comp("acmeblob"), "unmatched") == "unmappable"
    assert vmatch.not_assessed_reason(_comp("acmeutil"), "unmatched") == "no_vulnerability_identity"
    # a versionless listed component is still no_version (the version is the first gap), and an assessed one is
    # assessed whatever the map says
    assert vmatch.not_assessed_reason(_comp("acmeblob", version=None), "unversioned") == "no_version"
    assert vmatch.not_assessed_reason(_comp("acmeblob"), "nvd") is None
    assert vmatch.not_assessed_reason(_comp("acmeblob", origin="proprietary"), "unmatched") == "proprietary"


def test_a_mapped_name_no_feed_covers_here_is_reviewed_no_feed_not_unreviewed():
    _use({"mapped": {"acmedistro": {"distro_source": "debian:acm-dist", "reviewed": True, "basis": "x"}},
          "unmappable": {}})
    # an OpenWrt-style image: the component has a reviewed identity but no database in this distribution covers it
    assert vmatch.not_assessed_reason(_comp("acmedistro"), "unmatched") == "reviewed_no_feed"
    assert vmatch.not_assessed_reason(_comp("acmedistro", version=None), "unversioned") == "no_version"
    assert vmatch.not_assessed_reason(_comp("acmedistro"), "osv") is None


def test_rows_carry_the_reviewed_reason_for_unmappable_components():
    _use(SYNTHETIC)
    rows = vmatch.not_assessed_rows([_comp("acmeblob"), _comp("acmeutil")],
                                    {"pkg:generic/acmeblob": "unmatched", "pkg:generic/acmeutil": "unmatched"})
    assert rows == [
        {"component": "pkg:generic/acmeblob", "name": "acmeblob", "version": "1.0", "reason": "unmappable",
         "detail": "vendor firmware blob, no public identity"},
        {"component": "pkg:generic/acmeutil", "name": "acmeutil", "version": "1.0",
         "reason": "no_vulnerability_identity"},
    ]


def test_unmappable_is_a_known_reason_and_no_vulnerability_identity_is_last_of_the_gaps():
    assert "unmappable" in vmatch.NOT_ASSESSED_REASONS
    assert vmatch.NOT_ASSESSED_REASONS[-1] == "no_vulnerability_identity"


def _plan(name: str, version: str | None, ecosystems: set[str]):
    m = Matcher.__new__(Matcher)  # the plan needs only the ecosystems for a name with no CPE and no purl
    m.ecosystems = ecosystems
    subj = Subject(ref=f"pkg:generic/{name}", name=name, version=version, purl=None, cpe=None)
    return m.plan(subj, None)


def test_plan_uses_the_reviewed_osv_package_when_the_ecosystem_is_known():
    _use(SYNTHETIC)
    assert _plan("acmeosv", "2.1", {"Acme"}) == ("osv", ("osv", "Acme", "acme-osv", "2.1"))
    assert _plan("acmeosv", None, {"Acme"}) == ("unversioned", None)
    # an ecosystem the database does not hold: the component stays unmatched
    assert _plan("acmeosv", "2.1", {"Other"}) == ("unmatched", None)
    assert _plan("acmeutil", "2.1", {"Acme"}) == ("unmatched", None)


def test_compose_takes_the_reviewed_cpe_before_the_generated_map(monkeypatch):
    from firmbom.compose import compose as C

    _use(SYNTHETIC)
    monkeypatch.setattr(C, "_CPE_INDEX", None)
    monkeypatch.setattr(C, "_CLAIMED", set())
    monkeypatch.setattr(C, "_NO_CPE", set())
    # the signature index is not the test's concern: empty here, so only the reviewed map can name the product
    monkeypatch.setattr(C, "_cpe_index", lambda: ({}, {}, []))

    class FakeComp:
        name = "acmewidget"
        properties: dict = {}
        files: list = []
        evidence: tuple = ()

    assert C._cpe_by_name(FakeComp()) == "acme:widget"
    pm.set_active({"mapped": {}, "unmappable": {}})
    assert C._cpe_by_name(FakeComp()) is None


def test_active_map_changes_nothing_when_empty():
    _use({"mapped": {}, "unmappable": {}})
    assert pm.cpe_for("acmewidget") is None
    assert vmatch.not_assessed_reason(_comp("acmeblob"), "unmatched") == "no_vulnerability_identity"
    assert _plan("acmeosv", "2.1", {"Acme"}) == ("unmatched", None)
