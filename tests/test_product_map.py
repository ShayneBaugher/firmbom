"""V1: the reviewed product map (data/product_map.json), its lookups, the package-database gate, the feed lookup on
the vulnerability database, and the coverage of kernel and SDK modules. Every project is invented ("acme"); the
vulnerability database is a small temporary SQLite file with the same tables the scanner reads."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from types import SimpleNamespace

import pytest

from firmbom.vulns import match as vmatch
from firmbom.vulns import product_map as pm
from firmbom.vulns.match import FeedLookup, Matcher, Subject

MAP_FILE = Path(pm.MAP_FILE)

SYNTHETIC = {
    "mapped": {
        "acmewidget": {"cpe": "acme:widget", "reviewed": True, "basis": "invented: vendor page"},
        "acmeosv": {"osv": ["Acme", "acme-osv"], "reviewed": True, "basis": "invented: OSV package"},
        "acmedistro": {"distro_source": "debian:acm-dist", "reviewed": True, "basis": "invented: Debian source"},
    },
    "unmappable": {
        "acmepublic": {"reason": "invented well-known project with no identity", "reviewed": True,
                       "basis": "invented"},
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


def test_data_file_holds_only_positive_mappings_and_public_unmappable_projects():
    data = _load_raw()
    assert len(data["mapped"]) == 45
    # the unmappable section is for well-known public projects only; every other name is judged at match time
    assert sorted(data["unmappable"]) == ["backports", "fedora", "libb2", "libcbor", "libev", "materialdesignicons"]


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


def test_lookup_by_normalised_name_and_lib_prefix():
    _use(SYNTHETIC)
    assert pm.cpe_for("Acme-Widget") == "acme:widget"
    assert pm.cpe_for("libacmewidget") == "acme:widget"
    assert pm.cpe_for("acme_widget") == "acme:widget"
    assert pm.cpe_for("acmeother") is None
    assert pm.cpe_for(None) is None
    assert pm.osv_for("acmeosv") == ("Acme", "acme-osv")
    assert pm.distro_source_for("libacmedistro") == ("debian", "acm-dist")
    assert pm.unmappable_reason("ACMEPUBLIC") == "invented well-known project with no identity"
    assert pm.unmappable_reason("acmewidget") is None


def test_set_active_none_goes_back_to_the_data_file():
    _use(SYNTHETIC)
    pm.set_active(None)
    assert pm.active() == _load_raw()


def test_compose_gate_reviewed_cpe_only_for_package_database_components(monkeypatch):
    from firmbom.compose import purl_cpe as C

    _use(SYNTHETIC)
    monkeypatch.setattr(C, "_CPE_INDEX", None)
    monkeypatch.setattr(C, "_CLAIMED", set())
    monkeypatch.setattr(C, "_NO_CPE", set())
    # the signature index is not the test's concern: empty here, so only the reviewed map can name the product
    monkeypatch.setattr(C, "_cpe_index", lambda: ({}, {}, []))
    monkeypatch.setattr(C, "_cpe_map_products", lambda: {})

    class FromDb:
        name = "acmewidget"
        properties: dict = {}
        files: list = []
        evidence = (SimpleNamespace(method="package-db:opkg"),)

    class FromFile(FromDb):
        evidence = (SimpleNamespace(method="filename:builder"),)

    assert C._cpe_by_name(FromDb()) == "acme:widget"
    # a name taken from a file is not named by the reviewed map (the generated map's gate)
    assert C._cpe_by_name(FromFile()) is None


def test_distro_source_comes_before_nvd_for_a_package_database_component():
    _use(SYNTHETIC)
    m = Matcher.__new__(Matcher)
    m.ecosystems = set()
    # the CPE would match by upstream version; the image's own distribution tracker decides instead
    subj = Subject(ref="r", name="acmedistro", version="2.0", purl=None,
                   cpe="cpe:2.3:a:acme:acmedistro:2.0:*:*:*:*:*:*:*", package_db=True)
    assert m.plan(subj, "Debian:12") == ("osv", ("osv", "Debian:12", "acm-dist", "2.0"))
    assert m.plan(subj, "Ubuntu:24.04:LTS") == ("nvd", ("nvd", "acme", "acmedistro", "2.0"))
    # a file-named component is not judged by a name map
    file_named = Subject(ref="f", name="acmedistro", version="2.0", purl=None, cpe=None, package_db=False)
    assert m.plan(file_named, "Debian:12") == ("unmatched", None)


def test_reviewed_osv_package_needs_the_package_database_and_a_known_ecosystem():
    _use(SYNTHETIC)
    assert _plan("acmeosv", "2.1", {"Acme"}, package_db=True) == ("osv", ("osv", "Acme", "acme-osv", "2.1"))
    assert _plan("acmeosv", None, {"Acme"}, package_db=True) == ("unversioned", None)
    assert _plan("acmeosv", "2.1", {"Other"}, package_db=True) == ("unmatched", None)
    assert _plan("acmeosv", "2.1", {"Acme"}, package_db=False) == ("unmatched", None)
    assert _plan("acmeutil", "2.1", {"Acme"}, package_db=True) == ("unmatched", None)


def _plan(name: str, version: str | None, ecosystems: set[str], package_db: bool = False):
    m = Matcher.__new__(Matcher)  # the plan needs only the ecosystems for a name with no CPE and no purl
    m.ecosystems = ecosystems
    subj = Subject(ref=f"pkg:generic/{name}", name=name, version=version, purl=None, cpe=None, package_db=package_db)
    return m.plan(subj, None)


def test_unmappable_reason_only_for_listed_names_and_keeps_precedence():
    _use(SYNTHETIC)
    assert vmatch.not_assessed_reason(_comp("acmepublic"), "unmatched") == "unmappable"
    assert vmatch.not_assessed_reason(_comp("acmeutil"), "unmatched") == "no_vulnerability_identity"
    assert vmatch.not_assessed_reason(_comp("acmepublic", version=None), "unversioned") == "no_version"
    assert vmatch.not_assessed_reason(_comp("acmepublic"), "nvd") is None
    assert vmatch.not_assessed_reason(_comp("acmepublic", origin="proprietary"), "unmatched") == "proprietary"


def test_a_mapped_name_no_feed_covers_here_is_reviewed_no_feed():
    _use(SYNTHETIC)
    assert vmatch.not_assessed_reason(_comp("acmedistro"), "unmatched") == "reviewed_no_feed"
    assert vmatch.not_assessed_reason(_comp("acmedistro", version=None), "unversioned") == "no_version"
    assert vmatch.not_assessed_reason(_comp("acmedistro"), "osv") is None


def test_rows_carry_the_reviewed_reason_for_unmappable_components():
    _use(SYNTHETIC)
    rows = vmatch.not_assessed_rows([_comp("acmepublic"), _comp("acmeutil")],
                                    {"pkg:generic/acmepublic": "unmatched", "pkg:generic/acmeutil": "unmatched"})
    assert rows == [
        {"component": "pkg:generic/acmepublic", "name": "acmepublic", "version": "1.0", "reason": "unmappable",
         "detail": "invented well-known project with no identity"},
        {"component": "pkg:generic/acmeutil", "name": "acmeutil", "version": "1.0",
         "reason": "no_vulnerability_identity"},
    ]


def test_reason_vocabulary():
    assert "unmappable" in vmatch.NOT_ASSESSED_REASONS
    for r in ("no_feed_entry", "covered_by_kernel", "covered_by_sdk", "reviewed_no_feed", "ambiguous_name"):
        assert r in vmatch.NOT_ASSESSED_REASONS
    assert vmatch.NOT_ASSESSED_REASONS[-1] == "no_vulnerability_identity"


def test_ambiguous_name_when_products_match_and_nothing_ties_the_component(tmp_path):
    con = _feed_db(tmp_path)
    try:
        con.execute("INSERT INTO cpe VALUES ('other', 'widget', 'CVE-2001-0002', 'a', '*', '*', '', '', '', '', '')")
        con.execute("INSERT INTO cpe VALUES ('acme', 'widget', 'CVE-2001-0003', 'a', '*', '*', '', '', '', '', '')")
        con.commit()
        _use({"mapped": {}, "unmappable": {}})
        feed = FeedLookup(con)
        assert feed.candidates("widget") == [("acme", "widget"), ("other", "widget")]
        # no supplier, purl namespace or CPE vendor: nothing ties it to a candidate
        plain = _comp("widget")
        assert vmatch.not_assessed_reason(plain, "unmatched", feed) == "ambiguous_name"
        rows = vmatch.not_assessed_rows([plain], {plain["bom_ref"]: "unmatched"}, feed)
        assert rows[0]["reason"] == "ambiguous_name"
        assert rows[0]["detail"].startswith("the name matches 2 vulndb CPE product(s): acme:widget, other:widget")
        # its own supplier names one of the vendors: the tie is evidence, but still no match here
        tied = _comp("widget", supplier="Other Corp")
        assert vmatch.not_assessed_reason(tied, "unmatched", feed) == "no_vulnerability_identity"
        # a product only found as an OSV package has no CPE candidates: not ambiguous
        assert vmatch.not_assessed_reason(_comp("acm-tool"), "unmatched", feed) == "no_vulnerability_identity"
    finally:
        con.close()


def test_ambiguous_detail_lists_at_most_five_candidates(tmp_path):
    con = _feed_db(tmp_path)
    try:
        for i in range(7):
            con.execute("INSERT INTO cpe VALUES (?, 'widget', 'CVE-2002-000' || ?, 'a', '*', '*', '', '', '', '', '')",
                        (f"vendor{i}", i))
        con.commit()
        _use({"mapped": {}, "unmappable": {}})
        feed = FeedLookup(con)
        comp = _comp("widget")
        row = vmatch.not_assessed_rows([comp], {comp["bom_ref"]: "unmatched"}, feed)[0]
        assert row["reason"] == "ambiguous_name"
        assert "(+3 more)" in row["detail"]
        assert row["detail"].count(":widget") == 5
    finally:
        con.close()


# ---- the feed lookup on a small vulnerability database --------------------------------------------------------

def _feed_db(tmp_path: Path) -> sqlite3.Connection:
    con = sqlite3.connect(tmp_path / "vulndb.sqlite")
    con.executescript("""
        CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE cpe(vendor TEXT, product TEXT, cve TEXT, part TEXT, version TEXT, upd TEXT,
                         vsi TEXT, vse TEXT, vei TEXT, vee TEXT, target_sw TEXT);
        CREATE INDEX cpe_pv ON cpe(product, vendor);
        CREATE TABLE osv(ecosystem TEXT, name TEXT, id TEXT, ranges TEXT, versions TEXT);
        CREATE INDEX osv_en ON osv(ecosystem, name);
        INSERT INTO meta VALUES ('nvd:nvd-CVE-all.json.xz', '2026-12-10T01:00:15+00:00');
        INSERT INTO cpe VALUES ('acme', 'widget', 'CVE-2000-0001', 'a', '*', '*', '', '', '', '', '');
        INSERT INTO osv VALUES ('Debian:12', 'acm-tool', 'DSA-1', '[]', '[]');
    """)
    return con


def test_feed_lookup_finds_names_by_product_aliases_and_osv_package(tmp_path):
    con = _feed_db(tmp_path)
    try:
        feed = FeedLookup(con)
        assert feed.found("widget")
        assert feed.found("libwidget")  # the "lib" alias
        assert feed.found("acm-tool")  # an OSV package of a distribution
        assert not feed.found("kmodsomething")
        assert "no CPE product, OSV package or distribution source package" in feed.describe("kmodsomething")
        assert "2026-12-10" in feed.describe("kmodsomething")
        assert "kmodsomething" in feed.describe("kmodsomething")
    finally:
        con.close()


def test_no_feed_entry_is_the_reason_when_the_database_has_no_entry(tmp_path):
    con = _feed_db(tmp_path)
    try:
        _use({"mapped": {}, "unmappable": {}})
        feed = FeedLookup(con)
        rows = vmatch.not_assessed_rows([_comp("kmodsomething"), _comp("widget")],
                                        {"pkg:generic/kmodsomething": "unmatched",
                                         "pkg:generic/widget": "unmatched"}, feed)
        # the product acme:widget matches the name "widget" and nothing ties the component to it: ambiguous
        assert [(r["name"], r["reason"]) for r in rows] == [("kmodsomething", "no_feed_entry"),
                                                           ("widget", "ambiguous_name")]
        assert "searched the vulnerability database" in rows[0]["detail"]
        # without the feed the same name is not claimed to be missing from the database
        assert vmatch.not_assessed_reason(_comp("kmodsomething"), "unmatched") == "no_vulnerability_identity"
    finally:
        con.close()


# ---- kernel and SDK modules -----------------------------------------------------------------------------------

def _kernel(assessed: bool):
    k = _comp("linux_kernel", "5.10.1", cpe="cpe:2.3:o:linux:linux_kernel:5.10.1:*:*:*:*:*:*:*", type="operating-system")
    return k, ("nvd" if assessed else None)


def test_kernel_module_is_covered_only_when_the_kernel_component_is_assessed():
    _use({"mapped": {}, "unmappable": {}})
    k, kh = _kernel(True)
    mod = _comp("acmemod", None, properties={"firmbom:tier": "confirmed", "firmbom:kernel_module": "acmemod"})
    plans = {k["bom_ref"]: kh, mod["bom_ref"]: "unmatched"}
    rows = vmatch.not_assessed_rows([k, mod], plans)
    assert [(r["name"], r["reason"]) for r in rows] == [("acmemod", "covered_by_kernel")]
    k2, kh2 = _kernel(False)
    rows = vmatch.not_assessed_rows([k2, mod], {k2["bom_ref"]: kh2, mod["bom_ref"]: "unmatched"})
    assert [r["reason"] for r in rows if r["name"] == "acmemod"] == ["no_vulnerability_identity"]


def test_sdk_module_is_covered_only_when_the_sdk_component_is_assessed():
    _use({"mapped": {}, "unmappable": {}})
    sdk = _comp("esp-idf", "5.4.5", type="framework", cpe="espressif:esp-idf")
    mod = _comp("esp_wifi", "5.4.5", properties={"firmbom:tier": "confirmed",
                                                  "firmbom:host_release": "5.4.5 (ESP-IDF release of the host)"})
    rows = vmatch.not_assessed_rows([sdk, mod], {sdk["bom_ref"]: "nvd", mod["bom_ref"]: "unmatched"})
    assert [(r["name"], r["reason"]) for r in rows] == [("esp_wifi", "covered_by_sdk")]
    rows = vmatch.not_assessed_rows([sdk, mod], {sdk["bom_ref"]: None, mod["bom_ref"]: "unmatched"})
    assert [r["name"] for r in rows] == ["esp-idf", "esp_wifi"]
    assert [r["reason"] for r in rows if r["name"] == "esp_wifi"] == ["no_vulnerability_identity"]
