"""CVE List V5 (V3): the CNA's and CISA's affected ranges, ingested and matched. All vendors and products are invented."""

import json
import lzma
import sqlite3
import zipfile
from contextlib import closing
from pathlib import Path

import firmbom.vulns.dbbuild as db_mod
from firmbom.vulns.db import build, extend, open_db
from firmbom.vulns.match import Subject, _cve5_row_verdict
from firmbom.applic import match_all

CNA = "acme-cna"


def _record(cid: str, *, state: str = "PUBLISHED", cna_affected=None, adp_affected=None, adp_metrics=None,
            cwes=()) -> dict:
    cont = {"cna": {"providerMetadata": {"shortName": CNA},
                    "descriptions": [{"lang": "en", "value": f"{cid} is a synthetic record."}],
                    "affected": cna_affected or [],
                    "problemTypes": [{"descriptions": [{"type": "CWE", "cweId": c, "lang": "en"} for c in cwes]}]}}
    if adp_affected is not None:
        cont["adp"] = [{"providerMetadata": {"shortName": "CISA-ADP"}, "affected": adp_affected,
                        "metrics": adp_metrics or []}]
    return {"dataType": "CVE_RECORD", "dataVersion": "5.1",
            "cveMetadata": {"cveId": cid, "state": state, "assignerShortName": CNA,
                            "datePublished": "2099-02-01T00:00:00.000Z", "dateUpdated": "2099-02-02T00:00:00.000Z"},
            "containers": cont}


def _bundle(tmp_path: Path, records: dict[str, object]) -> Path:
    """A release-shaped bundle: the per-CVE archive nested as cves.zip, as CVE List V5 publishes it."""
    inner = tmp_path / "cves.zip"
    with zipfile.ZipFile(inner, "w") as z:
        for name, rec in records.items():
            z.writestr(name, json.dumps(rec) if not isinstance(rec, str) else rec)
    outer = tmp_path / "2099-02-03_all_CVEs_at_midnight.zip.zip"
    with zipfile.ZipFile(outer, "w") as z:
        z.write(inner, "cves.zip")
    return outer


def _nvd(tmp_path: Path) -> Path:
    items = [
        # the NVD configures the widget (1.0 up to 1.4, excluding 1.4): its verdict stands
        {"id": "CVE-2099-0101", "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": "Widget."}],
         "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
             {"vulnerable": True, "criteria": "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*",
              "versionStartIncluding": "1.0", "versionEndExcluding": "1.4"}]}]}]},
        # an NVD record with no configuration yet (awaiting analysis)
        {"id": "CVE-2099-0102", "vulnStatus": "Awaiting Analysis", "descriptions": [{"lang": "en", "value": "Gizmo."}],
         "configurations": []},
    ]
    path = tmp_path / "nvd.json.xz"
    with lzma.open(path, "wt", encoding="utf-8") as f:
        json.dump({"timestamp": "2099-02-03T00:00:00", "cve_items": items}, f)
    return path


def _records() -> dict[str, object]:
    widget_cpe = ["cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"]
    return {
        # NVD-configured: the CNA's range is 1.0 up to 1.5, against the NVD's 1.4 (recorded, verdict unchanged)
        "cves/2099/0xxx/CVE-2099-0101.json": _record("CVE-2099-0101", cna_affected=[{
            "vendor": "Acme", "product": "Widget", "cpes": widget_cpe, "defaultStatus": "unknown",
            "versions": [{"version": "1.0", "lessThan": "1.5", "status": "affected", "versionType": "semver"}]}]),
        # not in the NVD's configuration: free text, mapped to a CPE by the reviewed map (monkeypatched in the test)
        "cves/2099/0xxx/CVE-2099-0102.json": _record("CVE-2099-0102", cna_affected=[{
            "vendor": "Acme Corp", "product": "Gizmo", "defaultStatus": "unknown",
            "versions": [{"version": "2.0", "lessThan": "2.2", "status": "affected", "versionType": "semver"}]}]),
        # not in the NVD at all: the CISA ADP entry carries the CPE and the CVSS
        "cves/2099/0xxx/CVE-2099-0103.json": _record(
            "CVE-2099-0103", adp_affected=[{
                "vendor": "Acme", "product": "Sprocket", "cpes": ["cpe:2.3:a:acme:sprocket:*:*:*:*:*:*:*:*"],
                "defaultStatus": "unaffected",
                "versions": [{"version": "0", "lessThan": "3.1", "status": "affected", "versionType": "custom"}]}],
            adp_metrics=[{"cvssV3_1": {"baseScore": 7.5, "baseSeverity": "HIGH",
                                       "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}}],
            cwes=["CWE-79"]),
        # a git commit id is never ordered: no claim
        "cves/2099/0xxx/CVE-2099-0104.json": _record("CVE-2099-0104", cna_affected=[{
            "vendor": "Acme", "product": "Gear", "cpes": ["cpe:2.3:a:acme:gear:*:*:*:*:*:*:*:*"],
            "defaultStatus": "unknown", "versions": [{"version": "9f1c2a7", "status": "affected", "versionType": "git"}]}]),
        # rejected: never ingested
        "cves/2099/0xxx/CVE-2099-0105.json": _record("CVE-2099-0105", state="REJECTED", cna_affected=[{
            "vendor": "Acme", "product": "Widget", "cpes": widget_cpe, "defaultStatus": "affected", "versions": []}]),
        # free text with no reviewed mapping: stored, not matched
        "cves/2099/0xxx/CVE-2099-0106.json": _record("CVE-2099-0106", cna_affected=[{
            "vendor": "Unmapped Co", "product": "Thing", "defaultStatus": "unknown",
            "versions": [{"version": "1.0", "status": "affected"}]}]),
        # the bundle's own change log is not a CVE record
        "cves/deltaLog.json": "[]",
    }


def _components():
    def sub(ref, name, version, cpe):
        return Subject(ref, name, version, f"pkg:generic/{name}@{version}", cpe)
    return [
        sub("a", "widget", "1.3", "cpe:2.3:a:acme:widget:1.3:*:*:*:*:*:*:*"),
        sub("b", "widget", "1.4.5", "cpe:2.3:a:acme:widget:1.4.5:*:*:*:*:*:*:*"),
        sub("c", "gizmo", "2.1", "cpe:2.3:a:acme:gizmo:2.1:*:*:*:*:*:*:*"),
        sub("d", "gizmo", "2.3", "cpe:2.3:a:acme:gizmo:2.3:*:*:*:*:*:*:*"),
        sub("e", "sprocket", "3.0", "cpe:2.3:a:acme:sprocket:3.0:*:*:*:*:*:*:*"),
        sub("f", "sprocket", "3.5", "cpe:2.3:a:acme:sprocket:3.5:*:*:*:*:*:*:*"),
        sub("g", "gear", "1.0", "cpe:2.3:a:acme:gear:1.0:*:*:*:*:*:*:*"),
        sub("h", "thing", "1.0", "cpe:2.3:a:unmapped:thing:1.0:*:*:*:*:*:*:*"),
    ]


def _workdir(tmp_path: Path, name: str) -> Path:
    d = tmp_path / name
    d.mkdir()
    return d


def _build(workdir: Path, name: str, monkeypatch) -> Path:
    monkeypatch.setattr(db_mod, "_cve5_product_map", lambda: {"acme corp|gizmo": "acme:gizmo"})
    db = workdir / name
    build(db, nvd=[_nvd(workdir)], cve5=_bundle(workdir, _records()))
    return db


def test_ingest_keeps_cna_and_adp_entries(tmp_path: Path, monkeypatch):
    db = _build(_workdir(tmp_path, "ingest"), "v.sqlite", monkeypatch)
    con = sqlite3.connect(db)
    # 4 published CVE records (the rejected one and the change log are not records)
    assert con.execute("SELECT COUNT(*) FROM cve5").fetchone()[0] == 5
    rows = {r[0]: r for r in con.execute("SELECT cve, source, org, cpe_vendor, cpe_product, via FROM cve5_affected")}
    assert rows["CVE-2099-0101"][1:] == ("CNA", CNA, "acme", "widget", "cpe")
    assert rows["CVE-2099-0102"][1:] == ("CNA", CNA, "acme", "gizmo", "map")
    assert rows["CVE-2099-0103"][1:] == ("CISA ADP", "CISA-ADP", "acme", "sprocket", "cpe")
    assert rows["CVE-2099-0106"][3:] == (None, None, None)  # unmapped: kept with no CPE
    assert con.execute("SELECT cvss_score, cvss_severity, cvss_source, cwes FROM cve5 WHERE cve='CVE-2099-0103'"
                       ).fetchone() == (7.5, "high", "CISA ADP", "CWE-79")
    assert con.execute("SELECT value FROM meta WHERE key='cve5:skipped'").fetchone()[0] == "0"
    prov = json.loads(con.execute("SELECT value FROM meta WHERE key='source:2099-02-03_all_CVEs_at_midnight.zip.zip'"
                                  ).fetchone()[0])
    assert len(prov["sha256"]) == 64 and prov["rows"] == 5
    con.close()
    open_db(db).close()  # the schema check still accepts the file


def test_matching_cna_adp_disagreement_and_abstain(tmp_path: Path, monkeypatch):
    db = _build(_workdir(tmp_path, "match"), "v.sqlite", monkeypatch)
    con = open_db(db)
    r = match_all(con, _components())
    got = {(f["component"], f["id"], f["source"]) for f in r["findings"]}
    assert got == {("a", "CVE-2099-0101", "nvd"), ("c", "CVE-2099-0102", "cve5"), ("e", "CVE-2099-0103", "cve5")}, got
    by = {(f["component"], f["id"]): f for f in r["findings"]}
    # The NVD's range ends at 1.4, which is still affected by the CNA's range.
    nvd = by[("a", "CVE-2099-0101")]
    assert "< 1.4" in nvd["basis"]
    assert nvd["fixed_in"] == nvd["range_end"] == "1.5" and nvd["fix_basis"] == "range_end"
    assert nvd["range_disagreements"] == [{"source": "CNA acme-cna", "range": "cpe:2.3:*:acme:widget >= 1.0, < 1.5",
                                           "affected": True, "range_end": "1.5"}]
    assert next(row for row in r["remediation"] if row["component"] == "a")["clears"] == 0
    # the NVD says 1.4.5 is past its range (up to 1.4): no finding, and the CNA's claim (below 1.5) is counted
    assert ("b", "CVE-2099-0101") not in by
    assert r["summary"]["cve5_disagreements_unreported"] == 1
    # a CNA range from a reviewed map: the basis names the CNA; fixed where its lessThan says
    gizmo = by[("c", "CVE-2099-0102")]
    assert gizmo["basis"] == "CNA acme-cna affected range: cpe:2.3:*:acme:gizmo >= 2.0, < 2.2"
    assert gizmo["fixed_in"] == gizmo["range_end"] == "2.2" and gizmo["fix_basis"] == "range_end"
    assert ("d", "CVE-2099-0102") not in by
    # a CISA ADP CPE entry: its basis names CISA, its CVSS comes from CISA where NVD has no record
    spr = by[("e", "CVE-2099-0103")]
    assert spr["basis"] == "CISA ADP affected range: cpe:2.3:*:acme:sprocket >= 0, < 3.1"
    assert spr["fixed_in"] == "3.1" and spr["severity"] == "high" and spr["score"] == 7.5
    assert spr["range_end"] == "3.1" and spr["fix_basis"] == "range_end"
    assert spr["rating_source"] == "CISA ADP" and spr["cwes"] == ["CWE-79"]
    assert ("f", "CVE-2099-0103") not in by  # defaultStatus unaffected above 3.1
    assert ("g", "CVE-2099-0104") not in by  # the git commit id abstains
    assert ("h", "CVE-2099-0106") not in by  # unmapped free text
    assert not any(f["id"] == "CVE-2099-0105" for f in r["findings"])  # rejected
    assert r["summary"]["cve5_findings"] == 2
    con.close()


def test_verdict_abstains_where_order_is_not_known():
    rng = [{"version": "1.0", "lessThan": "2.0", "status": "affected", "versionType": "semver"}]
    assert _cve5_row_verdict("1.5", "unknown", rng) == (True, "2.0", ">= 1.0, < 2.0")
    assert _cve5_row_verdict("2.5", "unknown", rng) == (None, None, "")  # not covered, default unknown
    assert _cve5_row_verdict("2.5", "affected", rng)[0] is True  # not covered, default affected
    assert _cve5_row_verdict("1.5", "unknown", [dict(rng[0], versionType="git")])[0] is None
    assert _cve5_row_verdict("1.5", "unknown", [{k: v for k, v in rng[0].items() if k != "versionType"}])[0] is None
    assert _cve5_row_verdict("1.5", "unknown", [dict(rng[0], version="*")])[0] is None
    assert _cve5_row_verdict("v-abc", "unknown", rng)[0] is None  # a release that is not numeric
    conflict = rng + [{"version": "1.5", "status": "unaffected", "versionType": "semver"}]
    assert _cve5_row_verdict("1.5", "unknown", conflict) == (None, None, "")  # two entries decide oppositely
    assert _cve5_row_verdict("1.7", "unknown", conflict)[0] is True
    assert _cve5_row_verdict("1.5", "affected", []) == (None, None, "")  # no entries at all


def test_build_is_deterministic_for_the_cve5_tables(tmp_path: Path, monkeypatch):
    a = _build(_workdir(tmp_path, "x"), "a.sqlite", monkeypatch)
    b = _build(_workdir(tmp_path, "y"), "b.sqlite", monkeypatch)

    def dump(p):
        con = sqlite3.connect(p)
        out = (con.execute("SELECT * FROM cve5 ORDER BY cve").fetchall(),
               con.execute("SELECT * FROM cve5_affected ORDER BY cve, source, org, vendor, product, cpe_vendor, "
                           "cpe_product").fetchall())
        con.close()
        return out
    assert dump(a) == dump(b)


def test_extend_matches_a_build_with_the_bundle(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(db_mod, "_cve5_product_map", lambda: {"acme corp|gizmo": "acme:gizmo"})
    work = _workdir(tmp_path, "ext")
    base = work / "base.sqlite"
    build(base, nvd=[_nvd(work)])
    with closing(sqlite3.connect(base)) as con0:
        tables = {r[0] for r in con0.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert "cve5_affected" not in tables
    extend(base, _bundle(work, _records()))
    built = _build(_workdir(tmp_path, "built"), "c.sqlite", monkeypatch)
    m1 = sorted(f["id"] + f["component"] for f in match_all(open_db(base), _components())["findings"])
    m2 = sorted(f["id"] + f["component"] for f in match_all(open_db(built), _components())["findings"])
    assert m1 == m2 and m1  # the same findings, and some
