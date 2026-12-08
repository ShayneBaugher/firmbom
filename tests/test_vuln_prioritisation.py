"""Prioritisation data (KEV due dates, EPSS percentile, public exploits, release cycles), the source-disagreement
claims (V5), and their CycloneDX and CSV outputs. The feeds are small synthetic files built at run time ("Acme")."""

import csv
import gzip
import hashlib
import io
import json
import lzma
import sqlite3
import zipfile
from pathlib import Path

from firmbom.output.vulns import cdx_vulnerabilities, findings_csv
from firmbom.vulns.db import build, open_db
from firmbom.vulns.match import Finding, Matcher, Subject, _disagreements, _priority_key, match_all


def _feeds(tmp: Path) -> dict[str, Path]:
    nvd = tmp / "nvd-CVE-all.json.xz"
    item = {"id": "CVE-2099-0001", "published": "2099-01-01", "lastModified": "2099-01-02", "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "en", "value": "Acme overflow."}],
            "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
                "baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "baseSeverity": "CRITICAL"}}]},
            "weaknesses": [{"description": [{"value": "CWE-787"}]}],
            "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
                {"vulnerable": True, "criteria": "cpe:2.3:a:acme:acmelib:*:*:*:*:*:*:*:*",
                 "versionStartIncluding": "1.0", "versionEndExcluding": "1.4.2"}]}]}]}
    with lzma.open(nvd, "wt", encoding="utf-8") as f:
        json.dump({"timestamp": "2099-01-03T00:00:00", "cve_items": [item]}, f)

    osv = tmp / "osv-PyPI-all.zip"
    with zipfile.ZipFile(osv, "w") as z:
        def adv(rid, events, cve="CVE-2099-0001"):
            return {"id": rid, "aliases": [cve], "summary": "Acme advisory",
                    "affected": [{"package": {"name": "acmelib", "ecosystem": "PyPI"},
                                  "ranges": [{"type": "ECOSYSTEM", "events": events}]}]}
        z.writestr("GHSA-aaaa.json", json.dumps(adv("GHSA-aaaa", [{"introduced": "0"}, {"fixed": "1.4.0"}])))
        z.writestr("PYSEC-bbbb.json", json.dumps(adv("PYSEC-bbbb", [{"introduced": "0"}, {"fixed": "1.3.5"}])))
        z.writestr("PYSEC-cccc.json", json.dumps(adv("PYSEC-cccc", [{"introduced": "1.5"}, {"fixed": "1.6"}])))

    kev = tmp / "kev.json"
    kev.write_text(json.dumps({"catalogVersion": "2099.01.05", "vulnerabilities": [
        {"cveID": "CVE-2099-0001", "dateAdded": "2099-01-05", "dueDate": "2099-01-26",
         "knownRansomwareCampaignUse": "Known"}]}), encoding="utf-8")

    epss = tmp / "epss.csv.gz"
    with gzip.open(epss, "wt", encoding="utf-8") as f:
        f.write("#model_version:v2099.06.01,score_date:2099-06-01T00:00:00Z\n")
        f.write("cve,epss,percentile\nCVE-2099-0001,0.61,0.97\n")

    exp = tmp / "files_exploits.csv"
    with open(exp, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["id", "file", "description", "codes"])
        w.writerow(["9001", "exploits/acme/9001.py", "Acme overflow remote", "CVE-2099-0001;OSVDB-1"])
        w.writerow(["9002", "exploits/acme/9002.txt", "Acme local", "CVE-2099-0007"])

    msf = tmp / "modules_metadata_base.json"
    msf.write_text(json.dumps({"exploit/acme/rce": {"fullname": "exploit/acme/rce", "name": "Acme RCE",
                                                   "references": ["CVE-2099-0001", "URL-https://example.test"]}}),
                   encoding="utf-8")

    eol = tmp / "eol.json"
    eol.write_text(json.dumps({"python": {"releases": [
        {"name": "3.8", "releaseDate": "2019-10-14", "eolFrom": "2099-01-01", "latest": {"name": "3.8.20"}},
        {"name": "3.12", "releaseDate": "2023-10-02", "eolFrom": None, "latest": {"name": "3.12.1"}}]}}),
        encoding="utf-8")
    # the retrieval dates a fetch would have recorded (the release status is judged as of the eol feed's date)
    (tmp / "manifest.json").write_text(json.dumps({"eol.json": {"url": "https://endoflife.date/api/v1/products/python",
                                                              "retrieved": "2099-06-01"}}), encoding="utf-8")
    return {"nvd": nvd, "osv": osv, "kev": kev, "epss": epss, "exploitdb": exp, "msf": msf, "eol": eol}


def _db(tmp: Path) -> Path:
    f = _feeds(tmp)
    db = tmp / "v.sqlite"
    build(db, nvd=[f["nvd"]], osv=[f["osv"]], kev=f["kev"], epss=f["epss"], exploitdb=f["exploitdb"], msf=f["msf"],
          eol=f["eol"])
    return db


def _finding(db: Path, subs: list[Subject], **kw) -> list[dict]:
    con = open_db(db)
    try:
        return match_all(con, subs, **kw)["findings"]
    finally:
        con.close()


def test_feed_provenance_and_tables(tmp_path: Path):
    db = _db(tmp_path)
    con = sqlite3.connect(db)
    meta = dict(con.execute("SELECT key, value FROM meta").fetchall())
    src = json.loads(meta["source:files_exploits.csv"])
    assert src["sha256"] == hashlib.sha256((tmp_path / "files_exploits.csv").read_bytes()).hexdigest()
    assert json.loads(meta["source:eol.json"])["retrieved"] == "2099-06-01"
    assert con.execute("SELECT due, ransomware FROM kevx").fetchall() == [("2099-01-26", "Known")]
    assert sorted(con.execute("SELECT source, ref FROM exploit WHERE cve='CVE-2099-0001'").fetchall()) == [
        ("exploitdb", "9001"), ("metasploit", "exploit/acme/rce")]
    assert con.execute("SELECT epss_percentile FROM cve WHERE id='CVE-2099-0001'").fetchone() == (0.97,)
    con.close()


def test_build_is_deterministic(tmp_path: Path):
    # the same feed files (a gzip's header carries its own mtime, so the files are written once) build the same file
    f = _feeds(tmp_path)
    a, b = tmp_path / "a.sqlite", tmp_path / "b.sqlite"
    for out in (a, b):
        build(out, nvd=[f["nvd"]], osv=[f["osv"]], kev=f["kev"], epss=f["epss"], exploitdb=f["exploitdb"],
              msf=f["msf"], eol=f["eol"])

    def dump(p: Path) -> list:
        con = sqlite3.connect(p)
        out = [con.execute(f"SELECT * FROM {t} ORDER BY 1, 2").fetchall() for t in ("exploit", "kevx", "eol")]
        out.append(sorted(con.execute("SELECT key, value FROM meta").fetchall()))
        con.close()
        return out
    assert dump(a) == dump(b)


def test_prioritisation_fields_and_disagreements(tmp_path: Path):
    db = _db(tmp_path)
    subs = [Subject("p", "acmelib", "1.3", "pkg:pypi/acmelib@1.3", None)]
    got = [f for f in _finding(db, subs) if f["id"] == "CVE-2099-0001"]
    assert len(got) == 1
    f = got[0]
    assert f["kev"] is True and f["kev_due"] == "2099-01-26" and f["kev_ransomware"] == "Known"
    assert f["epss_percentile"] == 0.97
    assert f["exploits"] == ["exploitdb:9001", "metasploit:exploit/acme/rce"]
    assert f["fixed_in"] == "1.3.5" and f["fixed"] == "1.3.5"
    assert f["priority"] == 1
    # V5: the reported fix is the lowest any affected source names (1.3.5); GHSA says 1.4.0 and PYSEC-cccc says the
    # version is not affected, so both are listed with their own ranges
    dis = {(d["source"], d["range"], d["affected"]) for d in f["range_disagreements"]}
    assert dis == {("GHSA-aaaa", "[0, 1.4.0)", True), ("PYSEC-cccc", "[1.5, 1.6)", False)}, dis


def test_disagreement_precedence_is_plain():
    claims = [{"source": "A", "affected": True, "fixed": "2.0", "range": "[0, 2.0)"},
              {"source": "B", "affected": True, "fixed": "1.0", "range": "[0, 1.0)"},
              {"source": "C", "affected": False, "fixed": None, "range": "[3, 4)"}]
    assert _disagreements(claims, "1.0") == [
        {"source": "A", "range": "[0, 2.0)", "affected": True, "fixed": "2.0"},
        {"source": "C", "range": "[3, 4)", "affected": False}]
    # every source agrees: nothing to list
    assert _disagreements(claims[:2], "1.0") == [{"source": "A", "range": "[0, 2.0)", "affected": True, "fixed": "2.0"}]
    assert _disagreements(claims[:1], "2.0") == []


def test_priority_order_kev_exploit_epss_cvss():
    def f(cid, kev=False, exploits=(), pct=None, score=None):
        return Finding(cid, cid, cid, "1", "nvd", kev=kev, exploits=list(exploits), epss_percentile=pct, score=score)
    fs = [f("CVE-A", score=9.8), f("CVE-B", pct=0.5), f("CVE-C", exploits=["x:1"], score=2.0),
          f("CVE-D", kev=True, score=1.0), f("CVE-E", pct=0.9)]
    order = [x.id for x in sorted(fs, key=_priority_key)]
    assert order == ["CVE-D", "CVE-C", "CVE-E", "CVE-B", "CVE-A"]


def test_cycle_status_and_distribution_exemption(tmp_path: Path):
    db = _db(tmp_path)
    con = open_db(db)
    try:
        m = Matcher(con)
        py38 = Subject("x", "pythonlib", "3.8.10", "pkg:generic/python@3.8.10",
                       "cpe:2.3:a:python:python:3.8.10:*:*:*:*:*:*:*")
        assert m.eol_status(py38, "3.8.10") == {"product": "python", "cycle": "3.8", "eol_from": "2099-01-01",
                                                 "eol": True}
        py = Subject("x", "python", "3.12.1", None, "cpe:2.3:a:python:python:3.12.1:*:*:*:*:*:*:*")
        st = m.eol_status(py, "3.12.1")
        assert st == {"product": "python", "cycle": "3.12", "eol": False}
        deb = Subject("d", "libpython3", "3.8.10", "pkg:deb/debian/libpython3@3.8.10?arch=amd64",
                      "cpe:2.3:a:python:python:3.8.10:*:*:*:*:*:*:*", source_package="python3.8")
        f = Finding("CVE-2099-0001", "d", "libpython3", "3.8.10", "Debian:12")
        m.annotate_eol(f, deb)
        assert f.eol is None  # a distribution's package: its tracker, not the upstream cycle, decides
        g = Finding("CVE-2099-0001", "x", "python", "3.8.10", "nvd")
        m.annotate_eol(g, Subject("x", "python", "3.8.10", None, "cpe:2.3:a:python:python:3.8.10:*:*:*:*:*:*:*"))
        assert g.eol == {"product": "python", "cycle": "3.8", "eol_from": "2099-01-01", "eol": True}
    finally:
        con.close()


def test_cyclonedx_and_csv_carry_the_fields(tmp_path: Path):
    db = _db(tmp_path)
    findings = _finding(db, [Subject("p", "acmelib", "1.3", "pkg:pypi/acmelib@1.3", None)])
    vulns = cdx_vulnerabilities(findings)
    assert len(vulns) == 1
    v = vulns[0]
    epss = [r for r in v["ratings"] if r["source"]["name"] == "FIRST EPSS"]
    assert epss and epss[0]["method"] == "other" and epss[0]["score"] == 0.61
    props = {(p["name"], p["value"]) for p in v["properties"]}
    assert ("firmbom:vuln:kev_due_date", "2099-01-26") in props
    assert ("firmbom:vuln:kev_ransomware_use", "Known") in props
    assert ("firmbom:vuln:exploit", "exploitdb:9001") in props
    assert ("firmbom:vuln:priority", "1") in props
    assert any(n == "firmbom:vuln:range_disagreement" for n, _ in props)
    text = findings_csv(findings)
    header, row = list(csv.reader(io.StringIO(text)))[:2]
    cols = dict(zip(header, row))
    assert cols["priority"] == "1" and cols["fixed_in"] == "1.3.5" and cols["kev_due"] == "2099-01-26"
    assert cols["exploits"] == "exploitdb:9001 metasploit:exploit/acme/rce"
    assert "GHSA-aaaa" in cols["range_disagreements"]
