"""Triage decisions from a VEX document, and the --fail-on policy exit codes."""

import json
from pathlib import Path

from firmbom.cli import main
from test_vulns import _feeds


def _setup(tmp_path: Path):
    nvd, osv = _feeds(tmp_path)
    db = tmp_path / "v.sqlite"
    assert main(["vulndb", "build", "-o", str(db), "--nvd", str(nvd), "--osv", str(osv)]) == 0
    scan = tmp_path / "scan.json"
    scan.write_text(json.dumps({"components": [
        {"bom_ref": "k", "name": "acmelib", "version": "1.3", "purl": "pkg:generic/acmelib@1.3",
         "cpe": "cpe:2.3:a:acme:acmelib:1.3:*:*:*:*:*:*:*", "type": "library", "properties": {}}]}))
    return db, scan


def _vex(path: Path, state: str, ref: str = "k", name: str | None = None, version: str | None = "1.3"):
    # the statement names the version it was made for: a bare reference cannot suppress (review H2: bom-refs are
    # reused across builds)
    affects = {"ref": ref, **({"versions": [{"version": version}]} if version else {})}
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6",
           "vulnerabilities": [{"id": "CVE-2099-0001", "analysis": {"state": state, "justification": "code_not_reachable",
                                                                    "detail": "Acme review 42"},
                                "affects": [affects]}]}
    if name:
        doc["components"] = [{"bom-ref": ref, "name": name, "type": "library"}]
    path.write_text(json.dumps(doc))
    return path


def test_policy_and_vex(tmp_path: Path, capsys):
    db, scan = _setup(tmp_path)
    base = ["vulns", str(scan), "--vulndb", str(db)]
    assert main(base) == 0
    assert main(base + ["--fail-on", "high"]) == 3
    assert main(base + ["--fail-on", "critical"]) == 3
    assert main(base + ["--fail-on-kev"]) == 0  # nothing known exploited
    capsys.readouterr()
    # a reviewed false alarm: out of the counts, and the policy passes
    out = tmp_path / "r.json"
    assert main(base + ["--fail-on", "high", "--vex", str(_vex(tmp_path / "na.json", "not_affected")), "-o", str(out)]) == 0
    r = json.loads(out.read_text())
    assert r["summary"]["not_affected"] == 1 and r["summary"]["vulnerabilities"] == 0 and r["summary"]["triaged"] == 1
    an = r["findings"][0]["analysis"]
    assert an["state"] == "not_affected" and an["detail"] == "Acme review 42" and an["source"] == "vex:na.json"
    # a bare reference (no version, no package URL) is not tied to this build: it does not suppress
    assert main(base + ["--fail-on", "high", "--vex", str(_vex(tmp_path / "bare.json", "not_affected",
                                                                 version=None))]) == 3
    # A display name cannot carry a suppression to a different reference.
    assert main(base + ["--fail-on", "high", "--vex", str(_vex(tmp_path / "nm.json", "false_positive", "old-ref",
                                                                 "acmelib"))]) == 3
    # under triage: recorded, still counted
    cdx = tmp_path / "t.cdx.json"
    assert main(base + ["--fail-on", "high", "--vex", str(_vex(tmp_path / "t.json", "in_triage")),
                        "--cyclonedx", str(cdx)]) == 3
    (v,) = json.loads(cdx.read_text())["vulnerabilities"]
    assert v["analysis"]["state"] == "in_triage" and v["affects"][0]["versions"][0]["status"] == "affected"
    # another component's decision does not apply
    assert main(base + ["--fail-on", "high", "--vex", str(_vex(tmp_path / "o.json", "not_affected", "zz", "otherlib"))]) == 3


def test_severity_breakdown_counts_each_cve_once(tmp_path: Path):
    db, scan = _setup(tmp_path)
    comps = json.loads(scan.read_text())["components"]
    comps.append({"bom_ref": "k2", "name": "acmelib", "version": "1.2", "purl": "pkg:generic/acmelib@1.2",
                  "cpe": "cpe:2.3:a:acme:acmelib:1.2:*:*:*:*:*:*:*", "type": "library", "properties": {}})
    scan.write_text(json.dumps({"components": comps}))
    out = tmp_path / "r.json"
    assert main(["vulns", str(scan), "--vulndb", str(db), "-o", str(out)]) == 0
    s = json.loads(out.read_text())["summary"]
    assert s["findings"] == 2 and s["vulnerabilities"] == 1  # two copies, one CVE
    assert sum(s["by_severity"].values()) == s["vulnerabilities"] and s["by_severity"] == {"critical": 1}

def test_remediation_per_component(tmp_path: Path, capsys):
    db, scan = _setup(tmp_path)
    out = tmp_path / "r.json"
    assert main(["vulns", str(scan), "--vulndb", str(db), "-o", str(out)]) == 0
    result = json.loads(out.read_text())
    (r,) = result["remediation"]
    assert result["findings"][0]["fix_basis"] == "range_end"
    assert r["name"] == "acmelib" and r["vulnerabilities"] == 1 and r["critical"] == 1
    assert r["upgrade_to"] == "1.4.2" and r["clears"] == 1 and r["without_fix"] == 0
    assert "acmelib 1.3: 1 open; upgrade to 1.4.2" in capsys.readouterr().out
    # a reviewed finding leaves the plan
    vex = _vex(tmp_path / "na.json", "not_affected")
    assert main(["vulns", str(scan), "--vulndb", str(db), "-o", str(out), "--vex", str(vex)]) == 0
    assert json.loads(out.read_text())["remediation"] == []

def test_findings_csv(tmp_path: Path):
    import csv
    db, scan = _setup(tmp_path)
    out = tmp_path / "f.csv"
    assert main(["vulns", str(scan), "--vulndb", str(db), "--csv", str(out),
                 "--vex", str(_vex(tmp_path / "na.json", "not_affected"))]) == 0
    rows = list(csv.DictReader(out.open(encoding="utf-8", newline="")))
    assert len(rows) == 1 and rows[0]["id"] == "CVE-2099-0001" and rows[0]["state"] == "not_affected"
    assert rows[0]["severity"] == "critical" and rows[0]["name"] == "acmelib" and rows[0]["fixed"] == "1.4.2"
    assert rows[0]["fixed_in"] == "1.4.2"
    assert "< 1.4.2" in rows[0]["basis"]
    from firmbom.output.vulns import findings_csv
    text = findings_csv([{"id": "CVE-1", "description": "=HYPERLINK(1)", "cwes": ["CWE-1", "CWE-2"]}])
    assert "'=HYPERLINK(1)" in text and "CWE-1 CWE-2" in text and ",in_triage," in text  # no version: no decision

def test_vex_scopes_grouped_and_same_name_findings(tmp_path):
    from firmbom.vulns.match import Finding, Subject
    from firmbom.vulns.vex import apply_vex, load_vex, suppressed

    purl = "pkg:pypi/acmelib@1.3"
    doc = {"components": [{"bom-ref": "main", "name": "acmelib", "version": "1.3", "purl": purl}],
           "vulnerabilities": [{"id": "TEST", "affects": [{"ref": "main"}],
                                "analysis": {"state": "not_affected"}}]}
    path = tmp_path / "scoped.cdx.json"
    path.write_text(json.dumps(doc))
    rules = load_vex(path)
    subjects = {ref: Subject(ref, "acmelib", "1.3", package, None) for ref, package in
                (("main", purl), ("recovery", purl), ("npm", "pkg:npm/acmelib@1.3"))}
    findings = [Finding("TEST", "main", "acmelib", "1.3", "test", affects=["main", "recovery"]),
                Finding("TEST", "npm", "acmelib", "1.3", "test")]
    assert apply_vex(findings, rules, subjects) == 1
    assert [f.component for f in findings if suppressed(f)] == ["main"]
    assert {f.component for f in findings if not suppressed(f)} == {"recovery", "npm"}
