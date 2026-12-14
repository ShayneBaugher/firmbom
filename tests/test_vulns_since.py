"""firmbom vulns --since: the change report between two findings runs, its exit status and its determinism."""

import json
from pathlib import Path

from firmbom.cli import main
from firmbom.vulns.db import build
from firmbom.vulns.kernel.since import diff_findings
from test_vulns import _feeds


def _db(tmp_path: Path) -> Path:
    nvd, osv = _feeds(tmp_path)
    db = tmp_path / "v.sqlite"
    build(db, nvd=[nvd], osv=[osv])
    return db


def _sbom(tmp_path: Path, name: str, version: str) -> Path:
    p = tmp_path / name
    p.write_text(json.dumps({"components": [
        {"bom_ref": "k", "name": "acmelib", "version": version, "purl": f"pkg:generic/acmelib@{version}",
         "cpe": f"cpe:2.3:a:acme:acmelib:{version}:*:*:*:*:*:*:*", "type": "library", "properties": {}}]}))
    return p


def _findings_file(tmp_path: Path, name: str, sbom: Path, db: Path, capsys) -> Path:
    out = tmp_path / name
    assert main(["vulns", str(sbom), "--vulndb", str(db), "-o", str(out)]) == 0
    capsys.readouterr()
    return out


def test_new_resolved_changed_unchanged_and_exit_status(tmp_path: Path, capsys):
    db = _db(tmp_path)
    fixed = _sbom(tmp_path, "fixed.json", "1.4.2")   # the release that fixes CVE-2099-0001: no finding
    affected = _sbom(tmp_path, "affected.json", "1.3")
    prev_fixed = _findings_file(tmp_path, "prev_fixed.json", fixed, db, capsys)
    prev_affected = _findings_file(tmp_path, "prev_affected.json", affected, db, capsys)

    # new: the finding appears since the fixed release
    ch = tmp_path / "new.json"
    assert main(["vulns", str(affected), "--vulndb", str(db), "--since", str(prev_fixed), "--changes-out", str(ch)]) == 5
    rep = json.loads(ch.read_text())
    assert rep["summary"] == {"new": 1, "changed": 0, "resolved": 0, "unchanged": 0, "actionable": 1}
    assert rep["new"][0]["id"] == "CVE-2099-0001" and rep["new"][0]["name"] == "acmelib"
    assert rep["new"][0]["version"] == "1.3" and rep["new"][0]["severity"] == "critical"
    assert rep["database"]["current"]

    # resolved: the finding went away; resolving is not an action, so exit 0
    ch = tmp_path / "resolved.json"
    assert main(["vulns", str(fixed), "--vulndb", str(db), "--since", str(prev_affected), "--changes-out", str(ch)]) == 0
    rep = json.loads(ch.read_text())
    assert rep["summary"]["resolved"] == 1 and rep["summary"]["new"] == 0 and rep["summary"]["actionable"] == 0
    assert rep["resolved"][0]["id"] == "CVE-2099-0001"

    # unchanged: counted, not listed
    ch = tmp_path / "unchanged.json"
    assert main(["vulns", str(affected), "--vulndb", str(db), "--since", str(prev_affected), "--changes-out", str(ch)]) == 0
    rep = json.loads(ch.read_text())
    assert rep["summary"] == {"new": 0, "changed": 0, "resolved": 0, "unchanged": 1, "actionable": 0}
    assert rep["new"] == [] and rep["changed"] == [] and rep["resolved"] == []


def test_changed_fields_are_listed_with_old_and_new(tmp_path: Path, capsys):
    db = _db(tmp_path)
    affected = _sbom(tmp_path, "affected.json", "1.3")
    prev = _findings_file(tmp_path, "prev.json", affected, db, capsys)
    doc = json.loads(prev.read_text())
    doc["findings"][0]["severity"] = "high"   # as the earlier database scored it
    doc["findings"][0]["score"] = 7.5
    doc["findings"][0]["kev"] = True
    prev.write_text(json.dumps(doc))

    ch = tmp_path / "changes.json"
    assert main(["vulns", str(affected), "--vulndb", str(db), "--since", str(prev), "--changes-out", str(ch)]) == 5
    rep = json.loads(ch.read_text())
    assert rep["summary"]["changed"] == 1 and rep["summary"]["new"] == 0 and rep["summary"]["unchanged"] == 0
    (c,) = rep["changed"]
    assert c["id"] == "CVE-2099-0001" and c["suppressed"] is False
    assert c["changes"] == {"kev": {"old": True, "new": False}, "score": {"old": 7.5, "new": 9.8},
                            "severity": {"old": "high", "new": "critical"}}
    assert "severity high -> critical" in capsys.readouterr().out


def test_scan_json_section_is_accepted_and_output_is_byte_identical(tmp_path: Path, capsys):
    db = _db(tmp_path)
    affected = _sbom(tmp_path, "affected.json", "1.3")
    prev = _findings_file(tmp_path, "prev.json", affected, db, capsys)
    scan = tmp_path / "scan.json"   # the shape firmbom scan writes: the findings under "vulnerabilities"
    scan.write_text(json.dumps({"vulnerabilities": json.loads(prev.read_text())}))
    fixed = _sbom(tmp_path, "fixed.json", "1.4.2")

    outs = []
    for i, since in enumerate([prev, scan, scan]):
        ch = tmp_path / f"ch{i}.json"
        assert main(["vulns", str(fixed), "--vulndb", str(db), "--since", str(since), "--changes-out", str(ch)]) == 0
        outs.append(ch.read_bytes())
    assert outs[0] == outs[1] == outs[2]   # the same inputs give the same bytes
    rep = json.loads(outs[0])
    assert rep["format"] == "firmbom-vulns-changes/1" and rep["summary"]["resolved"] == 1
    assert rep["database"]["previous"] == rep["database"]["current"] and rep["database"]["current"]


def test_policy_failure_takes_precedence_over_changes(tmp_path: Path, capsys):
    db = _db(tmp_path)
    affected = _sbom(tmp_path, "affected.json", "1.3")
    fixed = _sbom(tmp_path, "fixed.json", "1.4.2")
    prev = _findings_file(tmp_path, "prev.json", fixed, db, capsys)
    assert main(["vulns", str(affected), "--vulndb", str(db), "--since", str(prev), "--fail-on", "critical"]) == 3


def test_malformed_since_file_is_a_usage_error(tmp_path: Path, capsys):
    db = _db(tmp_path)
    affected = _sbom(tmp_path, "affected.json", "1.3")
    cases = {
        "text.json": "this is not json",
        "list.json": "[1, 2]",
        "nofindings.json": json.dumps({"summary": {}}),
        "badfinding.json": json.dumps({"findings": [{"name": "acmelib", "version": "1.3"}]}),
    }
    for name, text in cases.items():
        bad = tmp_path / name
        bad.write_text(text, encoding="utf-8")
        assert main(["vulns", str(affected), "--vulndb", str(db), "--since", str(bad)]) == 2, name
    err = capsys.readouterr().err
    assert "not a findings JSON file" in err and "expected a findings JSON object" in err
    assert "no findings list" in err and "finding 0 has no id" in err
    assert "Traceback" not in err
    missing = tmp_path / "missing.json"
    assert main(["vulns", str(affected), "--vulndb", str(db), "--since", str(missing)]) == 2
    assert main(["vulns", str(affected), "--vulndb", str(db), "--changes-out", str(tmp_path / "x.json")]) == 2


def test_diff_status_fixed_and_suppressed_directly():
    old = [
        {"id": "CVE-2099-0007", "name": "acme-httpd", "version": "2.1", "component": "h", "severity": "high",
         "score": 8.1},
        {"id": "CVE-2099-0008", "name": "acme-httpd", "version": "2.1", "component": "h", "severity": "low",
         "score": 2.0, "fixed": "2.2"},
    ]
    new = [
        {"id": "CVE-2099-0007", "name": "acme-httpd", "version": "2.1", "component": "h", "severity": "high",
         "score": 8.1, "analysis": {"state": "not_affected", "justification": "code_not_present"}},
        {"id": "CVE-2099-0008", "name": "acme-httpd", "version": "2.1", "component": "h", "severity": "low",
         "score": 2.0, "fixed": "2.3"},
        {"id": "CVE-2099-0009", "name": "acme-httpd", "version": "2.1", "component": "h", "severity": "low",
         "score": 1.0, "analysis": {"state": "false_positive"}},
    ]
    rep = diff_findings(old, new, {"h": "pkg:generic/acme-httpd@2.1"})
    # the suppressed new finding and the suppressed status change do not count; the live fixed-release change does
    assert rep["summary"] == {"new": 1, "changed": 2, "resolved": 0, "unchanged": 0, "actionable": 1}
    ch = {c["id"]: c for c in rep["changed"]}
    assert ch["CVE-2099-0007"]["changes"] == {"status": {"old": None, "new": "not_affected"}}
    assert ch["CVE-2099-0007"]["suppressed"] is True
    assert ch["CVE-2099-0008"]["changes"] == {"fixed": {"old": "2.2", "new": "2.3"}}
    assert rep["new"][0]["id"] == "CVE-2099-0009" and rep["new"][0]["suppressed"] is True
    assert rep["new"][0]["component"] == "h"


def test_report_is_deterministic_and_sorted():
    f = [{"id": "CVE-2099-0020", "name": "b-lib", "version": "1", "component": "b", "severity": "low"},
         {"id": "CVE-2099-0010", "name": "a-lib", "version": "1", "component": "a", "severity": "high"}]
    one = json.dumps(diff_findings([], f), indent=1, sort_keys=True)
    two = json.dumps(diff_findings([], list(reversed(f))), indent=1, sort_keys=True)
    assert one == two
    assert [x["id"] for x in json.loads(one)["new"]] == ["CVE-2099-0010", "CVE-2099-0020"]
