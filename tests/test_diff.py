"""Release diff: components added, removed and changed, vulnerabilities introduced and fixed."""

import json
from pathlib import Path

from firmbom.sbomtools.diff import diff, to_markdown


def _scan(path: Path, comps, findings=None):
    doc = {"components": [{"bom_ref": r, "name": n, "version": v, "purl": p, "type": "library"} for r, n, v, p in comps]}
    if findings is not None:
        # both scans name the same database: only then is a finding that disappeared confirmed as fixed
        doc["vulnerabilities"] = {"summary": {}, "findings": findings, "database": {"nvd": "2099-01-01"}}
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def test_diff_scans(tmp_path: Path):
    old = _scan(tmp_path / "old.json", [
        ("a", "acmelib", "1.2", "pkg:generic/acmelib@1.2"),
        ("b", "acmetool", "3.0", "pkg:generic/acmetool@3.0"),
        ("c", "acme-gone", "1.0", None),
        ("d", "acmed", "2.0", "pkg:generic/acmed@2.0"),
        ("e", "acmefw", "1.0", "pkg:generic/acmefw@1.0")],
        [{"id": "CVE-2099-0001", "component": "a", "name": "acmelib", "version": "1.2", "severity": "high", "score": 7.5, "fixed": "1.3"},
         {"id": "CVE-2099-0002", "component": "d", "name": "acmed", "version": "2.0", "severity": "low", "score": 2.0}])
    new = _scan(tmp_path / "new.json", [
        ("a", "acmelib", "1.3", "pkg:generic/acmelib@1.3"),
        ("b", "acmetool", "3.0", "pkg:generic/acmetool@3.0"),
        ("x", "acme-new", "0.1", "pkg:generic/acme-new@0.1"),
        ("d", "acmed", "1.9", "pkg:generic/acmed@1.9"),
        ("e", "acmefw", "1.0", "pkg:generic/acmefw@1.0")],
        [{"id": "CVE-2099-0002", "component": "d", "name": "acmed", "version": "1.9", "severity": "low", "score": 2.0},
         {"id": "CVE-2099-0003", "component": "x", "name": "acme-new", "version": "0.1", "severity": "critical",
          "score": 9.8, "kev": True},
         {"id": "CVE-2099-0004", "component": "e", "name": "acmefw", "version": "1.0", "severity": "high",
          "analysis": {"state": "not_affected"}}])
    r = diff(old, new)
    s = r["summary"]
    assert (s["added"], s["removed"], s["changed"], s["upgraded"], s["downgraded"]) == (1, 1, 2, 1, 1)
    assert [c["name"] for c in r["added"]] == ["acme-new"] and [c["name"] for c in r["removed"]] == ["acme-gone"]
    ch = {c["name"]: c["direction"] for c in r["changed"]}
    assert ch == {"acmelib": "upgraded", "acmed": "downgraded"}
    assert [v["id"] for v in r["vulnerabilities_introduced"]] == ["CVE-2099-0003"]  # not-affected ones do not count
    assert [v["id"] for v in r["vulnerabilities_fixed"]] == ["CVE-2099-0001"]
    assert s["vulnerabilities_old"] == 2 and s["vulnerabilities_new"] == 2
    md = to_markdown(r, "1.0", "1.1")
    assert "## Downgraded (1)" in md and "CVE-2099-0003 (critical, KEV) in acme-new 0.1" in md


def test_diff_cyclonedx_without_vulnerabilities(tmp_path: Path, capsys):
    from firmbom.cli import main

    def cdx(p, comps):
        p.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
            {"bom-ref": n, "name": n, "version": v, "purl": f"pkg:generic/{n}@{v}", "type": "library"}
            for n, v in comps]}), encoding="utf-8")
        return p
    old = cdx(tmp_path / "o.cdx.json", [("acmelib", "1.0")])
    new = cdx(tmp_path / "n.cdx.json", [("acmelib", "1.0"), ("acmeextra", "2.0")])
    out = tmp_path / "d.json"
    assert main(["diff", str(old), str(new), "--json", str(out)]) == 0
    r = json.loads(out.read_text())
    assert r["summary"]["added"] == 1 and "vulnerabilities_introduced" not in r
    assert "1 added" in capsys.readouterr().out
