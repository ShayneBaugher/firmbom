"""Regression tests for review batch B3: coverage, scope, diff and monitoring."""

from __future__ import annotations

import json
from types import SimpleNamespace

from firmbom.applic.facts import from_doc
from firmbom.cli import _expand_formats, main
from firmbom.sbomtools.diff import diff
from firmbom.vulns.kernel.since import diff_findings


# ---- H11: one completeness record; a partial scan or a vanished component is not a fix ---------------------------
def test_detector_error_makes_the_detail_incomplete():
    from firmbom.scan import completeness, completeness_detail
    stats = SimpleNamespace(limits_hit=[], unextracted_containers=[], carve_failures=[], input_bytes=1000)
    res = SimpleNamespace(tree=SimpleNamespace(stats=stats), coverage={}, packed=[], images=[],
                          errors=[{"where": "acme detector", "error": "boom"}])
    d = completeness_detail(res)
    assert d["complete"] is False and d["errors"] == 1 and d["reasons"] == completeness(res)
    res.errors = []
    res.packed = [{"path": "bin/acme"}]
    assert completeness_detail(res)["complete"] is False and completeness(res)  # exit status agrees


def _scan_json(path, comps, findings, *, errors=(), db=None):
    doc = {"components": comps, "errors": list(errors), "images": [],
           "info": {"scan_status": "partial" if errors else "complete"},
           "vulnerabilities": {"findings": findings, "database": db if db is not None else {"nvd": "2099-01-01"}}}
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _comp(ref, name, version):
    return {"bom_ref": ref, "name": name, "version": version, "purl": f"pkg:generic/{name}@{version}", "type": "library"}


def _finding(cid, ref, name, version):
    return {"id": cid, "component": ref, "name": name, "version": version, "source": "nvd", "score": 7.5}


def test_dropped_component_is_not_a_confirmed_fix(tmp_path):
    old = _scan_json(tmp_path / "old.json", [_comp("a", "acmelib", "1.0")],
                     [_finding("CVE-2099-8000", "a", "acmelib", "1.0")])
    new = _scan_json(tmp_path / "new.json", [], [])
    r = diff(old, new)
    assert r["summary"]["fixed"] == 0 and r["summary"]["removed_with_component"] == 1
    # a partial second scan: the finding's absence is lost visibility, not removal
    new = _scan_json(tmp_path / "new2.json", [], [], errors=[{"where": "x", "error": "y"}])
    r = diff(old, new)
    assert r["summary"]["fixed"] == 0 and r["summary"]["removed_with_component"] == 0
    assert r["summary"]["no_longer_reported"] == 1 and r["summary"]["comparable"] is False


def test_unknown_database_identities_are_not_comparable(tmp_path):
    old = _scan_json(tmp_path / "old.json", [_comp("a", "acmelib", "1.0")],
                     [_finding("CVE-2099-8001", "a", "acmelib", "1.0")], db={})
    new = _scan_json(tmp_path / "new.json", [], [], db={})
    assert diff(old, new)["summary"]["comparable"] is False


# ---- H14: a newly active copy of a known finding is a change to act on --------------------------------------------
def test_new_active_copy_is_actionable():
    closed = {"id": "CVE-2099-8100", "component": "a", "name": "acmelib", "version": "1.0", "score": 7.5,
              "analysis": {"state": "not_affected"}}
    before = [closed]
    now = [closed, {**closed, "component": "b", "analysis": None}]
    r = diff_findings(before, now)
    assert r["summary"]["actionable"] == 1 and r["summary"]["changed"] == 1
    (ch,) = r["changed"]
    assert ch["changes"]["active_copies"] == {"old": 0, "new": 1}
    # grouped copies (affects) count too
    r = diff_findings(before, [{**closed, "analysis": None, "affects": ["a", "b"]}])
    assert r["summary"]["actionable"] == 1


# ---- M1: the whole candidate list reaches the matcher --------------------------------------------------------------
def test_possible_versions_are_not_truncated():
    import inspect

    import firmbom.knowledge.known_files as kf
    src = inspect.getsource(kf.candidates)
    assert 'possible_versions"] = ", ".join(ordered[:20])' not in src


# ---- M4: a stored scan keeps the owner of every file a check has facts for ------------------------------------------
def test_fact_file_owners_survive_the_500_file_cap():
    files = [f"lib/f{i}.so" for i in range(500)]
    doc = {"components": [{"bom_ref": "c1", "files": files}],
           "applicability_facts": {"file_owner": {"lib/f700.so": "c1"},
                                   "patch_presence": {"files": {"lib/f700.so": []}}}}
    facts = from_doc(doc)
    assert "lib/f700.so" in facts.component_files["c1"] and len(facts.component_files["c1"]) == 501


def test_distro_shipped_is_shared_by_live_and_stored_assessment():
    from firmbom.scan import distro_shipped
    pack = {"distribution": {"namespace": "debian", "version": "12"}, "shipped": {"acmelib": ["1.0-1"]}}
    assert distro_shipped(pack, {"os_id": "debian", "os_version": "12"}) == {"acmelib": {"1.0-1"}}
    assert distro_shipped(pack, {"os_id": "debian", "os_version": "11"}) is None
    assert distro_shipped(None, {"os_id": "debian", "os_version": "12"}) is None


# ---- L1 / L2: output and input errors are reported, not silently skipped -------------------------------------------
def test_format_expansion_and_vex_formats_need_a_database(tmp_path, capsys):
    assert _expand_formats(["all", "spdx3"]) == ["cyclonedx", "spdx", "json", "html", "tree", "spdx3"]
    assert _expand_formats(["json", "all"])[:1] == ["json"] and len(_expand_formats(["json", "all"])) == 5
    img = tmp_path / "img"
    img.mkdir()
    (img / "a.txt").write_text("x", encoding="utf-8")
    assert main(["scan", str(img), "-o", str(tmp_path / "out"), "-f", "openvex"]) == 2
    assert "need --vulndb" in capsys.readouterr().err


def test_quality_rejects_a_json_list_cleanly(tmp_path, capsys):
    p = tmp_path / "list.json"
    p.write_text("[]", encoding="utf-8")
    assert main(["quality", str(p)]) == 2
    assert "not a CycloneDX or SPDX" in capsys.readouterr().err


def test_vulns_reports_a_broken_database_as_a_usage_error(tmp_path, capsys):
    sbom = tmp_path / "s.json"
    sbom.write_text(json.dumps({"components": []}), encoding="utf-8")
    db = tmp_path / "db.sqlite"
    db.write_bytes(b"not a database at all" * 100)
    assert main(["vulns", str(sbom), "--vulndb", str(db)]) == 2
    assert "firmbom:" in capsys.readouterr().err


# ---- H6: independent images do not share kernel evidence -------------------------------------------------------------
def test_kernels_of_one_version_with_different_tables_decide_nothing():
    from firmbom.applic.checks.kernel_exports import _kernel_for
    from firmbom.applic.model import Facts
    facts = Facts(kernel_symbols=[{"location": "a/Image", "version": "5.10.1", "names": ["acme_a"] * 1},
                                  {"location": "b/Image", "version": "5.10.1", "names": ["acme_b"]}])
    ev, _loc, why = _kernel_for(facts, "5.10.1", {}, {})
    assert ev is None and "several kernels" in why
