"""OpenVEX and CSAF 2.0 writers and readers: determinism, round trips, revisions, inheritance and schema checks."""

import copy
import json
import random
from pathlib import Path

import pytest

from firmbom.cli import main
from firmbom.vex_io import (entries_from_findings, finalize, read_document, revise, rules_from_entries,
                            write_document)
from test_vex_policy import _setup
from test_vulns import _feeds

SCHEMA = Path(__file__).resolve().parents[1] / "src" / "firmbom" / "data" / "schemas" / "openvex-0.2.0.schema.json"
COMP = {"bom_ref": "k", "name": "acmelib", "version": "1.3", "purl": "pkg:generic/acmelib@1.3",
        "cpe": "cpe:2.3:a:acme:acmelib:1.3:*:*:*:*:*:*:*", "hashes": {"SHA-256": "ab" * 32}}


def _scan(tmp_path: Path, comps=None):
    db, scan = _setup(tmp_path)
    if comps is not None:
        scan.write_text(json.dumps({"components": comps}))
    return db, scan


def _run(db, scan, out, fmt, *extra):
    return main(["vulns", str(scan), "--vulndb", str(db), "-f", fmt, "--vex-out", str(out), *extra])


def _stmt_vex(path: Path, status: str, version="1.3", purl="pkg:generic/acmelib@1.3", hashes=None,
              justification=None, fmt="openvex"):
    """A VEX document of the given format, one statement for CVE-2099-0001 on one product."""
    product = {"identifiers": {"purl": purl}}
    if hashes:
        product["hashes"] = hashes
    if fmt == "openvex":
        st = {"vulnerability": {"name": "CVE-2099-0001"}, "products": [product], "status": status,
              "timestamp": "2026-01-01T00:00:00Z"}
        if justification:
            st["justification"] = justification
        elif status == "not_affected":
            st["impact_statement"] = "Acme review 42"
        doc = {"@context": "https://openvex.dev/ns/v0.2.0", "@id": "urn:uuid:00000000-0000-5000-8000-000000000001",
               "author": "acme", "timestamp": "2026-01-01T00:00:00Z", "version": 1, "statements": [st]}
    else:
        # a CSAF file that the reader must take the same way: product tree with the version and purl
        helper = {"purl": purl}
        if hashes:
            helper["hashes"] = [{"filename": "acmelib", "file_hashes": [
                {"algorithm": "SHA-256", "value": v} for v in hashes.values()]}]
        name, _, ver = purl.partition("@")
        tree = {"branches": [{"category": "product_name", "name": "acmelib", "branches": [
            {"category": "product_version", "name": version, "product": {
                "name": f"acmelib {version}", "product_id": purl, "product_identification_helper": helper}}]}]}
        vuln = {"cve": "CVE-2099-0001", "product_status": {
            {"not_affected": "known_not_affected", "affected": "known_affected",
             "fixed": "fixed", "under_investigation": "under_investigation"}[status]: [purl]}}
        if status == "not_affected":
            if justification:
                vuln["flags"] = [{"label": justification, "product_ids": [purl]}]
            else:
                vuln["threats"] = [{"category": "impact", "details": "Acme review 42", "product_ids": [purl]}]
        doc = {"document": {"category": "csaf_vex", "csaf_version": "2.0",
                            "publisher": {"category": "other", "name": "acme", "namespace": "https://acme.invalid/"},
                            "title": "t", "tracking": {"id": "ACME-1", "status": "final", "version": "1",
                                                       "initial_release_date": "2026-01-01T00:00:00Z",
                                                       "current_release_date": "2026-01-01T00:00:00Z",
                                                       "revision_history": [{"date": "2026-01-01T00:00:00Z",
                                                                             "number": "1", "summary": "x"}]}},
               "product_tree": tree, "vulnerabilities": [vuln]}
    path.write_text(json.dumps(doc))
    return path


# ---- determinism and round trips ---------------------------------------------------------------------------------
@pytest.mark.parametrize("fmt", ["openvex", "csaf"])
def test_byte_identical_twice(tmp_path: Path, fmt):
    db, scan = _scan(tmp_path, [COMP])
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    assert _run(db, scan, a, fmt) == 0
    assert _run(db, scan, b, fmt) == 0
    assert a.read_bytes() == b.read_bytes()


@pytest.mark.parametrize("fmt", ["openvex", "csaf"])
def test_round_trip_is_byte_identical(tmp_path: Path, fmt):
    db, scan = _scan(tmp_path, [COMP])
    out = tmp_path / "v.json"
    assert _run(db, scan, out, fmt) == 0
    doc = json.loads(out.read_text())
    entries, meta = read_document(doc)
    assert entries, "the document must carry its statements back"
    again = write_document(fmt, entries, meta)
    assert again.encode("utf-8") == out.read_bytes()


def _findings():
    base = {"id": "CVE-2099-0001", "component": "k", "name": "acmelib", "version": "1.3", "source": "nvd",
            "fixed": "1.4.2", "severity": "critical", "score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "description": "a flaw", "advisories": ["GHSA-aaaa-bbbb-cccc"], "affects": ["k"]}
    other = {**base, "id": "CVE-2099-0002", "component": "z", "affects": ["z"], "fixed": None, "score": None,
             "vector": None}
    more = {**base, "component": "k2", "affects": ["k2"]}
    comps = {"k": COMP, "k2": {**COMP, "bom_ref": "k2"}, "z": {"bom_ref": "z", "name": "zlib", "version": "2",
                                                              "purl": "pkg:generic/zlib@2"}}
    return [base, other, more], comps


@pytest.mark.parametrize("fmt", ["openvex", "csaf"])
def test_shuffle_invariant(fmt):
    findings, comps = _findings()
    first = write_document(fmt, *_doc(findings, comps))
    for seed in range(5):
        shuffled = copy.deepcopy(findings)
        random.Random(seed).shuffle(shuffled)
        assert write_document(fmt, *_doc(shuffled, comps)) == first


def _doc(findings, comps):
    from firmbom.vex_io import revise
    entries, meta = revise(entries_from_findings(findings, comps), None, None, "2026-02-01T00:00:00Z", "seed")
    return entries, meta


def test_version_match_is_affected_and_no_version_is_under_investigation_in_all_formats():
    from firmbom.output.vulns import cdx_vulnerabilities
    from firmbom.vex_io import NO_FIX_TEXT
    unknown = {"id": "CVE-2099-0003", "component": "k", "name": "acmelib", "version": "", "source": "nvd",
               "candidate_versions": ["1.2", "1.3"], "affects": ["k"], "severity": "high", "score": 7.5}
    known = {**unknown, "id": "CVE-2099-0004", "version": "1.3", "candidate_versions": []}
    fixed = {**unknown, "id": "CVE-2099-0005", "version": "1.3", "candidate_versions": [], "fixed": "1.4.2",
             "component": "k", "affects": ["k"]}
    findings = [unknown, known, fixed]
    entries, meta = revise(entries_from_findings(findings, {"k": COMP}), None, None, "2026-02-01T00:00:00Z", "s")
    by = {e["vulnerability"]: e for e in entries}
    reason = "matched on candidate versions 1.2, 1.3; release not determined"
    assert by["CVE-2099-0003"]["status"] == "under_investigation" and by["CVE-2099-0003"]["impact"] == reason
    assert by["CVE-2099-0004"]["status"] == "affected" and by["CVE-2099-0004"]["action"] is None
    # OpenVEX: the reason in status_notes; the update text as action_statement
    ov = {s["vulnerability"]["name"]: s for s in json.loads(write_document("openvex", entries, meta))["statements"]}
    assert ov["CVE-2099-0003"]["status"] == "under_investigation" and ov["CVE-2099-0003"]["status_notes"] == reason
    assert ov["CVE-2099-0004"]["status"] == "affected" and ov["CVE-2099-0004"]["action_statement"] == NO_FIX_TEXT
    assert ov["CVE-2099-0005"]["action_statement"] == "Update to 1.4.2"
    # CSAF: known_affected carries a remediation; the reason is an impact threat
    csaf = json.loads(write_document("csaf", entries, meta))
    cv = {v["cve"]: v for v in csaf["vulnerabilities"]}
    assert cv["CVE-2099-0003"]["product_status"] == {"under_investigation": ["pkg:generic/acmelib@1.3"]}
    assert cv["CVE-2099-0003"]["threats"][0]["details"] == reason
    assert "known_affected" in cv["CVE-2099-0004"]["product_status"]
    assert cv["CVE-2099-0004"]["remediations"] == [{"category": "none_available", "details": NO_FIX_TEXT,
                                                    "product_ids": ["pkg:generic/acmelib@1.3"]}]
    assert cv["CVE-2099-0005"]["remediations"][0] == {"category": "vendor_fix", "details": "Fixed in version 1.4.2.",
                                                      "product_ids": ["pkg:generic/acmelib@1.3"]}
    # CycloneDX: in_triage with the reason; affects status unknown; affected stays affected
    cdx = {v["id"]: v for v in cdx_vulnerabilities(findings)}
    assert cdx["CVE-2099-0003"]["analysis"] == {"state": "in_triage", "detail": reason}
    assert cdx["CVE-2099-0003"]["affects"][0]["versions"][0]["status"] == "unknown"
    assert "analysis" not in cdx["CVE-2099-0004"] and cdx["CVE-2099-0004"]["affects"][0]["versions"][0]["status"] == "affected"


def test_not_affected_without_reason_is_downgraded():
    e = finalize({"vulnerability": "CVE-1", "aliases": [], "description": None, "cvss": None,
                  "product": {"id": "pkg:generic/x@1", "purl": "pkg:generic/x@1", "name": "x", "version": "1",
                              "cpe": None, "hashes": {}},
                  "status": "not_affected", "justification": None, "impact": None, "action": None, "fixed": None,
                  "timestamp": None, "last_updated": None})
    assert e["status"] == "under_investigation"


def test_live_finding_beats_suppressed_one_for_the_same_product():
    findings, comps = _findings()
    findings[2] = {**findings[0], "component": "k2", "affects": ["k2"],
                   "analysis": {"state": "not_affected", "justification": "code_not_present", "detail": "x"}}
    findings.append({**findings[0], "affects": ["k"], "component": "k"})  # same product, no analysis
    entries = [e for e in entries_from_findings(findings, comps) if e["product"]["id"] == "pkg:generic/acmelib@1.3"]
    assert [e["status"] for e in entries] == ["affected"]  # the live finding (version matched) decides


def test_justification_mapping_and_requires_environment_goes_to_impact():
    findings, comps = _findings()
    findings[0]["analysis"] = {"state": "not_affected", "justification": "requires_environment", "detail": "no init"}
    e = next(x for x in entries_from_findings([findings[0]], comps) if x["product"]["id"] == "pkg:generic/acmelib@1.3")
    assert e["status"] == "not_affected" and e["justification"] is None
    assert e["impact"] == "requires_environment: no init"


# ---- schema validation ---------------------------------------------------------------------------------------------
def test_openvex_schema_bundled_and_valid(tmp_path: Path):
    from jsonschema import Draft202012Validator
    db, scan = _scan(tmp_path, [COMP])
    out = tmp_path / "v.json"
    assert _run(db, scan, out, "openvex") == 0
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(json.loads(out.read_text()))


def test_csaf_document_has_the_mandatory_shape(tmp_path: Path):
    db, scan = _scan(tmp_path, [COMP])
    out = tmp_path / "c.json"
    assert _run(db, scan, out, "csaf") == 0
    doc = json.loads(out.read_text())
    tr = doc["document"]["tracking"]
    assert doc["document"]["category"] == "csaf_vex" and tr["version"] == "1"
    assert tr["revision_history"][-1]["number"] == tr["version"]
    assert tr["initial_release_date"] and tr["current_release_date"]
    (v,) = doc["vulnerabilities"]
    assert set(v["product_status"]) == {"known_affected"}  # version 1.3 is inside the range
    assert v["remediations"] == [{"category": "vendor_fix",
                                  "details": "First version outside the affected range is 1.4.2.",
                                  "product_ids": ["pkg:generic/acmelib@1.3"]}]
    entries, _meta = read_document(doc)
    assert entries[0]["fixed"] == "1.4.2" and entries[0]["fix_basis"] == "range_end"


# ---- revisions -----------------------------------------------------------------------------------------------------
def test_revision_same_input_keeps_version(tmp_path: Path):
    db, scan = _scan(tmp_path, [COMP])
    v1 = tmp_path / "v1.json"
    assert _run(db, scan, v1, "openvex") == 0
    v2 = tmp_path / "v2.json"
    assert _run(db, scan, v2, "openvex", "--previous", str(v1)) == 0
    assert v2.read_bytes() == v1.read_bytes()


def test_revision_removed_statement_bumps_version_and_history(tmp_path: Path):
    db, scan = _scan(tmp_path, [COMP])
    v1 = tmp_path / "v1.json"
    assert _run(db, scan, v1, "csaf") == 0
    # the previous revision also named a product that is no longer in the scan
    doc = json.loads(v1.read_text())
    stale = copy.deepcopy(doc["vulnerabilities"][0])
    stale["product_status"] = {"known_affected": ["pkg:generic/gone@9"]}
    doc["product_tree"]["branches"].append({"category": "product_name", "name": "gone", "branches": [
        {"category": "product_version", "name": "9", "product": {"name": "gone 9", "product_id": "pkg:generic/gone@9"}}]})
    doc["vulnerabilities"][0]["product_status"]["known_affected"].append("pkg:generic/gone@9")
    v1.write_text(json.dumps(doc))
    v2 = tmp_path / "v2.json"
    assert _run(db, scan, v2, "csaf", "--previous", str(v1)) == 0
    new = json.loads(v2.read_text())
    assert new["document"]["tracking"]["version"] == "2"
    hist = new["document"]["tracking"]["revision_history"]
    assert [h["number"] for h in hist] == ["1", "2"] and "1 removed" in hist[-1]["summary"]
    assert new["document"]["tracking"]["id"] == doc["document"]["tracking"]["id"]


def test_unchanged_statements_keep_timestamps(tmp_path: Path):
    findings, comps = _findings()
    e1, m1 = revise(entries_from_findings(findings, comps), None, None, "2026-02-01T00:00:00Z", "seed")
    text1 = write_document("openvex", e1, m1)
    prev_entries, prev_meta = read_document(json.loads(text1))
    # one statement changes; the others keep the time they were first made
    findings[1]["analysis"] = {"state": "resolved"}  # a real change of status (in_triage would not change it)
    e2, m2 = revise(entries_from_findings(findings, comps), prev_entries, prev_meta, "2026-03-01T00:00:00Z", "seed")
    assert m2["version"] == 2
    by_key = {(e["vulnerability"], e["product"]["id"]): e for e in e2}
    old = {(e["vulnerability"], e["product"]["id"]): e for e in prev_entries}
    same = [k for k in by_key if k in old and content_same(by_key[k], old[k])]
    assert same and all(by_key[k]["timestamp"] == old[k]["timestamp"] for k in same)


def content_same(a, b):
    from firmbom.vex_io import content_of
    return content_of(a) == content_of(b)


# ---- inheritance ---------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("fmt", ["openvex", "csaf"])
def test_inherited_statement_applies_to_same_version(tmp_path: Path, fmt):
    db, scan = _scan(tmp_path, [COMP])
    vex = _stmt_vex(tmp_path / f"prev.{fmt}.json", "not_affected", justification="vulnerable_code_not_present",
                    fmt=fmt)
    out = tmp_path / "r.json"
    assert main(["vulns", str(scan), "--vulndb", str(db), "--vex", str(vex), "-o", str(out)]) == 0
    r = json.loads(out.read_text())
    assert r["summary"]["not_affected"] == 1 and r["summary"]["vulnerabilities"] == 0
    an = r["findings"][0]["analysis"]
    assert an["state"] == "not_affected" and an["justification"] == "code_not_present"
    assert an["source"] == f"vex:{vex.name}" and "vex_not_carried_over" in r and r["vex_not_carried_over"] == []


@pytest.mark.parametrize("fmt", ["openvex", "csaf"])
def test_statement_for_another_version_is_reported_not_applied(tmp_path: Path, fmt):
    db, scan = _scan(tmp_path, [COMP])
    vex = _stmt_vex(tmp_path / f"old.{fmt}.json", "not_affected", version="1.2",
                    purl="pkg:generic/acmelib@1.2", justification="vulnerable_code_not_present", fmt=fmt)
    # the same product name at version 1.2 must not be the component at 1.3
    out = tmp_path / "r.json"
    assert main(["vulns", str(scan), "--vulndb", str(db), "--vex", str(vex), "-o", str(out)]) == 0
    r = json.loads(out.read_text())
    assert r["summary"]["not_affected"] == 0 and r["summary"]["vulnerabilities"] == 1
    assert r["vex_not_carried_over"] and "version" in r["vex_not_carried_over"][0]["reason"]


def test_version_mismatch_is_reported(tmp_path: Path):
    """The same purl with a different version in the statement: not applied, with the reason."""
    db, scan = _scan(tmp_path, [COMP])
    doc = {"@context": "https://openvex.dev/ns/v0.2.0", "@id": "urn:uuid:00000000-0000-5000-8000-000000000002",
           "author": "acme", "timestamp": "2026-01-01T00:00:00Z", "version": 1,
           "statements": [{"vulnerability": {"name": "CVE-2099-0001"}, "status": "not_affected",
                           "justification": "vulnerable_code_not_present",
                           "products": [{"identifiers": {"purl": "pkg:generic/acmelib@1.3"}}, ]}]}
    # the product's version comes from the purl; a purl without a version is "no version in the statement"
    doc["statements"][0]["products"] = [{"identifiers": {"purl": "pkg:generic/acmelib"}}]
    p = tmp_path / "nov.json"
    p.write_text(json.dumps(doc))
    out = tmp_path / "r.json"
    assert main(["vulns", str(scan), "--vulndb", str(db), "--vex", str(p), "-o", str(out)]) == 0
    r = json.loads(out.read_text())
    assert r["summary"]["not_affected"] == 0
    assert r["vex_not_carried_over"] and r["vex_not_carried_over"][0]["reason"]


def test_hash_mismatch_is_not_applied(tmp_path: Path):
    db, scan = _scan(tmp_path, [COMP])
    vex = _stmt_vex(tmp_path / "h.json", "not_affected", justification="vulnerable_code_not_present",
                    hashes={"SHA-256": "cd" * 32})
    out = tmp_path / "r.json"
    assert main(["vulns", str(scan), "--vulndb", str(db), "--vex", str(vex), "-o", str(out)]) == 0
    r = json.loads(out.read_text())
    assert r["summary"]["not_affected"] == 0
    assert any("hash" in x["reason"] for x in r["vex_not_carried_over"])


def test_hash_match_applies(tmp_path: Path):
    db, scan = _scan(tmp_path, [COMP])
    vex = _stmt_vex(tmp_path / "h.json", "not_affected", justification="vulnerable_code_not_present",
                    hashes={"sha256": "ab" * 32})
    out = tmp_path / "r.json"
    assert main(["vulns", str(scan), "--vulndb", str(db), "--vex", str(vex), "-o", str(out)]) == 0
    assert json.loads(out.read_text())["summary"]["not_affected"] == 1


def test_scan_writes_vex_documents_only_when_asked(tmp_path: Path):
    from types import SimpleNamespace

    from firmbom.model import Component
    from firmbom.scan import write_outputs
    findings, _comps = _findings()
    acme = Component(bom_ref="pkg:generic/acmelib@1.3", name="acmelib", version="1.3", type="library",
                     origin="unknown", purl="pkg:generic/acmelib@1.3", cpe=None, hashes={"SHA-256": "ab" * 32})
    root = Component(bom_ref="root", name="image", version=None, type="firmware", origin="unknown")
    res = SimpleNamespace(vulnerabilities={"findings": [{**findings[0], "affects": [acme.bom_ref]}]},
                          components=[acme], root=root, info={}, coverage={})
    out = tmp_path / "o"
    written = write_outputs(res, out, ["openvex", "csaf"])
    assert {"openvex", "csaf"} <= set(written)
    ov = json.loads((out / "vex.openvex.json").read_text())
    assert ov["statements"][0]["products"][0]["identifiers"]["purl"] == "pkg:generic/acmelib@1.3"
    assert ov["statements"][0]["status"] == "affected"
    assert ov["statements"][0]["action_statement"] == "Update to 1.4.2"
    write_outputs(res, out / "again", ["openvex", "csaf"])
    assert (out / "vex.csaf.json").read_bytes() == (out / "again" / "vex.csaf.json").read_bytes()
    only_csaf = write_outputs(res, tmp_path / "d", ["csaf"])
    assert "csaf" in only_csaf and "openvex" not in only_csaf
    assert not (tmp_path / "d" / "vex.openvex.json").exists()


def test_rules_from_entries_require_a_purl():
    rules = rules_from_entries([{"vulnerability": "CVE-1", "status": "under_investigation", "justification": None,
                                 "impact": None, "action": None, "fixed": None,
                                 "product": {"id": "main", "purl": None, "version": None, "hashes": {}}}], "vex:x")
    assert rules[0]["skip_reason"].startswith("the statement names no package URL")


def test_format_needs_vex_out(tmp_path: Path, capsys):
    db, scan = _scan(tmp_path, [COMP])
    assert main(["vulns", str(scan), "--vulndb", str(db), "-f", "csaf"]) == 2
    assert "--vex-out" in capsys.readouterr().err


