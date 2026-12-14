"""Regulatory evidence (R1-R5): catalogues, evidence rules, reports, SBOM profiles and the release bundle.

All fixtures are synthetic and use invented names (Acme). Nothing here depends on a bench run.
"""

import copy
import json
import xml.etree.ElementTree as ET
import zipfile

import pytest

from firmbom.sbomtools.bundle import MANIFEST, PUBLIC_KEY, SIGNATURE, collect, verify, write_bundle
from firmbom.cli import main
from firmbom.sbomtools.quality import assess_document
from firmbom.regulatory import RULES, Context, build_report, load_all, to_docx, to_html, to_json, validate
from firmbom.regulatory.evidence import MANUAL, MET, NOT_MET, evaluate_control
from firmbom.regulatory.report import write_reports
from firmbom.sbomtools.sbom_profiles import check

MTIME = "1700000000"  # the synthetic input's modification time: the scan's own timestamp
HASH = "ab" * 32


def make_cdx(components=None, *, supplier=True, hashed=True):
    comps = []
    for i, (name, ver) in enumerate(components or [("acme-core", "1.2.3"), ("acme-net", "4.0")]):
        c = {"type": "library", "bom-ref": f"ref{i}", "name": name, "version": ver,
             "purl": f"pkg:generic/{name}@{ver}", "licenses": [{"license": {"id": "MIT"}}]}
        if supplier:
            c["supplier"] = {"name": "Acme Ltd"}
        if hashed:
            c["hashes"] = [{"alg": "SHA-256", "content": HASH}]
        comps.append(c)
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:5a1f0e2c-0000-4000-8000-000000000001",
            "version": 1, "metadata": {"timestamp": "2023-11-14T22:13:20Z",
                                       "tools": {"components": [{"type": "application", "name": "firmbom"}]}},
            "components": comps,
            "dependencies": [{"ref": f"ref{i}", "dependsOn": []} for i in range(len(comps))]}


def make_scan(**sections):
    scan = {
        "root": {"bom_ref": "firmware-image", "name": "acme-gateway", "properties": {"firmbom:input_mtime": MTIME}},
        "components": [{"name": "acme-core", "version": "1.2.3", "hashes": {"SHA-256": HASH}},
                       {"name": "acme-net", "version": "4.0", "hashes": {"SHA-256": HASH}}],
        "info": {"scan_status": "complete", "firmbom_version": "0.1.0"},
    }
    scan.update(sections)
    return scan


def ctx_for(scan, sbom=None, vex=None):
    return Context(scan=scan, scan_sha256="0" * 64, sbom=sbom, sbom_sha256="1" * 64 if sbom else None,
                   vex=vex or [], vex_sha256=["vex.cdx.json sha256=2"] * len(vex or []))


def status_of(rid, ctx):
    return RULES[rid](ctx).status


def kev_finding(state=None):
    f = {"id": "CVE-2026-0001", "name": "acme-core", "version": "1.2.3", "severity": "critical", "kev": True}
    if state:
        f["analysis"] = {"state": state}
    return f


# --- R1: catalogues -------------------------------------------------------------------------------------------

def test_catalogues_load_and_validate():
    cats = load_all()
    assert set(cats) == {"cra", "etsi-en303645", "fda-premarket", "iec62443-4-2", "nist-ssdf"}
    for fid, doc in cats.items():
        assert validate(doc, set(RULES), fid) == []
        assert doc["controls"], fid
        assert doc["source"]["url"].startswith("https://"), fid
        assert doc["review_status"] in ("verified-public-text", "partially-verified"), fid


def test_verification_fields_are_accepted_and_required():
    for fid, doc in load_all().items():
        assert doc["source_version"].strip() and doc["source_url"].startswith("https://"), fid
        for c in doc["controls"]:
            assert isinstance(c["verified"], bool), c["id"]
            assert c["verified_against"].strip(), c["id"]
    doc = copy.deepcopy(load_all()["cra"])
    del doc["controls"][0]["verified"]
    doc["controls"][1]["verified_against"] = " "
    doc["source_version"] = ""
    errs = " | ".join(validate(doc, set(RULES), "bad"))
    for needle in ("verified must be true or false", "verified_against must say", "source_version must be"):
        assert needle in errs, needle


def test_cra_catalogue_covers_every_annex_i_point():
    clauses = {c["clause"] for c in load_all()["cra"]["controls"]}
    part1 = {f"Annex I, Part I, point 2({p})" for p in "abcdefghijklm"}
    part2 = {f"Annex I, Part II, point {n}" for n in range(1, 9)}
    assert part1 | part2 <= clauses, sorted((part1 | part2) - clauses)
    ids = [c["id"] for c in load_all()["cra"]["controls"]]
    assert len(ids) == len(set(ids))


def test_every_manual_control_names_no_rule_and_every_automated_one_names_a_rule():
    for doc in load_all().values():
        for c in doc["controls"]:
            if c["judgement"] == "manual":
                assert c["rules"] == []
            else:
                assert c["rules"], c["id"]
            assert c["manual_evidence"].strip(), c["id"]


def test_validator_rejects_bad_catalogues():
    doc = copy.deepcopy(load_all()["cra"])
    doc["controls"][0]["rules"] = ["no.such.rule"]
    doc["controls"][1]["id"] = doc["controls"][0]["id"]
    doc["controls"][2]["judgement"] = "maybe"
    doc["controls"][3]["judgement"] = "manual"  # manual but still names rules
    doc["source"]["url"] = "http://example.test/insecure"
    doc["unexpected"] = 1
    errs = " | ".join(validate(doc, set(RULES), "bad"))
    for needle in ("unknown rules", "duplicate id", "judgement must be one of", "a manual control names no rules",
                   "https url", "unknown keys"):
        assert needle in errs, needle


def test_validator_rejects_automatic_control_without_a_rule():
    doc = copy.deepcopy(load_all()["nist-ssdf"])
    doc["controls"][0]["judgement"] = "scan"
    doc["controls"][0]["rules"] = []
    assert any("needs at least one rule" in e for e in validate(doc, set(RULES)))


# --- R2: evidence rules, each on synthetic scan.json ----------------------------------------------------------

def test_every_rule_cites_evidence_even_when_the_scan_lacks_the_data():
    empty = ctx_for(make_scan(), sbom=None)
    for rid in RULES:
        out = RULES[rid](empty)
        assert out.evidence, rid
        assert out.status in (MET, NOT_MET, MANUAL, "not_applicable"), rid


def test_kev_open_and_closed():
    assert status_of("vuln.kev_open", ctx_for(make_scan(vulnerabilities={"findings": [kev_finding()]}))) == NOT_MET
    closed = ctx_for(make_scan(vulnerabilities={"findings": [kev_finding("not_affected")]}))
    assert status_of("vuln.kev_open", closed) == MET
    assert status_of("vuln.kev_open", ctx_for(make_scan())) == MANUAL  # matching never ran: not checked


def test_ntia_rule_reports_missing_supplier_and_uses_the_sbom():
    good = make_cdx()
    assert status_of("sbom.ntia_minimum", ctx_for(make_scan(), sbom=good)) == MET
    bad = make_cdx(supplier=False)
    out = RULES["sbom.ntia_minimum"](ctx_for(make_scan(), sbom=bad))
    assert out.status == NOT_MET
    assert any("supplier" in ex for e in out.evidence for ex in e.examples)
    assert status_of("sbom.ntia_minimum", ctx_for(make_scan())) == MANUAL


def test_hashes_rule_needs_sha256_on_every_component():
    scan = make_scan(components=[{"name": "acme-core", "version": "1", "hashes": {"SHA-256": HASH}},
                                 {"name": "acme-net", "version": "2", "hashes": {}}])
    out = RULES["sbom.hashes_present"](ctx_for(scan))
    assert out.status == NOT_MET and "acme-net" in out.evidence[0].examples


def test_config_and_credentials_and_secrets_and_hardening():
    cfg_bad = {"rules": 3, "findings": [{"rule": "CFG-X-1", "path": "etc/x", "severity": "high"}]}
    assert status_of("config.no_high_findings", ctx_for(make_scan(configuration=cfg_bad))) == NOT_MET
    cfg_ok = {"rules": 3, "findings": [{"rule": "CFG-X-2", "path": "etc/y", "severity": "medium"}]}
    assert status_of("config.no_high_findings", ctx_for(make_scan(configuration=cfg_ok))) == MET
    assert status_of("config.no_high_findings", ctx_for(make_scan())) == MANUAL

    cred = {"summary": {"high": 1, "login_accounts": 2}, "findings": [{"severity": "high", "path": "etc/passwd"}]}
    assert status_of("cred.no_default_accounts", ctx_for(make_scan(credentials=cred))) == NOT_MET
    assert status_of("cred.no_default_accounts", ctx_for(make_scan(credentials={"summary": {"high": 0}}))) == MET

    sec = {"findings": [{"kind": "password", "path": "etc/init.d/acme"}], "summary": {"by_kind": {"password": 1}}}
    assert status_of("secrets.none_found", ctx_for(make_scan(secrets=sec))) == NOT_MET
    assert status_of("secrets.none_found", ctx_for(make_scan())) == MANUAL

    prog = {"total": 2, "nx": 2, "relro_full": 2, "pie": 1, "canary": 1}
    assert status_of("hardening.exploit_mitigations", ctx_for(make_scan(hardening={"programs": prog}))) == MET
    weak = {"programs": dict(prog, relro_full=1), "weakest_programs": [{"path": "bin/acme", "missing": ["RELRO"]}]}
    assert status_of("hardening.exploit_mitigations", ctx_for(make_scan(hardening=weak))) == NOT_MET


def test_sbom_presence_and_matching_rules():
    assert status_of("sbom.components_present", ctx_for(make_scan())) == MET
    assert status_of("sbom.components_present", ctx_for(make_scan(components=[]))) == NOT_MET
    assert status_of("sbom.machine_readable", ctx_for(make_scan())) == MANUAL
    assert status_of("sbom.machine_readable", ctx_for(make_scan(), sbom=make_cdx())) == MET
    assert status_of("sbom.machine_readable", ctx_for(make_scan(), sbom={"something": "else"})) == NOT_MET
    assert status_of("vuln.matching_run", ctx_for(make_scan())) == MANUAL
    matched = make_scan(vulnerabilities={"findings": [], "summary": {"components": 2, "findings": 0},
                                         "database": {"kev": "2026.12.01"}})
    out = RULES["vuln.matching_run"](ctx_for(matched))
    assert out.status == MET and "against 1 data sources" in out.summary


def test_triage_remediation_weakness_and_vex_rules():
    unreviewed = {"findings": [kev_finding()], "summary": {}, "remediation": []}
    assert status_of("vuln.unreviewed_high", ctx_for(make_scan(vulnerabilities=unreviewed))) == MANUAL
    reviewed = {"findings": [dict(kev_finding("resolved"))], "summary": {}, "remediation": []}
    assert status_of("vuln.unreviewed_high", ctx_for(make_scan(vulnerabilities=reviewed))) == MET

    rem = {"findings": [], "remediation": [{"name": "acme-core", "version": "1.2.3", "vulnerabilities": 4}]}
    assert status_of("vuln.remediation_available", ctx_for(make_scan(vulnerabilities=rem))) == MANUAL
    rem_fixed = {"findings": [], "remediation": [{"name": "acme-core", "version": "1.2.3", "vulnerabilities": 4,
                                                  "upgrade_to": "1.2.9"}]}
    assert status_of("vuln.remediation_available", ctx_for(make_scan(vulnerabilities=rem_fixed))) == MET

    assert status_of("vex.statements_supplied", ctx_for(make_scan())) == MANUAL
    vex = {"bomFormat": "CycloneDX", "vulnerabilities": [{"id": "CVE-1", "analysis": {"state": "not_affected"}}]}
    assert status_of("vex.statements_supplied", ctx_for(make_scan(), vex=[vex])) == MET
    assert status_of("vex.statements_supplied", ctx_for(make_scan(), vex=[{"vulnerabilities": []}])) == NOT_MET

    assert status_of("weakness.none_found", ctx_for(make_scan(weaknesses={"findings": [{"rule": "W-1"}]}))) == NOT_MET
    assert status_of("weakness.none_found", ctx_for(make_scan(configuration={"rules": 5, "findings": []}))) == MET
    capped = make_scan(configuration={"rules": 5, "findings": []},
                       weaknesses={"findings": [], "analysis": {"binaries_skipped_budget": 3,
                                                                 "skipped_examples": ["fw/usr/bin/acmed"]}})
    assert status_of("weakness.none_found", ctx_for(capped)) == MANUAL


def test_partial_control_with_passing_rules_still_needs_manual_evidence():
    cats = load_all()
    control = next(c for c in cats["cra"]["controls"] if c["id"] == "CRA-P1-1e")
    res = evaluate_control(control, ctx_for(make_scan(credentials={"summary": {"high": 0}})))
    assert res["status"] == MANUAL and res["scan_result"] == MET and res["automated"]
    scan_ctl = next(c for c in cats["cra"]["controls"] if c["id"] == "CRA-P2-1")
    matched = make_scan(vulnerabilities={"findings": [], "summary": {"components": 2}, "remediation": [],
                                         "database": {"kev": "2026.12.01"}})
    res2 = evaluate_control(scan_ctl, ctx_for(matched, sbom=make_cdx()))
    assert res2["status"] == MET
    res3 = evaluate_control(scan_ctl, ctx_for(make_scan(), sbom=make_cdx()))
    assert res3["status"] == MANUAL  # no vulnerability matching: the control is not evidenced
    assert res2["status"] == MET  # a scan-judged control passes on its rules alone
    manual_ctl = next(c for c in cats["cra"]["controls"] if c["id"] == "CRA-P2-3")
    assert evaluate_control(manual_ctl, ctx_for(make_scan()))["status"] == MANUAL


# --- R3: reports ------------------------------------------------------------------------------------------------

def _scan_for_reports():
    scan = make_scan(
        vulnerabilities={"findings": [kev_finding()], "summary": {"components": 2}, "remediation": [],
                         "database": {"kev": "2026.12.01"}},
        credentials={"summary": {"high": 0, "login_accounts": 1}},
        secrets={"findings": [{"kind": "password", "path": "etc/acme.conf"}], "summary": {"by_kind": {"password": 1}}},
        configuration={"rules": 4, "findings": []},
    )
    return scan


def test_reports_are_byte_identical_across_runs(tmp_path):
    ctx = ctx_for(_scan_for_reports(), sbom=make_cdx())
    cat = load_all()["cra"]
    a, b = build_report(cat, ctx), build_report(cat, ctx)
    assert to_json(a) == to_json(b)
    assert to_html(a) == to_html(b)
    assert to_docx(a) == to_docx(b)
    write_reports(a, tmp_path / "one")
    write_reports(b, tmp_path / "two")
    for name in ("compliance-cra.json", "compliance-cra.html", "compliance-cra.docx"):
        assert (tmp_path / "one" / name).read_bytes() == (tmp_path / "two" / name).read_bytes()


def test_report_time_is_the_scan_time_not_the_clock():
    rep = build_report(load_all()["cra"], ctx_for(_scan_for_reports(), sbom=make_cdx()))
    assert rep["generated"] == "2023-11-14T22:13:20Z"  # 1700000000 in UTC
    assert "generated" in to_json(rep)


def test_docx_is_a_valid_zip_with_the_required_parts(tmp_path):
    rep = build_report(load_all()["fda-premarket"], ctx_for(_scan_for_reports(), sbom=make_cdx()))
    path = tmp_path / "r.docx"
    path.write_bytes(to_docx(rep))
    with zipfile.ZipFile(path) as z:
        assert z.testzip() is None
        names = set(z.namelist())
        assert {"[Content_Types].xml", "_rels/.rels", "word/document.xml", "docProps/core.xml"} <= names
        ET.fromstring(z.read("word/document.xml"))  # well-formed WordprocessingML
        assert b"FDA-SBOM-1" in z.read("word/document.xml")


def test_html_is_self_contained_and_escapes_content():
    scan = _scan_for_reports()
    hostile = "<script>alert(1)</script>"
    scan["vulnerabilities"]["findings"] = [dict(kev_finding(), name=hostile)]
    rep = build_report(load_all()["cra"], ctx_for(scan))
    text = to_html(rep)
    assert hostile not in text and "&lt;script&gt;alert(1)&lt;/script&gt;" in text
    for banned in ("<script", "<link", "<img", "src=", "@import"):
        assert banned not in text, banned


def test_every_non_manual_claim_cites_evidence():
    rep = build_report(load_all()["iec62443-4-2"], ctx_for(_scan_for_reports(), sbom=make_cdx()))
    for c in rep["controls"]:
        if c["status"] == MANUAL and not c["automated"]:
            continue
        assert c["automated"], c["id"]
        assert any(r["evidence"] for r in c["rules"]), c["id"]
    appendix_ids = {e["id"] for a in rep["appendix"] for e in a["evidence"]}
    for c in rep["controls"]:
        for r in c["rules"]:
            for e in r["evidence"]:
                assert e["id"] in appendix_ids


def test_cli_compliance_report_writes_each_format(tmp_path):
    scan_dir = tmp_path / "scan"
    scan_dir.mkdir()
    (scan_dir / "scan.json").write_text(json.dumps(_scan_for_reports()), encoding="utf-8")
    (scan_dir / "sbom.cdx.json").write_text(json.dumps(make_cdx()), encoding="utf-8")
    rc = main(["compliance-report", str(scan_dir), "--framework", "cra", "nist-ssdf"])
    assert rc == 0
    out = scan_dir / "compliance"
    assert sorted(p.name for p in out.iterdir()) == sorted(
        f"compliance-{f}.{e}" for f in ("cra", "nist-ssdf") for e in ("json", "html", "docx"))
    rc2 = main(["compliance-report", str(scan_dir), "--framework", "cra", "-o", str(tmp_path / "again")])
    assert rc2 == 0
    assert (tmp_path / "again" / "compliance-cra.json").read_bytes() == (out / "compliance-cra.json").read_bytes()


# --- R4: SBOM profiles ------------------------------------------------------------------------------------------

def test_ntia_profile_agrees_with_quality_assessment():
    for doc in (make_cdx(), make_cdx(supplier=False), make_cdx(hashed=False)):
        assert check(doc, ["ntia"])["profiles"]["ntia"]["status"] == (
            "pass" if assess_document(doc)["meets_ntia_minimum"] else "fail")


def test_failing_checks_carry_field_paths_and_counts():
    res = check(make_cdx(supplier=False), ["ntia", "bsi-tr-03183-2", "cisa-framing"])
    sup = next(c for c in res["profiles"]["ntia"]["checks"] if c["id"] == "ntia:component:supplier")
    assert sup["status"] == "fail" and sup["total"] == 2 and sup["passed"] == 0
    assert sup["failing"][0]["path"] == "components[0].supplier.name"
    assert sup["path"] == "components[].supplier.name"
    for pid in ("bsi-tr-03183-2", "cisa-framing"):
        assert res["profiles"][pid]["status"] == "fail"
    good = check(make_cdx(), ["ntia"])
    assert good["profiles"]["ntia"]["status"] == "pass"


def test_spdx_supplier_document_is_checked_with_spdx_paths():
    spdx = {"spdxVersion": "SPDX-2.3", "documentNamespace": "https://example.test/acme/1",
            "creationInfo": {"created": "2023-11-14T22:13:20Z", "creators": ["Tool: acme-sbom-tool-1"]},
            "packages": [{"SPDXID": "SPDXRef-acme-core", "name": "acme-core", "versionInfo": "1.2.3",
                          "licenseConcluded": "MIT", "checksums": [{"algorithm": "SHA256", "checksumValue": HASH}],
                          "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:generic/acme-core@1.2.3"}]}],
            "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                               "relatedSpdxElement": "SPDXRef-acme-core"}]}
    res = check(spdx, ["ntia"])
    sup = next(c for c in res["profiles"]["ntia"]["checks"] if c["id"] == "ntia:component:supplier")
    assert sup["status"] == "fail" and sup["failing"][0]["path"] == "packages[0].supplier"
    dep = next(c for c in res["profiles"]["ntia"]["checks"] if c["id"] == "ntia:component:dependencies")
    assert dep["status"] == "fail"  # DESCRIBES is not a dependency


def test_cli_supplier_mode_exit_status(tmp_path):
    p = tmp_path / "supplier.cdx.json"
    p.write_text(json.dumps(make_cdx(supplier=False)), encoding="utf-8")
    assert main(["quality", str(p), "--supplier"]) == 4
    q = tmp_path / "complete.cdx.json"
    q.write_text(json.dumps(make_cdx()), encoding="utf-8")
    assert main(["quality", str(q), "--profile", "ntia"]) == 0


# --- R5: release evidence bundle ----------------------------------------------------------------------------------

def _scan_dir(tmp_path):
    d = tmp_path / "scan"
    d.mkdir()
    (d / "scan.json").write_text(json.dumps(_scan_for_reports(), sort_keys=True), encoding="utf-8")
    cdx = make_cdx()
    cdx["vulnerabilities"] = [{"id": "CVE-2026-0001", "analysis": {"state": "not_affected"}}]
    (d / "sbom.cdx.json").write_text(json.dumps(cdx, sort_keys=True), encoding="utf-8")
    return d


def test_bundle_contents_and_manifest_verify(tmp_path):
    files = collect(_scan_dir(tmp_path))
    assert "scan/scan.json" in files and "sbom/sbom.cdx.json" in files and "vex/vex.cdx.json" in files
    assert "reports/compliance-cra.docx" in files and "BUNDLE.json" in files
    out = tmp_path / "b.zip"
    write_bundle(files, out)
    r = verify(out)
    assert r["ok"] and r["signature"] == "absent", r


def test_bundle_is_byte_reproducible(tmp_path):
    d = _scan_dir(tmp_path)
    a = write_bundle(collect(d), tmp_path / "one.zip")
    b = write_bundle(collect(d), tmp_path / "two.zip")
    assert a["sha256"] == b["sha256"]
    with zipfile.ZipFile(tmp_path / "one.zip") as z:
        names = z.namelist()
        assert names == sorted(names)
        assert {i.date_time for i in z.infolist()} == {(1980, 1, 1, 0, 0, 0)}


def test_tampered_bundle_fails_verification(tmp_path):
    files = collect(_scan_dir(tmp_path))
    out = tmp_path / "t.zip"
    write_bundle(files, out)
    with zipfile.ZipFile(out) as z:
        parts = {n: z.read(n) for n in z.namelist()}
    parts["scan/scan.json"] = parts["scan/scan.json"] + b" "
    with zipfile.ZipFile(out, "w") as z:
        for n in sorted(parts):
            z.writestr(n, parts[n])
    r = verify(out)
    assert not r["ok"] and any("hash mismatch: scan/scan.json" in p for p in r["problems"])


def test_signed_bundle_verifies_only_with_the_right_key(tmp_path):
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    key_path = tmp_path / "acme-test.key.pem"
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    other = Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    pub_path = tmp_path / "acme-test.pub.pem"
    pub_path.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                       serialization.PublicFormat.SubjectPublicKeyInfo))
    wrong = tmp_path / "wrong.pub.pem"
    wrong.write_bytes(other)

    out = tmp_path / "signed.zip"
    res = write_bundle(collect(_scan_dir(tmp_path)), out, sign_key=key_path)
    assert res["signed"]
    with zipfile.ZipFile(out) as z:
        assert SIGNATURE in z.namelist() and PUBLIC_KEY in z.namelist() and MANIFEST in z.namelist()
    assert verify(out, pub_path)["signature"] == "valid"
    assert verify(out, wrong)["signature"] == "invalid"
    assert verify(out)["signature"] == "not checked (give --pubkey)"


def test_bundle_rejects_unsafe_paths(tmp_path):
    with pytest.raises(ValueError):
        write_bundle({"../escape.txt": b"x"}, tmp_path / "bad.zip")


def test_bundle_cli_roundtrip(tmp_path):
    d = _scan_dir(tmp_path)
    out = tmp_path / "cli.zip"
    assert main(["bundle", str(d), "-o", str(out)]) == 0
    assert main(["bundle-verify", str(out)]) == 0
