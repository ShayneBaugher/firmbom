"""Applicability: the step contract, the single place verdicts are derived, and the modes."""

import json
import lzma
from pathlib import Path

import pytest

import firmbom.vulns.kernel.kbuild as kbuild
from firmbom import applic
from firmbom.applic.decide import decide
from firmbom.applic.facts import from_doc
from firmbom.applic.model import Facts, Step
from firmbom.vulns.db import build, open_db
from firmbom.vulns.match import Finding, Subject
from firmbom.applic import match_all
from test_kernel_vex import _data


def test_step_contract():
    s = Step("built", "acme", "does_not_apply", "acme.c is not built", "code_not_present", (("source", "acme.c"),))
    assert s.to_dict() == {"layer": "built", "check": "acme", "result": "does_not_apply",
                           "justification": "code_not_present", "detail": "acme.c is not built",
                           "evidence": [["source", "acme.c"]]}
    assert "justification" not in Step("built", "acme", "unknown", "cannot tell").to_dict()
    for bad in (dict(layer="nope", check="a", result="unknown", detail="x"),
                dict(layer="built", check="a", result="maybe", detail="x"),
                dict(layer="built", check="a", result="does_not_apply", detail="x"),  # ruling out needs a reason
                dict(layer="built", check="a", result="unknown", detail="x", justification="code_not_present"),
                dict(layer="built", check="a", result="does_not_apply", detail="x", justification="because"),
                dict(layer="built", check="a", result="unknown", detail="")):  # and every step its sentence
        with pytest.raises(ValueError):
            Step(**bad)


def _finding(steps):
    f = Finding("CVE-2099-0001", "ref", "acme", "1.0", "nvd")
    f.applicability = [s.to_dict() for s in steps]
    return f


def test_decide_precedence():
    unknown = Step("built", "a", "unknown", "cannot tell")
    applies = Step("built", "b", "applies", "the module is shipped")
    out = Step("built", "c", "does_not_apply", "not built", "code_not_present")
    env = Step("environment", "e", "does_not_apply", "Windows only", "requires_environment")
    cfg = Step("configured", "d", "does_not_apply", "feature is off", "requires_configuration")
    f = _finding([unknown, applies])
    decide(f)
    assert f.analysis is None  # unknown and applies change nothing
    f = _finding([unknown, env, out])
    decide(f)
    assert f.analysis == {"state": "not_affected", "justification": "requires_environment", "detail": "Windows only"}
    f = _finding([cfg])
    decide(f)
    assert f.analysis is None  # configuration can change after release: noted, not counted
    decide(f, trust_configured=True)
    assert f.analysis["justification"] == "requires_configuration"
    f = _finding([cfg, out])
    decide(f)
    assert f.analysis["justification"] == "code_not_present"  # the untrusted layer is skipped, not blocking


def _db(tmp_path: Path):
    nvd = tmp_path / "nvd.json.xz"

    def item(cid, files):
        return {"id": cid, "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": "acme"}],
                "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 7.8,
                                                                              "baseSeverity": "HIGH"}}]},
                "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True,
                                                             "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
                                                             "versionStartIncluding": "5.0",
                                                             "versionEndExcluding": "6.1.60"}]}]}],
                "affected": [{"source": "x", "affectedData": [{"vendor": "Linux", "product": "Linux",
                                                               "programFiles": files}]}]}
    with lzma.open(nvd, "wt", encoding="utf-8") as f:
        json.dump({"cve_items": [item("CVE-2099-1001", ["fs/acmefs/xattr.c"]),
                                 item("CVE-2099-1002", ["fs/acmefs/super.c"])]}, f)
    db = tmp_path / "v.sqlite"
    build(db, nvd=[nvd])
    return open_db(db)


SUBS = [Subject("k", "linux_kernel", "6.1.55", None, "cpe:2.3:o:linux:linux_kernel:6.1.55:*:*:*:*:*:*:*")]
CFG = {"location": "boot/config", "version": "6.1.55", "arch": "arm64", "enabled": ["NET", "ACMEFS"],
       "disabled": ["ACMEFS_XATTR"]}


def test_kernel_config_steps_and_modes(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(kbuild, "_load", _data)
    con = _db(tmp_path)
    r = match_all(con, SUBS, kernel_configs=[CFG])
    by = {f["id"]: f for f in r["findings"]}
    st = by["CVE-2099-1001"]["applicability"]
    assert [(s["layer"], s["check"], s["result"]) for s in st] == [("built", "kernel-config", "does_not_apply")]
    assert st[0]["justification"] == "code_not_present" and "CONFIG_ACMEFS_XATTR" in st[0]["detail"]
    assert ["kernel-config", "boot/config"] in st[0]["evidence"] and ["source", "fs/acmefs/xattr.c"] in st[0]["evidence"]
    # the verdict is the step's: same justification, same sentence
    assert by["CVE-2099-1001"]["analysis"] == {"state": "not_affected", "justification": "code_not_present",
                                              "detail": st[0]["detail"]}
    # evaluated but not ruled out: said so, and the finding stands
    assert by["CVE-2099-1002"]["applicability"][0]["result"] == "unknown" and "analysis" not in by["CVE-2099-1002"]
    assert "applicability" not in r["summary"]  # only the configuration check ruled out: the summary is as before

    # the shipped module is positive evidence the code is there
    r2 = match_all(con, SUBS + [Subject("m", "kmod-acmefs", "6.1.55", None, None)], kernel_configs=[CFG])
    s2 = {f["id"]: f["applicability"][0] for f in r2["findings"]}
    assert s2["CVE-2099-1001"]["result"] == "applies" and "acmefs" in s2["CVE-2099-1001"]["detail"]

    # off: nothing is derived, nothing is recorded
    r3 = match_all(con, SUBS, kernel_configs=[CFG], applicability="off")
    assert all("applicability" not in f and "analysis" not in f for f in r3["findings"])
    assert r3["summary"]["not_affected"] == 0 and r3["summary"]["applicability"] == {"mode": "off", "ruled_out": {}}
    # all: at least what config does
    r4 = match_all(con, SUBS, kernel_configs=[CFG], applicability="all")
    assert r4["summary"]["applicability"]["ruled_out"]["kernel-config"] == 1
    with pytest.raises(ValueError):
        match_all(con, SUBS, applicability="everything")

    # a user's statement wins over a derived verdict
    from firmbom.vulns.vex import load_vex
    vex_doc = {"components": [{"bom-ref": "k", "name": "linux_kernel", "version": "6.1.55"}],
               "vulnerabilities": [{"id": "CVE-2099-1001", "affects": [{"ref": "k"}],
                                    "analysis": {"state": "exploitable", "detail": "confirmed on the bench"}}]}
    vex_path = tmp_path / "acme.cdx.json"
    vex_path.write_text(json.dumps(vex_doc))
    r5 = match_all(con, SUBS, kernel_configs=[CFG], vex=load_vex(vex_path))
    f5 = next(f for f in r5["findings"] if f["id"] == "CVE-2099-1001")
    assert f5["analysis"]["state"] == "exploitable" and f5["applicability"][0]["result"] == "does_not_apply"


def test_default_platform_verdict_stands_and_disagreement_is_recorded():
    # platform evidence that disagrees leaves the finding open (review H7: no suppression on conflicting evidence)
    f = Finding("CVE-2099-9001", "a", "acmelib", "1.0", "nvd")
    f.applicability = [
        {"layer": "environment", "check": "platform-and", "result": "does_not_apply",
         "justification": "requires_environment", "detail": "default verdict"},
        {"layer": "environment", "check": "platform", "result": "applies", "detail": "env table: linux"}]
    decide(f)
    assert f.analysis is None
    assert f.applicability[-1]["check"] == "platform-conflict"
    # alone, the default verdict decides
    h = Finding("CVE-2099-9003", "a", "acmelib", "1.0", "nvd")
    h.applicability = [f.applicability[0]]
    decide(h)
    assert h.analysis["detail"] == "default verdict"
    # without a default verdict, a platform step that rules the finding out decides it
    g = Finding("CVE-2099-9002", "a", "acmelib", "1.0", "nvd")
    g.applicability = [{"layer": "environment", "check": "platform", "result": "does_not_apply",
                        "justification": "requires_environment", "detail": "windows only"}]
    decide(g)
    assert g.analysis == {"state": "not_affected", "justification": "requires_environment", "detail": "windows only"}


def test_run_is_deterministic_and_checks_are_data_free(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(kbuild, "_load", _data)
    con = _db(tmp_path)
    a = json.dumps(match_all(con, SUBS, kernel_configs=[CFG]), sort_keys=True)
    b = json.dumps(match_all(con, list(reversed(SUBS)), kernel_configs=[CFG]), sort_keys=True)
    assert a == b
    # a database from before a check's table existed: the check has nothing to say
    import sqlite3
    con.close()
    rw = sqlite3.connect(tmp_path / "v.sqlite")
    rw.execute("DROP TABLE kfile")
    rw.commit()
    rw.close()
    con = open_db(tmp_path / "v.sqlite")
    r = match_all(con, SUBS, kernel_configs=[CFG])
    assert all("applicability" not in f for f in r["findings"])
    assert applic.run(con, [], Facts()) == {"mode": "standard", "ruled_out": {}}
    assert applic.MODES == ("off", "config", "standard", "all")


def test_facts_from_scan_document():
    f = from_doc({"kernel_configs": [CFG, "junk"], "components": [{"bom_ref": "a", "files": ["/bin/a"]}, {"name": "x"}],
                  "applicability_facts": {"platform": {"os": ["Linux"], "arch": ["MIPS"]}, "kernel_symbols": [{"location": "k"}],
                                          "elf": {"/bin/a": {"imports": ["acme_parse"]}}, "services": "junk"}})
    assert f.kernel_configs == [CFG] and f.component_files == {"a": ["/bin/a"]}
    assert f.platform == {"os": {"linux"}, "arch": {"mips"}} and f.kernel_symbols == [{"location": "k"}]
    assert f.elf["/bin/a"]["imports"] == ["acme_parse"] and f.services == []
    empty = from_doc(None)  # an SBOM from elsewhere
    assert empty.kernel_configs == [] and empty.platform == {} and empty.elf == {}
