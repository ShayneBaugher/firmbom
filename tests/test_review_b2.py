"""Regression tests for review batch B2: no suppression on partial, conflicting or unscoped evidence."""

from __future__ import annotations

import gzip
import json

from firmbom import applic
from firmbom.analyze.changelog import debian_fixed_cves, fixed_cves
from firmbom.analyze.detectors.kernel_config import config_record, find_ikconfig
from firmbom.applic.checks import build_features, patch_presence
from firmbom.applic.decide import decide
from firmbom.applic.model import Facts
from firmbom.output.vulns import cdx_vulnerabilities
from firmbom.vulns.match import Finding, Subject, image_os_families
from firmbom.vulns.vex import _yocto_rules, apply_vex, load_vex
from firmbom.vulns.versions import cmp_dpkg


# ---- H3: a changelog mention is not a fix -----------------------------------------------------------------------
def test_changelog_mention_without_a_fix_statement_claims_nothing():
    assert fixed_cves("  * Investigating CVE-2099-1234, patch pending") == []
    assert fixed_cves("  * Tracking CVE-2099-1235 upstream") == []
    assert fixed_cves("  * CVE-2099-1236 mentioned in passing") == []
    assert fixed_cves("  * Fix CVE-2099-1237: overflow in acme_parse()") == ["CVE-2099-1237"]
    assert fixed_cves("  * debian/patches/CVE-2099-1238.patch: bounds check") == ["CVE-2099-1238"]
    # a later withdrawal anywhere wins
    assert fixed_cves("  * Fix CVE-2099-1239\n  * Revert fix for CVE-2099-1239") == []


def _deb_changelog(top: str) -> str:
    return (f"acmelib ({top}) unstable; urgency=medium\n\n  * Fix CVE-2099-2001 (overflow).\n\n"
            f" -- Acme Maintainer <dev@example.com>  Mon, 01 Jan 2099 00:00:00 +0000\n\n"
            "acmelib (1.0-1) unstable; urgency=medium\n\n  * Backport fix for CVE-2099-2000.\n\n"
            " -- Acme Maintainer <dev@example.com>  Mon, 01 Jan 2098 00:00:00 +0000\n")


def test_debian_changelog_is_tied_to_the_installed_release():
    text = _deb_changelog("1.0-2")
    assert debian_fixed_cves(text, {"1.0-2"}, cmp_dpkg) == ["CVE-2099-2000", "CVE-2099-2001"]
    assert debian_fixed_cves(text, {"1.0-2+b1"}, cmp_dpkg) == ["CVE-2099-2000", "CVE-2099-2001"]  # binNMU
    # a changelog of another release (a shared doc directory) says nothing about this package
    assert debian_fixed_cves(text, {"1.0-1"}, cmp_dpkg) == []


# ---- H7: applicability off is a raw assessment; platform evidence that disagrees keeps the finding ----------------
def test_distro_ids_map_to_known_families_only():
    assert image_os_families([], ["freebsd"]) == {"freebsd"}
    assert image_os_families([], ["debian"]) == {"linux"}
    assert image_os_families([], ["acme-os"]) == set()
    assert image_os_families([], ["android"]) == {"android", "linux"}


def _f(cid="CVE-2099-3000", **kw) -> Finding:
    return Finding(cid, kw.pop("component", "c1"), kw.pop("name", "acmelib"), kw.pop("version", "1.0"), "nvd", **kw)


def _platform_step(result: str, check: str = "platform-and") -> dict:
    st = {"layer": "environment", "check": check, "result": result, "detail": f"{check} says {result}"}
    if result == "does_not_apply":
        st["justification"] = "requires_environment"
    return st


def test_platform_verdict_is_not_made_when_applicability_is_off():
    f = _f(applicability=[_platform_step("does_not_apply")])
    applic.run(None, [f], Facts(), "off")
    assert f.analysis is None
    g = _f(applicability=[_platform_step("does_not_apply")])
    applic.run(None, [g], Facts(), "config")
    assert g.analysis and g.analysis["state"] == "not_affected"


def test_conflicting_platform_evidence_leaves_the_finding_open():
    f = _f(applicability=[_platform_step("does_not_apply"), _platform_step("applies", "platform")])
    decide(f)
    assert f.analysis is None
    assert any(st["check"] == "platform-conflict" for st in f.applicability)


# ---- M6: the CycloneDX aggregate does not depend on finding order -------------------------------------------------
def test_cyclonedx_status_is_order_independent():
    undecided = {"id": "CVE-2099-4000", "component": "a", "name": "acmelib", "version": "", "source": "nvd",
                 "candidate_versions": ["1.0", "1.1"], "affects": ["a"]}
    closed = {"id": "CVE-2099-4000", "component": "b", "name": "acmelib", "version": "1.2", "source": "nvd",
              "affects": ["b"], "analysis": {"state": "not_affected", "justification": "code_not_present",
                                             "detail": "checked"}}
    one = cdx_vulnerabilities([undecided, closed])
    two = cdx_vulnerabilities([closed, undecided])
    assert one[0]["analysis"] == two[0]["analysis"]
    assert one[0]["analysis"]["state"] == "in_triage"
    # a repeated reference keeps every distinct version row
    rows = cdx_vulnerabilities([{**closed, "analysis": None, "version": "1.2"},
                                {**closed, "analysis": None, "version": "1.3"}])
    (aff,) = rows[0]["affects"]
    assert [v["version"] for v in aff["versions"]] == ["1.2", "1.3"]


# ---- H2: a carried decision must be tied to this build -------------------------------------------------------------
def _cdx_vex(tmp_path, component: dict, state="not_affected"):
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [component],
           "vulnerabilities": [{"id": "CVE-2099-5000", "affects": [{"ref": component["bom-ref"]}],
                                "analysis": {"state": state, "justification": "code_not_present"}}]}
    p = tmp_path / "vex.cdx.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    return load_vex(p)


def test_cyclonedx_decision_is_not_carried_to_a_different_build(tmp_path):
    comp = {"bom-ref": "c1", "name": "acmelib", "version": "1.0", "purl": "pkg:generic/acmelib@1.0",
            "hashes": [{"alg": "SHA-256", "content": "aa" * 32}]}
    rules = _cdx_vex(tmp_path, comp)
    subj = Subject("c1", "acmelib", "1.0", "pkg:generic/acmelib@1.0", None, hashes={"SHA-256": "bb" * 32})
    findings, skipped = [_f("CVE-2099-5000")], []
    assert apply_vex(findings, rules, {"c1": subj}, skipped=skipped) == 0
    assert findings[0].analysis is None and "hash" in skipped[0]["reason"]
    same = Subject("c1", "acmelib", "1.0", "pkg:generic/acmelib@1.0", None, hashes={"SHA-256": "aa" * 32})
    findings = [_f("CVE-2099-5000")]
    assert apply_vex(findings, rules, {"c1": same}) == 1 and findings[0].analysis["state"] == "not_affected"


def test_bare_cyclonedx_reference_cannot_suppress(tmp_path):
    rules = _cdx_vex(tmp_path, {"bom-ref": "c1", "name": "acmelib"})
    subj = Subject("c1", "acmelib", "1.0", None, None)
    findings, skipped = [_f("CVE-2099-5000")], []
    assert apply_vex(findings, rules, {"c1": subj}, skipped=skipped) == 0
    assert skipped and "no version" in skipped[0]["reason"]


def test_yocto_ignored_keeps_its_reason_and_version():
    doc = {"package": [{"name": "acmelib", "version": "1.0", "issue": [
        {"id": "CVE-2099-6000", "status": "Ignored", "detail": "not-applicable-config"},
        {"id": "CVE-2099-6001", "status": "Ignored", "detail": "upstream-wontfix"}]}]}
    rules = {r["id"]: r for r in _yocto_rules(doc, "cve-summary.json")}
    assert rules["CVE-2099-6000"]["analysis"]["state"] == "not_affected"
    assert rules["CVE-2099-6000"]["analysis"]["justification"] == "requires_configuration"
    assert rules["CVE-2099-6001"]["analysis"]["state"] == "in_triage"
    subj = Subject("c1", "acmelib", "2.0", None, None)
    findings, skipped = [_f("CVE-2099-6000", version="2.0")], []
    assert apply_vex(findings, list(rules.values()), {"c1": subj}, skipped=skipped) == 0
    assert "recipe version" in skipped[0]["reason"]
    ok = Subject("c1", "acmelib", "1.0-r0", None, None)
    findings = [_f("CVE-2099-6000", version="1.0-r0")]
    assert apply_vex(findings, list(rules.values()), {"c1": ok}) == 1


# ---- H4: a grouped finding is ruled out only when every copy shows the evidence -----------------------------------
def test_feature_check_needs_every_grouped_copy(monkeypatch):
    monkeypatch.setattr(build_features, "load", lambda: {"busybox": {
        "what": "applet", "min_features": 3, "rules": {"CVE-2099-7000": {"needs": ["acmeapplet"]}}}})
    f = _f("CVE-2099-7000", component="bb1", affects=["bb1", "bb2"])
    facts = Facts(features={"bb1": {"busybox": {"ash", "ls", "cat", "echo"}}})
    (st,) = build_features.check(None, [f], facts).values()
    assert st.result == "unknown"
    facts.features["bb2"] = {"busybox": {"ash", "ls", "cat"}}
    (st,) = build_features.check(None, [f], facts).values()
    assert st.result == "does_not_apply"


def test_patch_presence_needs_every_grouped_copy():
    from firmbom.analyze import patch_presence as pp
    rec = {"decision": pp.FIX_PRESENT, "entry": "acme-fix-1", "detail": "fixed form", "cves": ["CVE-2099-7100"]}
    facts = Facts(component_files={"a": ["lib/a.so"], "b": ["lib/b.so"]},
                  patch_presence={"files": {"lib/a.so": [rec]}})
    f = _f("CVE-2099-7100", component="a", affects=["a", "b"])
    (st,) = patch_presence.check(None, [f], facts).values()
    assert st.result == "unknown"
    facts.patch_presence["files"]["lib/b.so"] = [rec]
    (st,) = patch_presence.check(None, [f], facts).values()
    assert st.result == "does_not_apply"


# ---- H5: a partial kernel configuration proves no option absent ---------------------------------------------------
def _full_config(n: int = 250) -> bytes:
    lines = ["#", "# Automatically generated file; DO NOT EDIT.", "# Linux/arm 5.10.0 Kernel Configuration", "#"]
    lines += [f"CONFIG_ACME_OPT{i}=y" for i in range(n)]
    return ("\n".join(lines) + "\n").encode()


def test_kernel_config_completeness_needs_a_whole_generated_config(tmp_path):
    assert config_record(_full_config(), "boot/config")["complete"] is True
    assert config_record(_full_config(30), "boot/config")["complete"] is False  # too few options: a fragment
    assert config_record(_full_config(), "boot/config", intact=False)["complete"] is False
    gz = gzip.compress(_full_config())
    k = tmp_path / "Image"
    k.write_bytes(b"\0" * 64 + b"IKCFG_ST" + gz[: len(gz) // 2] + b"\0" * 64)  # truncated stream, no end marker
    found = find_ikconfig(k)
    assert found and found[0][2] is False
    k.write_bytes(b"\0" * 64 + b"IKCFG_ST" + gz + b"IKCFG_ED" + b"\0" * 64)
    assert find_ikconfig(k)[0][2] is True
