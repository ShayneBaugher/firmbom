"""Patch presence in the applicability layer: the check's steps, the distribution precedence, and the detector's
per-file judgement on a synthetic pack (no scan, no rootfs, no network)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from firmbom.analyze import code_features as cf
from firmbom.analyze import patch_presence as pp
from firmbom.analyze.detectors import patch_presence as det
from firmbom.applic.checks import patch_presence as check
from firmbom.applic.decide import decide
from firmbom.applic.model import Facts, Step
from firmbom.vulns.match import Finding
from firmbom.core import elf as elfmap

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_patch_presence import AFTER_B, BEFORE_B, _changed, _elf64_object, _pair  # noqa: E402

needs_capstone = pytest.mark.skipif(not cf.HAVE_CAPSTONE, reason="capstone is not installed")
PATH = "usr/lib/acme/libacme.so.1.0"


def _record(decision: str, entry: str = "acme|1.0-2|x86_64", cves=("CVE-2099-0001",)) -> dict:
    return {"entry": entry, "source": "acme", "fixed_in": "1.0-2", "cves": list(cves), "decision": decision,
            "detail": "test detail", "unmatched": []}


def _facts(files: dict) -> Facts:
    f = Facts()
    f.component_files = {"comp-acme": [PATH]}
    f.patch_presence = {"packs": [], "files": files}
    return f


def _finding(source: str = "nvd", cve: str = "CVE-2099-0001") -> Finding:
    return Finding(cve, "comp-acme", "acme", "1.0-1", source)


def test_fix_present_is_a_not_affected_step_in_the_built_layer():
    steps = check.check(None, [_finding()], _facts({PATH: [_record(pp.FIX_PRESENT)]}))
    st = steps[0]
    assert st.layer == "built" and st.result == "does_not_apply" and st.justification == "code_not_present"
    assert ("file", PATH) in st.evidence and ("patch-entry", "acme|1.0-2|x86_64") in st.evidence


def test_affected_applies_and_possibly_is_unknown():
    assert check.check(None, [_finding()], _facts({PATH: [_record(pp.AFFECTED)]}))[0].result == "applies"
    assert check.check(None, [_finding()], _facts({PATH: [_record(pp.POSSIBLY)]}))[0].result == "unknown"
    assert check.check(None, [_finding()], _facts({PATH: [_record(pp.UNKNOWN)]}))[0].result == "unknown"


def test_disagreeing_files_give_unknown():
    files = {PATH: [_record(pp.FIX_PRESENT)], "usr/lib/acme/other.so": [_record(pp.AFFECTED)]}
    f = _facts(files)
    f.component_files["comp-acme"] = [PATH, "usr/lib/acme/other.so"]
    assert check.check(None, [_finding()], f)[0].result == "unknown"


def test_a_distribution_record_is_not_judged_here():
    # the exact distribution version beats any fingerprint: an OSV distribution finding gets no fingerprint step
    assert check.check(None, [_finding(source="Debian:12")], _facts({PATH: [_record(pp.FIX_PRESENT)]})) == {}


def test_a_cve_the_pack_does_not_name_gets_no_step():
    assert check.check(None, [_finding(cve="CVE-2099-0404")], _facts({PATH: [_record(pp.FIX_PRESENT)]})) == {}


def test_a_verdict_already_on_the_finding_is_not_overridden():
    f = _finding()
    f.analysis = {"state": "affected", "justification": None, "detail": "the default verdict"}
    f.applicability.append(check.check(None, [f], _facts({PATH: [_record(pp.FIX_PRESENT)]}))[0].to_dict())
    decide(f)
    assert f.analysis["state"] == "affected"


def test_fix_present_sets_not_affected_when_nothing_preset():
    f = _finding()
    f.applicability.append(check.check(None, [f], _facts({PATH: [_record(pp.FIX_PRESENT)]}))[0].to_dict())
    decide(f)
    assert f.analysis == {"state": "not_affected", "justification": "code_not_present", "detail": f.applicability[0]["detail"]}


def test_facts_from_a_document_carry_the_decisions():
    from firmbom.applic.facts import from_doc
    doc = {"applicability_facts": {"patch_presence": {"packs": [], "files": {PATH: [_record(pp.FIX_PRESENT)]}}}}
    assert from_doc(doc).patch_presence["files"][PATH][0]["decision"] == pp.FIX_PRESENT


def test_the_check_is_in_the_standard_checks():
    from firmbom.applic.checks import STANDARD
    assert check.check in STANDARD


@needs_capstone
def test_detector_judges_a_file_against_an_entry():
    b, a, bf, af = _pair([("acme_parse", BEFORE_B)], [("acme_parse", AFTER_B)])
    fn = _changed(bf, af)[0]
    entry = {"id": "acme|1.0-2|x86_64", "source": "acme", "fixed_in": "1.0-2", "cves": ["CVE-2099-0001"],
             "name_re": r"^libacme\.so\.[0-9.]+$", "machine": a.machine, "bits": a.bits,
             "big_endian": a.big_endian,
             "changed": [{"n": "acme_parse", "b": fn[1].to_dict(), "a": fn[2].to_dict()}]}
    doc = {"format": pp.FORMAT, "entries": [entry]}
    recs = det._judge_file([doc], a, "libacme.so.1.0")
    assert [r["decision"] for r in recs] == [pp.FIX_PRESENT]
    assert det._judge_file([doc], a, "libother.so.1") == []  # the name does not match the entry
    assert [r["decision"] for r in det._judge_file([doc], b, "libacme.so.1.0")] == [pp.AFFECTED]


class _Node:
    def __init__(self, path, size, fmt="elf"):
        self.path, self.size, self.fmt = path, size, fmt


class _View:
    def __init__(self, node, blob):
        self._node, self._blob = node, blob

    def unique_leaf_files(self):
        return {"sha-acme": [self._node]}

    def blob_path(self, node):
        return self._blob


@needs_capstone
def test_detector_end_to_end_on_a_fake_view(tmp_path, monkeypatch):
    b, a, bf, af = _pair([("acme_parse", BEFORE_B)], [("acme_parse", AFTER_B)])
    fn = _changed(bf, af)[0]
    entry = {"id": "acme|1.0-2|x86_64", "source": "acme", "fixed_in": "1.0-2", "cves": ["CVE-2099-0001"],
             "name_re": r"^libacme\.so\.[0-9.]+$", "machine": a.machine, "bits": a.bits,
             "big_endian": a.big_endian,
             "changed": [{"n": "acme_parse", "b": fn[1].to_dict(), "a": fn[2].to_dict()}]}
    pack = tmp_path / "acme-pack.json.xz"
    pack.write_bytes(pp.encode({"format": pp.FORMAT, "entries": [entry]}))
    blob = tmp_path / "libacme.so.1.0"
    raw = _elf64_object([("acme_parse", AFTER_B)])
    blob.write_bytes(raw)
    monkeypatch.setattr(det, "MIN_FILE", 0)
    monkeypatch.setenv(det.PACK_ENV, str(pack))
    facts = type("F", (), {})()
    facts.optional_capabilities, facts.applicability, facts.timing = {}, {}, {}
    det.detect_patch_presence(_View(_Node(PATH, len(raw)), blob), facts)
    store = facts.applicability["patch_presence"]
    assert store["packs"][0]["name"] == "acme-pack.json.xz" and len(store["packs"][0]["sha256"]) == 64
    assert [r["decision"] for r in store["files"][PATH]] == [pp.FIX_PRESENT]
    assert facts.optional_capabilities["patch_presence"]["status"] == "ran"
    assert facts.optional_capabilities["patch_presence"]["files_with_decisions"] == 1


@needs_capstone
def test_detector_reads_no_pack_without_the_environment(monkeypatch):
    monkeypatch.delenv(det.PACK_ENV, raising=False)
    assert det._load_packs() == []


def test_elf_is_parsed_for_the_detector_helpers():
    assert elfmap.parse(_elf64_object([("f", BEFORE_B)])) is not None
