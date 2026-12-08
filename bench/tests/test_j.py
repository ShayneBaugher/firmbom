"""Unit tests for corpus J (bench/scorers/_j_match.py and the scorer's normalisation helpers). Hand-made cases only;
nothing here runs firmbom or builds an item.

Run from the repository root: python -m pytest bench/tests/test_j.py
"""

from bench.scorers import _j_match as m
from bench.scorers import J as jscorer


# ---- normalisation -------------------------------------------------------------------------------------------

def test_norm_cwe_forms():
    assert m.norm_cwe(121) == 121
    assert m.norm_cwe("121") == 121
    assert m.norm_cwe("CWE-121") == 121
    assert m.norm_cwe("CWE121") == 121
    assert m.norm_cwe("cwe 121") == 121
    assert m.norm_cwe("unknown") is None
    assert m.norm_cwe(None) is None
    assert m.norm_cwe(True) is None


def test_path_matches_prefix_and_suffix():
    assert m.path_matches("rootfs.tar/usr/bin/jt-1", "usr/bin/jt-1")
    assert m.path_matches("./usr/bin/jt-1", "usr/bin/jt-1")
    assert m.path_matches("usr/bin/jt-1", "usr/bin/jt-1")
    assert not m.path_matches("rootfs.tar/usr/bin/jt-12", "usr/bin/jt-1")
    assert not m.path_matches("rootfs.tar/usr/bin/xjt-1", "usr/bin/jt-1")


def test_firmbom_feature_names():
    assert m.FIRMBOM_FEATURE["full RELRO"] == "RELRO"
    assert m.FIRMBOM_FEATURE["canary"] == "canary"
    assert m.FIRMBOM_FEATURE["FORTIFY"] == "FORTIFY"
    assert m.FIRMBOM_FEATURE["PIE"] == "PIE"
    assert m.FIRMBOM_FEATURE["NX"] == "NX"
    assert m.feature_of("something else") is None


# ---- checksec readings ------------------------------------------------------------------------------------------

def _ck(**kw):
    base = {"relro": "full", "canary": "yes", "nx": "yes", "pie": "yes", "fortify_source": "no",
            "fortify-able": "0"}
    base.update(kw)
    return base


def test_checksec_missing_maps_each_feature():
    assert m.checksec_missing(_ck(nx="no")) == {"NX"}
    assert m.checksec_missing(_ck(pie="no")) == {"PIE"}
    assert m.checksec_missing(_ck(relro="partial")) == {"RELRO"}
    assert m.checksec_missing(_ck(relro="no")) == {"RELRO"}
    assert m.checksec_missing(_ck(canary="no")) == {"canary"}
    assert m.checksec_missing(_ck()) == set()


def test_checksec_fortify_only_when_fortifiable():
    assert "FORTIFY" not in m.checksec_missing(_ck(**{"fortify-able": "0"}))
    assert "FORTIFY" in m.checksec_missing(_ck(**{"fortify-able": "3", "fortify_source": "no"}))
    assert "FORTIFY" not in m.checksec_missing(_ck(**{"fortify-able": "3", "fortify_source": "yes"}))


def test_checksec_error_reading_gives_nothing():
    assert m.checksec_missing({"error": "boom"}) == set()
    assert m.checksec_compared({"error": "boom"}) == set()
    assert m.checksec_compared({}) == set()


def test_checksec_compared_excludes_fortify_when_not_fortifiable():
    assert m.checksec_compared(_ck(**{"fortify-able": "0"})) == {"NX", "PIE", "RELRO", "canary"}
    assert "FORTIFY" in m.checksec_compared(_ck(**{"fortify-able": "2"}))


# ---- CWE detection --------------------------------------------------------------------------------------------

def _truth(item, path, label, cwe, arch="x86_64"):
    return {"item": item, "path": path, "label": label, "cwe": cwe, "arch": arch}


def test_cwe_metrics_recall_and_fp_rate():
    truth = [_truth("CWE121-x86_64-g1", "usr/bin/a", "bad", 121),
             _truth("CWE121-x86_64-g1", "usr/bin/b", "bad", 121),
             _truth("CWE121-x86_64-g1", "usr/bin/c", "good", 121),
             _truth("CWE121-x86_64-g1", "usr/bin/d", "good", 121)]
    preds = [("CWE121-x86_64-g1", "usr/bin/a", 121), ("CWE121-x86_64-g1", "usr/bin/c", 121)]
    per = m.cwe_metrics(truth, preds)
    d = per["CWE121"]
    assert d["bad"] == 2 and d["bad_detected"] == 1
    assert d["good"] == 2 and d["good_flagged"] == 1
    assert d["recall"] == 0.5
    assert d["fp_rate"] == 0.5
    assert d["meets_bar"] is False


def test_cwe_metrics_other_cwe_prediction_does_not_count():
    truth = [_truth("i", "usr/bin/a", "bad", 121), _truth("i", "usr/bin/g", "good", 121)]
    preds = [("i", "usr/bin/a", 122), ("i", "usr/bin/g", 122)]
    per = m.cwe_metrics(truth, preds)
    assert per["CWE121"]["bad_detected"] == 0
    assert per["CWE121"]["good_flagged"] == 0
    # two (binary, CWE 122) predictions where the truth has only CWE 121
    assert per["_other_cwe_predictions"]["count"] == 2


def test_cwe_metrics_no_predictions_is_zero_recall():
    truth = [_truth("i", "usr/bin/a", "bad", 78), _truth("i", "usr/bin/g", "good", 78)]
    per = m.cwe_metrics(truth, [])
    assert per["CWE78"]["recall"] == 0.0
    assert per["CWE78"]["fp_rate"] == 0.0
    assert m.cwes_meeting_bar(per) == 0


def test_cwes_meeting_bar_counts_and_arch_restriction():
    truth = []
    preds = []
    # CWE78: detected on every bad binary, nothing on good binaries, on x86_64 and mipsel
    for arch in ("x86_64", "mipsel"):
        truth += [_truth("c78", f"usr/bin/bad-{arch}", "bad", 78, arch), _truth("c78", f"usr/bin/good-{arch}", "good", 78, arch)]
        preds += [("c78", f"usr/bin/bad-{arch}", 78)]
    # CWE121: detected only on x86_64
    truth += [_truth("c121", "usr/bin/b", "bad", 121, "x86_64"), _truth("c121", "usr/bin/g", "good", 121, "x86_64"),
              _truth("c121", "usr/bin/b2", "bad", 121, "mipsel"), _truth("c121", "usr/bin/g2", "good", 121, "mipsel")]
    preds += [("c121", "usr/bin/b", 121)]
    per = m.cwe_metrics(truth, preds)
    # CWE78: recall 1.0, fp 0; CWE121: recall 0.5 (one of two bad), fp 0 -> both meet the bar overall
    assert m.cwes_meeting_bar(per) == 2
    # on mipsel only: CWE78 meets it, CWE121 detects nothing there
    assert m.cwes_meeting_bar(per, arches=("mipsel",)) == 1
    assert m.cwes_meeting_bar(per, arches=("armv7hf",)) == 0  # no armv7hf binaries at all


def test_cwe_metrics_fp_budget_bar():
    # 10 good binaries, 1 flagged: fp 0.1 is still inside BAR_FP_RATE (<= 0.10)
    truth = [_truth("i", f"usr/bin/g{n}", "good", 401) for n in range(10)]
    truth += [_truth("i", "usr/bin/b", "bad", 401)]
    preds = [("i", "usr/bin/g0", 401), ("i", "usr/bin/b", 401)]
    per = m.cwe_metrics(truth, preds)
    assert per["CWE401"]["fp_rate"] == 0.1
    assert per["CWE401"]["meets_bar"] is True


# ---- hardening agreement ----------------------------------------------------------------------------------------

def test_hardening_agreement_counts_pairs_and_disagreements():
    truth = [
        {"item": "i", "path": "usr/bin/a", "arch": "x86_64", "checksec": _ck(nx="no", canary="no")},
        {"item": "i", "path": "usr/bin/b", "arch": "x86_64", "checksec": _ck()},
    ]
    # firmbom: a lacks NX and canary; b lacks nothing, but says canary missing (disagreement)
    firm = {("i", "usr/bin/a"): {"NX", "canary"}, ("i", "usr/bin/b"): {"canary"}}
    res = m.hardening_agreement(truth, firm)
    assert res["compared"] == 8  # 4 features per binary (fortify-able is 0 so no FORTIFY)
    assert res["disagree"] == 1
    assert res["agree"] == 7
    assert res["agreement"] == 7 / 8
    dis = res["disagreements"][0]
    assert dis["path"] == "usr/bin/b" and dis["feature"] == "canary"
    assert dis["firmbom_missing"] is True and dis["checksec_missing"] is False


def test_hardening_agreement_program_not_listed_means_nothing_missing():
    truth = [{"item": "i", "path": "usr/bin/a", "arch": "x86_64", "checksec": _ck(nx="no")}]
    res = m.hardening_agreement(truth, {})  # firmbom lists nothing: it misses the missing NX
    assert res["disagree"] == 1
    assert res["disagreements"][0]["feature"] == "NX"


def test_hardening_agreement_empty_is_none():
    res = m.hardening_agreement([], {})
    assert res["compared"] == 0
    assert res["agreement"] is None


# ---- planted flaws -----------------------------------------------------------------------------------------------

CRED = [{"issue": "preset password, weak md5-crypt hash", "user": "root"}]


def test_flaw_found_credentials_by_issue_text():
    flaw = {"channel": "credentials", "expect": {"issue_contains": "password"}}
    assert m.flaw_found(flaw, CRED, set(), {}, [], "img")
    assert not m.flaw_found(flaw, [{"issue": "authorized key present"}], set(), {}, [], "img")
    assert not m.flaw_found(flaw, [], set(), {}, [], "img")


def test_flaw_found_vulnerabilities_substring_on_name_or_purl():
    flaw = {"channel": "vulnerabilities", "expect": {"component": "dnsmasq"}}
    assert m.flaw_found(flaw, [], {"dnsmasq-dhcpv6"}, {}, [], "img")
    assert not m.flaw_found(flaw, [], {"busybox"}, {}, [], "img")
    assert not m.flaw_found({"channel": "vulnerabilities", "expect": {"component": ""}}, [], {""}, {}, [], "img")


def test_flaw_found_hardening_needs_listed_missing_feature_on_path():
    flaw = {"channel": "hardening", "expect": {"path": "pwnable/Intro/stack_bof_01", "missing_any": ["NX", "canary"]}}
    hard = {("img", "DVRF.bin/pwnable/Intro/stack_bof_01"): {"canary"}}
    assert m.flaw_found(flaw, [], set(), hard, [], "img")
    assert not m.flaw_found(flaw, [], set(), {("img", "DVRF.bin/pwnable/Intro/stack_bof_01"): {"PIE"}}, [], "img")
    assert not m.flaw_found(flaw, [], set(), {("other", "DVRF.bin/pwnable/Intro/stack_bof_01"): {"NX"}}, [], "img")


def test_flaw_found_weakness_needs_cwe_and_path():
    flaw = {"channel": "weakness", "expect": {"cwe": "CWE121", "path": "pwnable/Intro/stack_bof_01"}}
    assert m.flaw_found(flaw, [], set(), {}, [("img", "x/pwnable/Intro/stack_bof_01", 121)], "img")
    assert not m.flaw_found(flaw, [], set(), {}, [("img", "x/pwnable/Intro/stack_bof_01", 122)], "img")


def test_flaw_found_channel_none_is_never_found():
    assert not m.flaw_found({"channel": "none", "expect": None}, CRED, {"dnsmasq"}, {}, [], "img")


def test_planted_metrics_counts_only_scored():
    flaws = [{"id": "A", "scored": True, "channel": "credentials"},
             {"id": "B", "scored": True, "channel": "vulnerabilities"},
             {"id": "C", "scored": False, "channel": "none"}]
    pm = m.planted_metrics(flaws, [True, False, True])
    assert pm["scored"] == 2 and pm["found"] == 1
    assert pm["recall"] == 0.5
    assert pm["credentials_scored"] == 1 and pm["credentials_found"] == 1
    assert pm["missed"] == ["B"]


def test_planted_metrics_no_scored_flaws_is_none():
    pm = m.planted_metrics([{"id": "C", "scored": False, "channel": "none"}], [True])
    assert pm["recall"] is None


# ---- false-positive budget ----------------------------------------------------------------------------------------

def test_fp_per_rule_budget():
    res = m.fp_per_rule({"weakness:CWE121": 3, "hardening:canary": 50}, binaries_examined=1000)
    assert res["budget"] == 10.0
    assert res["over_budget"] == {"hardening:canary": 50}
    assert m.fp_per_rule({}, 0)["over_budget"] == {}


# ---- scorer helpers ---------------------------------------------------------------------------------------------

def test_scorer_rel_in_item_strips_archive_name_only():
    assert jscorer._rel_in_item("rootfs.tar/usr/bin/jt-1") == "usr/bin/jt-1"
    assert jscorer._rel_in_item("./usr/bin/jt-1") == "usr/bin/jt-1"


def test_scorer_hardening_missing_normalises_firmbom_names():
    scan = {"hardening": {"binaries": [{"path": "rootfs.tar/usr/bin/a", "missing": ["full RELRO", "canary", "FORTIFY", "odd"]}]}}
    got = jscorer._hardening_missing(scan, "i")
    assert got[("i", "rootfs.tar/usr/bin/a")] == {"RELRO", "canary", "FORTIFY"}


def test_scorer_weakness_preds_reads_optional_section():
    assert jscorer._weakness_preds({}, "i") == []
    scan = {"weaknesses": {"findings": [{"cwe": "CWE-121", "path": "rootfs.tar/usr/bin/a"},
                                        {"cwe": None, "path": "x"}, {"cwe": 78, "path": ""}]}}
    assert jscorer._weakness_preds(scan, "i") == [("i", "usr/bin/a", 121)]


def test_scorer_vuln_components_name_and_purl():
    scan = {"vulnerabilities": {"findings": [
        {"name": "dnsmasq-dhcpv6", "component": "pkg:opkg/openwrt/dnsmasq-dhcpv6@2.73-1"},
        {"name": None, "component": None}]}}
    comps = jscorer._vuln_components(scan)
    assert "dnsmasq-dhcpv6" in comps
    assert "pkg:opkg/openwrt/dnsmasq-dhcpv6@2.73-1" in comps
    assert len(comps) == 2


# ---- configuration channel and per-channel recall (follow-up) -------------------------------------------------

def test_flaw_found_configuration_matches_evidence_path_only():
    flaw = {"channel": "configuration", "expect": {"rule": None}, "evidence": ["etc/config/upnpd"]}
    assert m.flaw_found(flaw, [], set(), {}, [], "img", configuration=[("img", "rootfs.tar/etc/config/upnpd")])
    assert not m.flaw_found(flaw, [], set(), {}, [], "img", configuration=[("img", "etc/config/other")])
    assert not m.flaw_found(flaw, [], set(), {}, [], "img", configuration=[("other", "etc/config/upnpd")])
    assert not m.flaw_found(flaw, [], set(), {}, [], "img")


def test_planted_by_channel_recall_per_channel():
    flaws = [{"id": "A", "scored": True, "channel": "configuration"},
             {"id": "B", "scored": True, "channel": "configuration"},
             {"id": "C", "scored": True, "channel": "weakness"},
             {"id": "D", "scored": False, "channel": "none"}]
    by = m.planted_by_channel(flaws, [True, False, False, True])
    assert by["configuration"] == {"scored": 2, "found": 1, "recall": 0.5, "missed": ["B"]}
    assert by["weakness"]["recall"] == 0.0
    assert "none" not in by
