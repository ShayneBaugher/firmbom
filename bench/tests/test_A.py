"""Unit tests for the corpus A scorer's matching rules (run from the repository root with pytest)."""

from bench.scorers.A import (classify_baseline, classify_firmbom, name_key, name_matches, version_key)


def test_name_key_rules():
    assert name_key("libcurl4") == name_key("curl")
    assert name_key("OpenSSH") == name_key("openssh")
    assert name_key("py.thon3") == name_key("py-thon")
    assert name_key("lua5.4") == name_key("lua")
    assert name_key("glibc") != name_key("curl")


def test_version_key_strips_epoch_revision_and_suffixes():
    assert version_key("1:1.35.0-4+deb12u1") == version_key("1.35.0")
    assert version_key("2.6.2-1ubuntu3") == version_key("2.6.2")
    assert version_key("3.20.0-r1") == version_key("3.20.0")
    assert version_key("9.2p1") == "9.2p1"
    assert version_key("2.3.1+dfsg1-2") == version_key("2.3.1")
    assert version_key("8.0.4.fc40") == version_key("8.0.4")
    assert version_key(None) is None


def test_name_matches_uses_source_package():
    pkg = {"name": "libssl3", "source": "openssl", "upstream": "3.0.11"}
    assert name_matches(pkg, "openssl")
    assert name_matches(pkg, "libssl3")
    assert not name_matches(pkg, "curl")


PKG = {"name": "curl", "source": "curl", "upstream": "7.88.1"}


def test_ok_when_file_owned_name_and_version_match():
    comps = {"pkg:generic/curl@7.88.1": {"name": "curl", "version": "7.88.1", "licenses": ["curl"]}}
    owner = {"/usr/bin/curl": "pkg:generic/curl@7.88.1"}
    cls, comp = classify_firmbom(PKG, ["/usr/bin/curl"], comps, owner)
    assert cls == "ok" and comp["licenses"] == ["curl"]


def test_headline_does_not_count_a_file_only_a_lead_owns(tmp_path):
    """load_firmbom leaves the leads' files without an owner in the headline: classify_firmbom must not rebuild the
    lead from its purl (it counted lead-owned packages as found until 2026-12-11)."""
    import json

    from bench.scorers import A, _tiers

    lead = {"bom_ref": "pkg:generic/curl@7.88.1", "name": "curl", "version": "7.88.1", "purl": "pkg:generic/curl@7.88.1",
            "properties": {"firmbom:tier": "lead"}}
    (tmp_path / "scan.json").write_text(json.dumps({"components": [lead]}), encoding="utf-8")
    (tmp_path / "tree.jsonl").write_text(json.dumps({"kind": "file", "rel": "usr/bin/curl",
                                                     "component": lead["bom_ref"]}) + "\n", encoding="utf-8")
    comps, owner = A.load_firmbom(tmp_path)
    assert classify_firmbom(PKG, ["/usr/bin/curl"], comps, owner)[0] == "missing"
    _tiers.MODE["leads"] = True
    try:
        comps, owner = A.load_firmbom(tmp_path)
        assert classify_firmbom(PKG, ["/usr/bin/curl"], comps, owner)[0] == "ok"
    finally:
        _tiers.MODE["leads"] = False


def test_unversioned_when_component_has_no_version():
    comps = {"pkg:generic/curl": {"name": "curl", "version": None, "licenses": []}}
    owner = {"/usr/bin/curl": "pkg:generic/curl"}
    assert classify_firmbom(PKG, ["/usr/bin/curl"], comps, owner)[0] == "unversioned"


def test_wrong_version_when_versions_differ():
    comps = {"pkg:generic/curl@7.0.0": {"name": "curl", "version": "7.0.0", "licenses": []}}
    owner = {"/usr/bin/curl": "pkg:generic/curl@7.0.0"}
    assert classify_firmbom(PKG, ["/usr/bin/curl"], comps, owner)[0] == "wrong_version"


def test_misnamed_when_owner_has_other_name():
    comps = {"pkg:generic/wget@1.21": {"name": "wget", "version": "1.21", "licenses": []}}
    owner = {"/usr/bin/curl": "pkg:generic/wget@1.21"}
    assert classify_firmbom(PKG, ["/usr/bin/curl"], comps, owner)[0] == "misnamed"


def test_missing_when_no_component_owns_any_elf_file():
    assert classify_firmbom(PKG, ["/usr/bin/curl"], {}, {})[0] == "missing"


def test_best_class_over_several_owners():
    comps = {"a": {"name": "curl", "version": "1.0", "licenses": []},
             "b": {"name": "curl", "version": "7.88.1", "licenses": []}}
    owner = {"/usr/bin/curl": "a", "/usr/lib/libcurl.so": "b"}
    assert classify_firmbom(PKG, ["/usr/bin/curl", "/usr/lib/libcurl.so"], comps, owner)[0] == "ok"


def test_baseline_matches_name_and_version_only():
    assert classify_baseline(PKG, [("curl", "7.88.1-10+deb12u5")]) == "ok"
    assert classify_baseline(PKG, [("curl", None)]) == "unversioned"
    assert classify_baseline(PKG, [("curl", "7.0")]) == "wrong_version"
    assert classify_baseline(PKG, [("wget", "1.21")]) == "missing"



def test_checksec_agreement_compares_listed_binaries_and_decided_features():
    from bench.scorers.A import checksec_agreement
    readings = {
        "/usr/bin/a": {"nx": "yes", "pie": "no", "relro": "full", "canary": "yes", "fortify-able": "0"},
        "/usr/bin/b": {"nx": "yes", "pie": "yes", "relro": "partial", "canary": "no", "fortify-able": "3",
                       "fortify_source": "no"},
        "/usr/bin/c": {"nx": "yes", "pie": "yes", "relro": "full", "canary": "yes"},  # not listed by firmbom
    }
    scan = {"hardening": {"binaries": [
        {"path": "rootfs-nodb.tar/usr/bin/a", "missing": ["PIE"]},
        {"path": "rootfs-nodb.tar/usr/bin/b", "missing": ["FORTIFY", "partial RELRO"], "unknown": ["canary"]},
    ]}}
    r = checksec_agreement(readings, scan)
    assert r["covered"] == 2 and r["binaries"] == 3
    # a: NX, PIE, RELRO, canary agree (4); b: NX, PIE, RELRO, FORTIFY agree, canary not decided by firmbom (4)
    assert (r["compared"], r["agree"]) == (8, 8)
    scan["hardening"]["binaries"][0]["missing"] = []
    r = checksec_agreement(readings, scan)
    assert r["agree"] == 7 and r["disagreements"][0]["feature"] == "PIE"
