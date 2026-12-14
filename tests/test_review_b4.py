"""Regression tests for review batch B4: policy gates, resource limits, credentials, secrets and quality."""

from __future__ import annotations

import os
from types import SimpleNamespace

import pytest

from firmbom.audit.compliance import analyze, policy
from firmbom.audit.credentials import accounts
from firmbom.extract.base import Budget, ExtractContext, LimitExceeded, Limits, _dir_reparse_point
from firmbom.sbomtools.quality import assess_document
from firmbom.scan import hardening_violation_count


# ---- H10: the hardening gate counts every binary, not the listed examples ------------------------------------------
def test_hardening_gate_counts_every_binary():
    hardening = {"binaries": [{"path": "bin/acme", "missing": ["NX"]}],  # the list is bounded
                 "missing_combinations": [{"kind": "executable", "missing": ["NX"], "count": 40},
                                          {"kind": "executable", "missing": ["canary"], "count": 7}]}
    assert hardening_violation_count(hardening, ["nx"]) == 40
    assert hardening_violation_count(hardening, ["nx", "canary"]) == 47


# ---- H16: a licence gate sees every category the expression forces; licensed firmware is checked ------------------
def test_policy_category_includes_forced_licences():
    rows = [{"name": "acmelib", "version": "1", "ref": "a", "license": "AGPL-3.0-only AND LicenseRef-acme",
             "category": "unknown"}]
    (hit,) = policy(rows, categories=["network-copyleft"])
    assert "network-copyleft" in hit["reasons"][0]


def test_firmware_with_a_licence_is_analysed():
    res = analyze([{"bom_ref": "fw", "name": "acme-fw", "version": "1", "type": "firmware",
                    "licenses": ["GPL-3.0-only"]},
                   {"bom_ref": "img", "name": "acme-image", "version": "1", "type": "firmware"}], {})
    names = {r["name"] for r in res["components"]} if "components" in res else str(res)
    assert "acme-fw" in names and "acme-image" not in names


# ---- H13: the entry limit holds for implied parent directories -----------------------------------------------------
def test_entry_limit_counts_implied_directories(tmp_path):
    from firmbom.extract.base import BlobStore
    ctx = ExtractContext(BlobStore(tmp_path / "s"), Limits(max_entries_per_container=3), tmp_path / "w")
    with pytest.raises(LimitExceeded):
        ctx.add_dir("a/b/c/d")  # four entries (a, a/b, a/b/c, a/b/c/d) against a limit of three
    assert len(ctx.entries) == 0  # nothing half-added


# ---- M10: a plain directory is not a reparse point ---------------------------------------------------------------
def test_plain_directory_is_not_a_reparse_point(tmp_path):
    d = tmp_path / "d"
    d.mkdir()
    assert _dir_reparse_point(str(d)) is False


# ---- M11: a memory cap that could not be set is reported in every job result ---------------------------------------
def test_failed_memory_cap_is_reported():
    from firmbom.extract import worker
    worker._note_cap(256 << 20, False)
    try:
        assert worker._CAP_FAILED and "256 MiB" in worker._CAP_FAILED
    finally:
        worker._note_cap(0, False)
    assert worker._CAP_FAILED is None


# ---- M9: a package database past the read limit is cut at a record and recorded ---------------------------------
class _Root:
    def __init__(self, text: str):
        self.data = text
        self.label = "/"

    def get(self, path, follow=True):
        return SimpleNamespace(kind="file", size=len(self.data), path=path)

    def text(self, path, limit):
        return self.data[:limit]


def test_truncated_package_database_is_recorded():
    from firmbom.analyze.detectors._util import read_records
    db = "Package: acme-one\nVersion: 1\n\nPackage: acme-two\nVersion: 2\n\nPackage: acme-thr"
    facts = SimpleNamespace(errors=[])
    text = read_records(_Root(db), "/var/lib/dpkg/status", facts, limit=60)
    assert text.endswith("\n\n") and "acme-thr" not in text
    assert facts.errors and "later packages are missing" in facts.errors[0]["error"]
    facts.errors.clear()
    assert read_records(_Root(db), "/var/lib/dpkg/status", facts) == db and not facts.errors


# ---- M13: one malformed account does not lose the rest -----------------------------------------------------------
def test_non_ascii_uid_is_not_a_crash():
    passwd = "root:x:0:0:root:/root:/bin/sh\nacme:x:\u00b2:0::/home/acme:/bin/sh\nops:x:12:0::/:/bin/false\n"
    out = accounts(passwd, "root:*:1::::::\nacme:$6$rounds=junk$salt$hash:1::::::\n")
    assert [a["user"] for a in out] == ["root", "acme", "ops"]
    assert out[1]["uid"] is None and out[1]["default_password"] is False


# ---- M14: eligibility is per path, not per first path of the content ----------------------------------------------
def test_secret_reported_for_the_eligible_copy(tmp_path):
    from firmbom.audit.secrets import overview
    key = ("gh=" + "ghp" + "_" + "Q7XK3MZPB2WLNR5T" * 2 + "abcD\n").encode()  # built at run time: no literal token
    nodes = [SimpleNamespace(path="/a/manual.pdf", size=len(key)), SimpleNamespace(path="/z/etc/acme.conf",
                                                                                     size=len(key))]

    class View:
        def unique_leaf_files(self):
            return {"h": nodes}

        def read(self, node, limit):
            return key[:limit]

    res = overview(View())
    paths = {f["path"] for f in res["findings"]}
    assert "/z/etc/acme.conf" in paths and "/a/manual.pdf" not in paths
    assert res["summary"]["findings_total"] == len(res["findings"])


# ---- L4: follow=False sees the final link itself -------------------------------------------------------------------
def test_get_without_follow_returns_the_link():
    from firmbom.analyze.view import FsRoot
    idx = {"/": SimpleNamespace(kind="dir"), "/lib": SimpleNamespace(kind="symlink", link_target="usr/lib"),
           "/usr": SimpleNamespace(kind="dir"), "/usr/lib": SimpleNamespace(kind="dir"),
           "/usr/lib/libacme.so": SimpleNamespace(kind="symlink", link_target="libacme.so.1"),
           "/usr/lib/libacme.so.1": SimpleNamespace(kind="file", link_target=None)}
    root = FsRoot.__new__(FsRoot)
    root._index = idx
    assert root.get("/lib/libacme.so", follow=False).kind == "symlink"
    assert root.get("/lib/libacme.so").kind == "file"


# ---- M19: only dependency relationships between packages earn dependency credit -----------------------------------
def test_spdx_provenance_relationship_is_not_a_dependency():
    def doc(rel):
        return {"spdxVersion": "SPDX-2.3", "creationInfo": {"creators": ["Tool: acme"], "created": "2099-01-01T00:00:00Z"},
                "packages": [{"SPDXID": "SPDXRef-a", "name": "acme-a", "versionInfo": "1"},
                             {"SPDXID": "SPDXRef-b", "name": "acme-b", "versionInfo": "1"}],
                "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                                   "relatedSpdxElement": "SPDXRef-a"},
                                  {"spdxElementId": "SPDXRef-a", "relationshipType": rel,
                                   "relatedSpdxElement": "SPDXRef-b"}]}

    def dep_score(rel):
        r = assess_document(doc(rel))
        return [f for f in r["fields"] if f["field"] == "dependencies"][0] if "fields" in r else r

    assert dep_score("GENERATED_FROM") != dep_score("DEPENDS_ON")
