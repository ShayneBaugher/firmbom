"""Unit tests for the corpus F scorer's metric logic on hand-made cases (run from the repository root)."""

import datetime as dt

import pytest

from bench.scorers.F import _baseline_reports, _known_files_args, _metrics, _truth_sets

PKG_A = {"name": "curl", "source": "curl", "version": "7.88.1-10", "upstream": "7.88.1",
         "source_version": "7.88.1-10", "elf_files": ["/usr/bin/curl"]}
PKG_B = {"name": "libcurl4", "source": "curl", "version": "7.88.1-10", "upstream": "7.88.1",
         "source_version": "7.88.1-10", "elf_files": ["/usr/lib/libcurl.so.4"]}
VT = {"source_packages": {"curl": {"version": "7.88.1-10", "affected": ["CVE-1", "CVE-2"],
                                   "unimportant": ["CVE-3"]}}}


def test_truth_sets_exclude_or_include_unimportant():
    assert _truth_sets(VT, PKG_A, False) == ({"CVE-1", "CVE-2"}, {"CVE-3"})
    assert _truth_sets(VT, PKG_A, True) == ({"CVE-1", "CVE-2", "CVE-3"}, set())


def test_recall_precision_and_unimportant_is_neither_tp_nor_fp():
    reports = {"curl": {"CVE-1", "CVE-9"}, "libcurl4": {"CVE-3"}}
    m = _metrics(reports, [PKG_A, PKG_B], VT, False, set())
    # CVE-1 true (curl), CVE-9 false (curl), CVE-3 unimportant: excluded. libcurl4 has no affected CVEs.
    assert m["tp"] == 1 and m["fp"] == 1
    assert m["fn"] == 3  # CVE-2 on curl and CVE-1/CVE-2 on libcurl4 (same source, truth is per package)
    assert abs(m["precision"] - 0.5) < 1e-9


def test_unimportant_counted_when_included_in_truth():
    reports = {"curl": {"CVE-3"}}
    m = _metrics(reports, [PKG_A], VT, True, set())
    assert m["tp"] == 1 and m["fp"] == 0


def test_recent_coverage_uses_recent_set_only():
    reports = {"curl": {"CVE-1"}}
    m = _metrics(reports, [PKG_A], VT, False, {"CVE-1", "CVE-2"})
    assert m["recent_tp"] == 1 and m["recent_fn"] == 1
    assert m["recent_coverage"] == 0.5
    none = _metrics(reports, [PKG_A], VT, False, set())
    assert none["recent_coverage"] is None


def test_baseline_report_matches_by_name_and_installed_or_source_version():
    import json
    import tempfile
    from pathlib import Path

    doc = {"Results": [{"Vulnerabilities": [
        {"VulnerabilityID": "CVE-1", "PkgName": "curl", "InstalledVersion": "7.88.1-10",
         "SrcName": "curl", "SrcVersion": "7.88.1-10"},
        {"VulnerabilityID": "CVE-2", "PkgName": "other", "InstalledVersion": "1.0", "SrcName": "other",
         "SrcVersion": "1.0"},
        {"VulnerabilityID": "GHSA-x", "PkgName": "curl", "InstalledVersion": "7.88.1-10"}]}]}
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "trivy.json"
        p.write_text(json.dumps(doc), encoding="utf-8")
        rep = _baseline_reports("trivy", p, [PKG_A])
    assert rep == {"curl": {"CVE-1"}}


def test_grype_report_uses_artifact_version():
    import json
    import tempfile
    from pathlib import Path

    doc = {"matches": [{"vulnerability": {"id": "CVE-1"},
                        "artifact": {"name": "libcurl4", "version": "7.88.1-10"}}]}
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "grype.json"
        p.write_text(json.dumps(doc), encoding="utf-8")
        rep = _baseline_reports("grype", p, [PKG_B])
    assert rep == {"libcurl4": {"CVE-1"}}
    assert dt.date  # keeps the import used


def test_known_files_argument_follows_the_item_release(tmp_path, monkeypatch):
    monkeypatch.delenv("FIRMBOM_F_KNOWN_FILES_DIR", raising=False)
    assert _known_files_args("debian12-amd64") == []  # unset: the default run is unchanged
    (tmp_path / "debian12.json").write_text("{}", encoding="utf-8")
    (tmp_path / "ubuntu2204.json").write_text("{}", encoding="utf-8")
    monkeypatch.setenv("FIRMBOM_F_KNOWN_FILES_DIR", str(tmp_path))
    assert _known_files_args("debian12-386") == ["--known-files", str(tmp_path / "debian12.json")]
    assert _known_files_args("ubuntu2204-armv7") == ["--known-files", str(tmp_path / "ubuntu2204.json")]
    with pytest.raises(FileNotFoundError):
        _known_files_args("debian13-arm64")  # no database for the release: no silent unscoped run


def test_known_files_argument_takes_several_directories_and_per_architecture_files(tmp_path, monkeypatch):
    import os
    debug, pool = tmp_path / "debug", tmp_path / "pool"
    debug.mkdir()
    pool.mkdir()
    (debug / "debian12.json").write_text("{}", encoding="utf-8")
    (pool / "debian12-i386.json").write_text("{}", encoding="utf-8")
    (pool / "debian12-ppc64el.json").write_text("{}", encoding="utf-8")
    monkeypatch.setenv("FIRMBOM_F_KNOWN_FILES_DIR", f"{debug}{os.pathsep}{pool}")
    assert _known_files_args("debian12-386") == ["--known-files", str(debug / "debian12.json"),
                                                 str(pool / "debian12-i386.json")]
    assert _known_files_args("debian12-ppc64le")[-1] == str(pool / "debian12-ppc64el.json")
    with pytest.raises(FileNotFoundError):
        _known_files_args("debian12-arm64")  # the pool directory has nothing for this architecture
