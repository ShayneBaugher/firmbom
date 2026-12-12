"""The F scorer's tiers (V2/K5): the "affected" tier leaves out a finding marked possibly_affected; the headline keeps it.

Run from the repository root with pytest. Names are invented (acme-libc).
"""

from pathlib import Path

from bench.scorers import F


def _run(monkeypatch, findings: list[dict]):
    scan = {"vulnerabilities": {"findings": findings}}
    monkeypatch.setattr(F._tiers, "load_scan", lambda p: scan)
    monkeypatch.setattr(F, "load_firmbom", lambda run: ({}, {"/usr/lib/libacme.so": "ref-acme"}))
    counted = [{"name": "acme-libc", "source": "acme-libc", "elf_files": ["/usr/lib/libacme.so"]}]
    return counted


def test_affected_tier_leaves_out_possibly_affected(monkeypatch):
    findings = [
        {"id": "CVE-2099-1", "component": "ref-acme", "tier": "affected"},
        {"id": "CVE-2099-2", "component": "ref-acme", "tier": "possibly_affected"},
        {"id": "CVE-2099-3", "component": "ref-acme"},
    ]
    counted = _run(monkeypatch, findings)
    both, _ = F._attributed(Path("unused"), counted)
    affected, _ = F._attributed(Path("unused"), counted, exclude_possible=True)
    assert both["acme-libc"] == {"CVE-2099-1", "CVE-2099-2", "CVE-2099-3"}
    assert affected["acme-libc"] == {"CVE-2099-1", "CVE-2099-3"}


def test_distro_of_reads_the_item_name():
    assert F._distro_of("debian12-amd64") == "debian"
    assert F._distro_of("ubuntu2204-armv7") == "ubuntu"
    assert F._distro_of("alpine3-x86") == "other"
