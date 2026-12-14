"""CVE fixes a package changelog states: the backports a finished image does record.

Debian-family packages ship ``/usr/share/doc/<pkg>/changelog.Debian.gz``; RPM headers carry CHANGELOGTEXT. Both name
the CVEs a distribution patched into an older release, which an upstream version range cannot show. Where a
distribution security tracker covers the package it decides; this speaks for the packages no tracker covers (vendor
forks, derivatives, Fedora-family images).

A mention is not a fix. A CVE id counts only on a line that states a fix affirmatively (fixed, patched, backported,
a ``.patch`` file, a "SECURITY UPDATE" entry...) and says nothing that withdraws, defers or questions it (reverted,
pending, investigating, not yet fixed...). An id on any withdrawing line is left out wherever else it appears."""

from __future__ import annotations

import re
from collections.abc import Callable

PROPERTY = "firmbom:changelog_cves"
MAX_CVES = 1000
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
# an entry line saying the opposite of "fixed", or that a fix is not in this build yet: it claims nothing
_NOT_A_FIX = re.compile(
    r"(?i)\b(?:revert(?:ed|s|ing)?|not (?:yet )?(?:fixed|affected|vulnerable|applied|included|backported)|unfixed|"
    r"incomplete fix(?:es)? for|partial fix|disable[ds]? the (?:fix|patch)|drop(?:ped|s)? (?:the )?(?:fix|patch)|"
    r"pending|investigat\w*|track(?:ed|ing|s)?|todo|to ?be ?fixed|will (?:be )?(?:fix|patch|address)\w*|"
    r"awaiting|waiting|upcoming|planned|ignored|no[- ]dsa|wont[- ]?fix|won't fix|does not affect|"
    r"regression (?:in|from|introduced))\b")
# a line stating a fix affirmatively
_FIX = re.compile(
    r"(?i)(?:\b(?:fix(?:es|ed)?|patch(?:es|ed)?|backport(?:s|ed)?|address(?:es|ed)?|resolv(?:e|es|ed)|"
    r"correct(?:s|ed)?|mitigat(?:e|es|ed)|prevent(?:s|ed)?|security (?:update|fix)|cherry[- ]pick(?:ed)?)\b|"
    r"\.(?:patch|diff)\b|debian/patches/)")
# a Debian changelog entry header: "pkg (version) dist; urgency=..."
_DEB_HEADER = re.compile(r"^([a-z0-9][a-z0-9+.-]*) \(([^)\s]+)\) [^;\n]*;", re.M)


def _line_ids(text: str) -> tuple[set[str], set[str]]:
    named: set[str] = set()
    denied: set[str] = set()
    for line in text.splitlines():
        ids = {m.group(0).upper() for m in _CVE.finditer(line)}
        if not ids:
            continue
        if _NOT_A_FIX.search(line):
            denied.update(ids)
        elif _FIX.search(line):
            named.update(ids)
    return named, denied


def fixed_cves(text: str) -> list[str]:
    """The CVE ids the changelog affirmatively says were fixed. An id on a line that denies, undoes or defers a fix
    is left out wherever else it appears: the newest statement is not known to be the favourable one."""
    named, denied = _line_ids(text)
    return sorted(named - denied)[:MAX_CVES]


def is_debian_changelog(text: str) -> bool:
    return bool(_DEB_HEADER.search(text[:4096]))


def debian_fixed_cves(text: str, versions: set[str], cmp: Callable[[str, str], int]) -> list[str]:
    """``fixed_cves`` for a Debian-format changelog, tied to the installed package: the newest entry must be one of
    ``versions`` (the binary or source version, a binNMU suffix ignored), and only entries at or below it count.
    A changelog of another release (a shared doc directory, a stale copy) states nothing about this one."""
    heads = list(_DEB_HEADER.finditer(text))
    if not heads:
        return []
    want = {re.sub(r"\+b\d+$", "", v) for v in versions if v}
    top = re.sub(r"\+b\d+$", "", heads[0].group(2))
    if top not in want:
        return []
    named: set[str] = set()
    denied: set[str] = set()
    for i, h in enumerate(heads):
        end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
        n, d = _line_ids(text[h.end():end])
        denied |= d
        if cmp(h.group(2), top) > 0:  # an entry newer than the installed release (out of order): not this build
            continue
        named |= n
    return sorted(named - denied)[:MAX_CVES]
