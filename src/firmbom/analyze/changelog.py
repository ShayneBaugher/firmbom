"""CVE fixes a package changelog states: the backports a finished image does record.

Debian-family packages ship ``/usr/share/doc/<pkg>/changelog.Debian.gz``; RPM headers carry CHANGELOGTEXT. Both name
the CVEs a distribution patched into an older release, which an upstream version range cannot show. Where a
distribution security tracker covers the package it decides; this speaks for the packages no tracker covers (vendor
forks, derivatives, Fedora-family images)."""

from __future__ import annotations

import re

PROPERTY = "firmbom:changelog_cves"
MAX_CVES = 1000
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
# an entry line saying the opposite of "fixed": it claims nothing
_NOT_A_FIX = re.compile(r"(?i)\b(?:revert(?:ed|s)?|not (?:yet )?(?:fixed|affected|vulnerable|applied)|unfixed|"
                        r"incomplete fix for|disable[ds]? the (?:fix|patch)|drop(?:ped)? the (?:fix|patch))\b")


def fixed_cves(text: str) -> list[str]:
    """The CVE ids the changelog says were dealt with. An id on a line that denies or undoes a fix is left out
    wherever else it appears: the newest statement is not known to be the favourable one."""
    named: set[str] = set()
    denied: set[str] = set()
    for line in text.splitlines():
        ids = {m.group(0).upper() for m in _CVE.finditer(line)}
        if ids:
            (denied if _NOT_A_FIX.search(line) else named).update(ids)
    return sorted(named - denied)[:MAX_CVES]
