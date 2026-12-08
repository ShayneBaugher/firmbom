"""Corpus B matching rules (independent of firmbom).

Name rule
  Two names match when, after lower-casing and mapping ``_`` and ``.`` to ``-``, they are equal, or are equal
  once a leading ``lib`` is removed from both (``libcurl`` == ``curl``, ``libc`` == ``libc``).
  A truth package has two names: its package name and, for OpenWrt, the basename of its feed ``Source``
  path (``libc`` -> ``toolchain/musl`` -> ``musl``). Either may match the firmbom component name.

Version rule (``upstream_version``)
  Applied to both sides with the same function:
  1. drop an epoch (``N:``);
  2. drop a trailing release suffix (``-r12`` or ``-12``, OpenWrt and Debian style);
  3. drop a git snapshot marker and everything after it: ``~<hex>``, ``+git...``, ``-git...``, ``_git...``,
     and a trailing ``-g<hex>``;
  4. drop a trailing ``-<YYYY-MM-DD>-<hex>`` git date-and-hash (keeps the date only if the version is nothing else).
  Versions equal after this rule are the same upstream version.

Classification of a truth package with at least one ELF file (``classify``)
  ok            an owning component (owner of one of its ELF files) has a matching name and the same upstream version
  unversioned   an owner has a matching name and firmbom reports no version
  wrong_version an owner has a matching name and a different upstream version
  misnamed      owners exist, none has a matching name
  missing       no firmbom component owns any of its ELF files
"""

from __future__ import annotations

import re

OK, UNVERSIONED, WRONG_VERSION, MISNAMED, MISSING = "ok", "unversioned", "wrong_version", "misnamed", "missing"
RANK = {OK: 0, UNVERSIONED: 1, WRONG_VERSION: 2, MISNAMED: 3, MISSING: 4}


def norm_name(name: str) -> str:
    n = (name or "").strip().lower().replace("_", "-").replace(".", "-")
    return n


def name_keys(name: str) -> set[str]:
    """The name and its ``lib``-less form, both normalised."""
    n = norm_name(name)
    keys = {n}
    if n.startswith("lib") and len(n) > 3:
        keys.add(n[3:])
    return keys


def names_match(a: str, b: str) -> bool:
    if not a or not b:
        return False
    return bool(name_keys(a) & name_keys(b))


_EPOCH = re.compile(r"^\d+:")
_GIT_TILDE = re.compile(r"~[0-9a-fA-F]{6,40}$")
_GIT_TAIL = re.compile(r"[+_-]git[-0-9A-Za-z.]*$")
_GIT_HASH = re.compile(r"-g[0-9a-fA-F]{6,40}$")
_DATE_HASH = re.compile(r"(^|-)(\d{4}-\d{2}-\d{2})-[0-9a-fA-F]{6,40}$")
_RELEASE = re.compile(r"-r?\d+$")


def upstream_version(v: str | None) -> str:
    if not v:
        return ""
    s = v.strip()
    s = _EPOCH.sub("", s)
    s = _RELEASE.sub("", s)          # 1.2.5-r4 -> 1.2.5 ; 2024.10.16~38eccbb1-r1 -> 2024.10.16~38eccbb1
    s = _GIT_TILDE.sub("", s)        # 2024.10.16~38eccbb1 -> 2024.10.16
    s = _DATE_HASH.sub(r"\1\2", s)   # 2024-01-02-abcdef12 -> 2024-01-02 ; 1.0-2024-01-02-abcdef12 -> 1.0-2024-01-02
    s = _GIT_HASH.sub("", s)         # 1.2-g1a2b3c4 -> 1.2
    s = _GIT_TAIL.sub("", s)         # 1.0+git20200101 -> 1.0
    return s


def versions_match(firmbom_version: str | None, truth_version: str | None) -> bool:
    fv = upstream_version(firmbom_version)
    tv = upstream_version(truth_version)
    return bool(fv) and fv == tv


def classify(truth_names: list[str], truth_version: str, owners: list[tuple[str, str]]) -> str:
    """``owners`` are (component name, component version) pairs of every firmbom component that owns one of the
    package's ELF files. Returns the best (lowest rank) outcome."""
    if not owners:
        return MISSING
    best = MISNAMED
    for cname, cver in owners:
        if not any(names_match(cname, t) for t in truth_names):
            continue
        if not cver:
            cand = UNVERSIONED
        elif versions_match(cver, truth_version):
            cand = OK
        else:
            cand = WRONG_VERSION
        if RANK[cand] < RANK[best]:
            best = cand
    return best
