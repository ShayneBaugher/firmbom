"""Version ordering for distribution trackers, language ecosystems and generic upstream releases."""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Callable, Optional, Union, cast

from packaging.version import InvalidVersion, Version

_Token = Union[int, str]
_Cmp = Callable[[str, str], int]
_PartialCmp = Callable[[str, str], Optional[int]]

_SEMVER = re.compile(
    r"v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)


@lru_cache(maxsize=4096)
def _semver_key(version: str) -> tuple[object, ...] | None:
    m = _SEMVER.fullmatch(version)
    if not m:
        return None
    pre = (m[4] or "").split(".") if m[4] else []
    if any(p.isdigit() and len(p) > 1 and p.startswith("0") for p in pre):
        return None
    # Numeric identifiers sort below alphanumeric ones; the final release sorts above every prerelease.
    return (tuple((len(n), n) for n in m.groups()[:3]), not pre,
            tuple((0, len(p), p) if p.isdigit() else (1, 0, p) for p in pre))


def cmp_semver(a: str, b: str) -> int | None:
    ka, kb = _semver_key(a), _semver_key(b)
    if ka is None or kb is None:
        return None
    return (ka > kb) - (ka < kb)


def cmp_pep440(a: str, b: str) -> int | None:
    try:
        va, vb = Version(a), Version(b)
    except (InvalidVersion, ValueError):
        return None
    return (va > vb) - (va < vb)

# ---------------------------------------------------------------------------------------------------------------
# dpkg (deb-version(7)): [epoch:]upstream[-revision]; "~" sorts before everything, even the end of the string;
# letters sort before non-letters


def _dpkg_order(c: str) -> int:
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _dpkg_part(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        first_diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _dpkg_order(a[i]) if i < len(a) else 0
            bc = _dpkg_order(b[j]) if j < len(b) else 0
            if ac != bc:
                return -1 if ac < bc else 1
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not first_diff:
                first_diff = (a[i] > b[j]) - (a[i] < b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first_diff:
            return first_diff
    return 0


def _dpkg_split(v: str) -> tuple[int, str, str]:
    v = v.strip()
    epoch = 0
    if ":" in v:
        e, rest = v.split(":", 1)
        if e.isdigit():
            epoch, v = int(e), rest
    if "-" in v:
        up, rev = v.rsplit("-", 1)
    else:
        up, rev = v, ""
    return epoch, up, rev


def cmp_dpkg(a: str, b: str) -> int:
    ea, ua, ra = _dpkg_split(a)
    eb, ub, rb = _dpkg_split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _dpkg_part(ua, ub) or _dpkg_part(ra, rb)


# ---------------------------------------------------------------------------------------------------------------
# apk (apk-tools): digits.digits...[letter][_suffix[N]...][-rN]; _alpha < _beta < _pre < _rc < (none) < _cvs <
# _svn < _git < _hg < _p

_APK_SUFFIX = {"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}
_APK_RE = re.compile(r"^(?P<nums>\d+(?:\.\d+)*)(?P<letter>[a-z])?(?P<suffixes>(?:_[a-z]+\d*)*)(?:~[0-9a-f]+)?"
                     r"(?:-r(?P<rel>\d+))?$")


def _apk_key(v: str) -> tuple[list[int], int, list[tuple[int, int]], int] | None:
    m = _APK_RE.match(v.strip())
    if not m:
        return None
    nums = [int(x) for x in m.group("nums").split(".")]
    letter = ord(m.group("letter")) if m.group("letter") else 0
    suffixes = []
    for s in re.findall(r"_([a-z]+)(\d*)", m.group("suffixes") or ""):
        suffixes.append((_APK_SUFFIX.get(s[0], 0), int(s[1]) if s[1] else 0))
    return nums, letter, suffixes, int(m.group("rel") or 0)


def cmp_apk(a: str, b: str) -> int:
    ka, kb = _apk_key(a), _apk_key(b)
    if ka is None or kb is None:
        return cmp_generic(a, b)
    na, nb = ka[0], kb[0]
    for x, y in zip(na, nb):
        if x != y:
            return -1 if x < y else 1
    if len(na) != len(nb):
        return -1 if len(na) < len(nb) else 1
    if ka[1] != kb[1]:
        return -1 if ka[1] < kb[1] else 1
    sa, sb = ka[2], kb[2]
    for xs, ys in zip(sa, sb):
        if xs != ys:
            return -1 if xs < ys else 1
    if len(sa) != len(sb):
        # the side with an extra suffix: a pre-release suffix is older than none, a post-release one newer
        extra = (sa if len(sa) > len(sb) else sb)[min(len(sa), len(sb))]
        older = extra[0] < 0
        longer_is_a = len(sa) > len(sb)
        return (-1 if older else 1) if longer_is_a else (1 if older else -1)
    if ka[3] != kb[3]:
        return -1 if ka[3] < kb[3] else 1
    return 0


# ---------------------------------------------------------------------------------------------------------------
# generic upstream order (NVD and custom ranges): numbers compare as
# numbers; a pre-release word (alpha, beta, rc, pre, dev) after the last number is older than the release, any
# other trailing word or letter ("9.2p1", "1.0.2k", "1.2.3.post1") is newer

_PRE = {"dev": -5, "devel": -5, "snapshot": -5, "a": -4, "alpha": -4, "b": -3, "beta": -3, "pre": -2,
        "preview": -2, "c": -1, "rc": -1, "cr": -1}
# A single letter is a pre-release marker only when a number follows it ("1.0a1", "2.0b3", "1.0c2"); at the
# end of a version it is a patch letter after the release ("1.1.1a", "1.0.2c", "2023c").
_LETTER_PRE = {"a", "b", "c"}
# A pre-release word that is the only marker ("1.0-SNAPSHOT", "2.7-devel", "3.0-beta") also stays pre-release.
_TOKEN = re.compile(r"\d+|[a-z]+")
# Go pseudo-versions: vX.Y.Z-0.yyyymmddhhmmss-<12 hex> (and vX.Y.Z-pre.0.<time>-<hex>) sort before vX.Y.Z.
_GO_PSEUDO = re.compile(r"^(v?\d+\.\d+\.\d+)-(?:[0-9A-Za-z.]*\.)?0\.\d{14}-[0-9a-f]{12}$")
_PSEUDO = "~pseudo"  # a pre-release token below every other


def _tokens(v: str) -> list[_Token]:
    v = v.strip().lower()
    v = re.sub(r"^v(?=\d)", "", v)
    v = v.split("+", 1)[0]  # semver build metadata does not order
    m = _GO_PSEUDO.match(v)
    if m:
        v = re.sub(r"^v", "", m.group(1))
        return [int(t) if t.isdigit() else t for t in _TOKEN.findall(v)] + [_PSEUDO]
    raw = _TOKEN.findall(v)
    out: list[_Token] = []
    for i, t in enumerate(raw):
        if t.isdigit():
            out.append(int(t))
        elif t in _LETTER_PRE and not (i + 1 < len(raw) and raw[i + 1].isdigit()):
            out.append("~post-" + t)  # patch letter: after the release, ordered by the letter
        else:
            out.append(t)
    return out


def _word_rank(t: str) -> int:
    if t == _PSEUDO:
        return -6
    if t.startswith("~post-"):
        return 1
    return _PRE.get(t, 1)


def cmp_generic(a: str, b: str) -> int:
    ta, tb = _tokens(a), _tokens(b)
    for x, y in zip(ta, tb):
        if x == y:
            continue
        if isinstance(x, int) and isinstance(y, int):
            return -1 if x < y else 1
        if isinstance(x, str) and isinstance(y, str):
            rx, ry = _word_rank(x), _word_rank(y)
            if rx != ry:
                return -1 if rx < ry else 1
            x, y = x.removeprefix("~post-"), y.removeprefix("~post-")
            if x == y:
                continue
            return -1 if x < y else 1
        # a number against a word: the number continues the release further ("1.0.1" > "1.0rc1", and
        # "9.2.1" > "9.2p1": a patch letter sits below the next number)
        return -1 if isinstance(x, str) else 1
    if len(ta) == len(tb):
        return 0
    longer, sign = (ta, 1) if len(ta) > len(tb) else (tb, -1)
    nxt = longer[min(len(ta), len(tb))]
    if isinstance(nxt, str) and _word_rank(nxt) < 0:
        return -sign  # "1.0rc1" < "1.0"
    if isinstance(nxt, int) and nxt == 0 and all(t == 0 for t in longer[min(len(ta), len(tb)):]):
        return 0  # "1.0" == "1.0.0"
    return sign


# ---------------------------------------------------------------------------------------------------------------
# rpm (rpmvercmp): [epoch:]version[-release]; alternating digit and letter runs; digits beat letters; "~" sorts
# before everything (even the end), "^" after the end but before anything else


def _rpmvercmp(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        while i < len(a) and not a[i].isalnum() and a[i] not in "~^":
            i += 1
        while j < len(b) and not b[j].isalnum() and b[j] not in "~^":
            j += 1
        ca, cb = a[i:i + 1], b[j:j + 1]
        if ca == "~" or cb == "~":
            if ca != "~":
                return 1
            if cb != "~":
                return -1
            i += 1
            j += 1
            continue
        if ca == "^" or cb == "^":
            if not ca:
                return -1
            if not cb:
                return 1
            if ca != "^":
                return 1
            if cb != "^":
                return -1
            i += 1
            j += 1
            continue
        if not ca or not cb:
            break
        digits = ca.isdigit()
        k, m = i, j
        while k < len(a) and (a[k].isdigit() if digits else a[k].isalpha()):
            k += 1
        while m < len(b) and (b[m].isdigit() if digits else b[m].isalpha()):
            m += 1
        sa, sb = a[i:k], b[j:m]
        if not sb:  # the other side is the other kind of run: a number is newer than letters
            return 1 if digits else -1
        if digits:
            sa, sb = sa.lstrip("0"), sb.lstrip("0")
            if len(sa) != len(sb):
                return 1 if len(sa) > len(sb) else -1
        if sa != sb:
            return 1 if sa > sb else -1
        i, j = k, m
    if i >= len(a) and j >= len(b):
        return 0
    return 1 if i < len(a) else -1


def _rpm_split(v: str) -> tuple[int, str, str]:
    v = v.strip()
    epoch = 0
    if ":" in v:
        e, rest = v.split(":", 1)
        if e.isdigit():
            epoch, v = int(e), rest
    ver, _, rel = v.rpartition("-") if "-" in v else (v, "", "")
    return epoch, ver, rel


def cmp_rpm(a: str, b: str) -> int:
    ea, va, ra = _rpm_split(a)
    eb, vb, rb = _rpm_split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _rpmvercmp(va, vb) or (_rpmvercmp(ra, rb) if ra and rb else 0)


def ecosystem_comparator(scheme: str) -> _PartialCmp | None:
    """The version order implemented for an OSV ecosystem, or None."""
    s = scheme.split(":", 1)[0].lower()
    if s in ("deb", "debian", "ubuntu"):
        return cmp_dpkg
    if s in ("apk", "alpine"):
        return cmp_apk
    if s in ("rpm", "almalinux", "rocky linux", "red hat", "suse", "opensuse"):
        return cmp_rpm
    if s == "pypi":
        return cmp_pep440
    if s in ("npm", "go", "golang", "crates.io", "cargo", "hex", "pub"):
        return cmp_semver
    return None


def comparator(scheme: str) -> _Cmp:
    """The order used to display releases, including generic upstream versions. Always returns -1, 0 or 1: a pair
    the ecosystem order cannot interpret (a non-SemVer npm version) falls back to the generic upstream order, so the
    result is safe to sort with."""
    eco = ecosystem_comparator(scheme)
    if eco is None:
        return cmp_generic
    if eco in (cmp_dpkg, cmp_apk, cmp_rpm):
        return cast(_Cmp, eco)  # these three always return an int

    def total(a: str, b: str) -> int:
        r = eco(a, b)
        return cmp_generic(a, b) if r is None else r
    return total


def compare_ecosystem(a: str, b: str, scheme: str) -> int | None:
    """Compare feed versions only when the ecosystem and both versions can be interpreted."""
    cmp = ecosystem_comparator(scheme)
    if cmp is cmp_dpkg:
        valid = r"(?:[0-9]+:)?[0-9][A-Za-z0-9.+:~\-]*"
    elif cmp is cmp_rpm:
        valid = r"(?:[0-9]+:)?[A-Za-z0-9_.+~^]+(?:-[A-Za-z0-9_.+~^]+)?"
    elif cmp is cmp_apk:
        if not all(v.isascii() and _APK_RE.fullmatch(v) for v in (a, b)):
            return None
        valid = None
    else:
        valid = None
    if cmp is None or (valid and not all(re.fullmatch(valid, v) for v in (a, b))):
        return None
    try:
        return cmp(a, b)
    except ValueError:
        return None
