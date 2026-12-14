"""Whether a version is inside a feed's affected ranges: OSV events, CVE List V5 (CNA) blocks and NVD CPE
criteria, and the lower bounds and range texts findings report."""

from __future__ import annotations

import re
from functools import cmp_to_key
from typing import Any, Iterable

from ..core.vercmp import cmp_generic, cmp_semver


_ANY = ("*", "")


def _upstream_release(version: str, *, semver: bool = False) -> bool:
    numbered = r"v?[0-9]{1,8}(?:\.[0-9]{1,8})*(?:[a-z]|p[0-9]+|[-_.]?(?:alpha|beta|rc|pre|dev)[.0-9]*)?"
    return bool(re.fullmatch(numbered, version, re.I) or (semver and cmp_semver(version, version) == 0))


def _range_text(ranges: list[dict], versions: list[str]) -> str:
    """An advisory's stated range as text for the reader (the events in the order the record lists them)."""
    parts = []
    for r in ranges:
        start = None
        for ev in r.get("events") or []:
            if not isinstance(ev, dict):
                continue
            if "introduced" in ev:
                start = str(ev["introduced"])
            elif "fixed" in ev:
                parts.append(f"[{start or '0'}, {ev['fixed']})")
                start = None
            elif "last_affected" in ev:
                parts.append(f"[{start or '0'}, {ev['last_affected']}]")
                start = None
            elif "limit" in ev:
                parts.append(f"< {ev['limit']}")
        if start is not None:
            parts.append(f"[{start}, ...)")
    if versions:
        parts.append("versions " + ", ".join(str(v) for v in versions[:5]) + (" ..." if len(versions) > 5 else ""))
    return "; ".join(parts) or "no range"


def _cpe_range(cv: str, upd: str, vsi, vse, vei, vee) -> str:
    cv = (cv or "").replace("\\", "")
    upd = (upd or "").replace("\\", "")
    if cv not in _ANY and cv != "-":
        return f"= {cv}" + (upd if upd not in _ANY and upd != "-" else "")
    lo = f">= {vsi}" if vsi else (f"> {vse}" if vse else "")
    hi = f"<= {vei}" if vei else (f"< {vee}" if vee else "")
    return " ".join(x for x in (lo, hi) if x) or "all versions"


def _osv_intervals(events: list[dict], cmp) -> list[tuple[str, str, str | None]] | None:
    """Read each OSV interval, keeping its endpoint kind and list order."""
    intervals = []
    start = previous = None
    if not events:
        return None
    for event in events:
        if not isinstance(event, dict) or len(event) != 1:
            return None
        kind, value = next(iter(event.items()))
        if not isinstance(value, str) or not value or kind not in ("introduced", "fixed", "last_affected", "limit"):
            return None
        if kind == "introduced" and value == "0":
            if previous is not None:
                return None
        elif cmp(value, value) is None or (previous not in (None, "0") and cmp(value, previous) in (None, -1)):
            return None
        if kind == "introduced":
            if start is not None:
                return None
            start = value
        elif start is None:
            return None
        else:
            intervals.append((start, kind, value))
            start = None
        previous = value
    if start is not None:
        intervals.append((start, "", None))
    return intervals


def _osv_affected(version: str, ranges: list[dict], versions: list[str], cmp) -> tuple[bool | None, str | None]:
    return _osv_assessment(version, ranges, versions, cmp)[:2]


def _osv_assessment(version: str, ranges: list[dict], versions: list[str], cmp) -> tuple[bool | None, str | None, bool]:
    """Match the union of explicit releases and comparable intervals. None means indeterminate."""
    hits = []
    unknown = False
    for r in ranges:
        kind = r.get("type")
        rc = cmp_semver if kind == "SEMVER" else cmp if kind == "ECOSYSTEM" else None
        intervals = _osv_intervals(r.get("events") or [], rc) if rc and rc(version, version) is not None else None
        if intervals is None:
            unknown = True
            continue
        for start, end_kind, end in intervals:
            lower = 1 if start == "0" else rc(version, start)
            upper = rc(version, end) if end else -1
            if lower is None or upper is None:
                unknown = True
                continue
            if lower >= 0 and (upper < 0 or (upper == 0 and end_kind == "last_affected")):
                hits.append((end_kind, end))
    if hits or version in versions:
        fixed = next((end for kind, end in hits if kind == "fixed"), None)
        return True, fixed, any(end for _, end in hits)
    return (None if unknown else False), None, False


def _block_usable(b: dict) -> bool:
    return b.get("default") in ("affected", "unaffected") and any(
        re.match(r"\d", str(e.get("version") or "")) for e in b.get("versions") or [])


def _cna_usable(rec: dict) -> bool:
    """A CNA record states versions: a block with a known default and at least one numbered release."""
    return any(_block_usable(b) for b in rec.get("blocks") or [rec])


def _kernel_cna_affected(version: str, rec: dict) -> tuple[bool, str | None, str]:
    """Whether a kernel release is affected under the Linux kernel CNA's record: affected when any of its blocks
    says so (one block follows the bug from mainline on, another lists stable releases a backport broke)."""
    hits = [r for b in (rec.get("blocks") or [rec]) if _block_usable(b) for r in [_cna_block(version, b)] if r[0]]
    if not hits:
        return False, None, ""
    return next((h for h in hits if h[1]), hits[0])


def _kernel_cna_targets(version: str, rec: dict) -> set[str]:
    """Keep the recorded fixed releases on each branch for target verification."""
    return {v for b in rec.get("blocks") or [rec] if _block_usable(b)
            for e in b.get("versions") or [] if e.get("status") == "unaffected"
            for v in [e.get("version")] if _cve5_bound(v) and cmp_generic(v, version) > 0}


def _cna_block(version: str, rec: dict) -> tuple[bool, str | None, str]:
    """One block of version entries: affected or not, the release that fixes it on its branch (or in mainline),
    and how. Entries: ``{"version": "0", "lessThan": "6.8", "status":
    "unaffected"}`` (before the bug), ``{"version": "6.9.6", "lessThanOrEqual": "6.9.*", ...}`` (fixed on the
    6.9 branch from 6.9.6), ``{"version": "6.10", "lessThanOrEqual": "*", ...}`` (fixed in mainline 6.10)."""
    m = re.match(r"\d+\.\d+(?:\.\d+)?", version or "")
    if not m:
        return False, None, ""
    v = m.group(0)
    branch = ".".join(v.split(".")[:2])
    fixed = None
    mainline_fix = None

    def within(e: dict) -> bool:
        lo, lt, le = e.get("version", "0"), e.get("lessThan"), e.get("lessThanOrEqual")
        if lt and lt.endswith("*"):  # older records put the branch wildcard in lessThan ("4.9.*")
            lt, le = None, lt
        if lo != "0" and cmp_generic(v, lo) < 0:
            return False
        if lt:
            return cmp_generic(v, lt) < 0
        if le == "*":
            return True
        if le and le.endswith(".*"):
            pre = le[:-2]
            return v == pre or v.startswith(pre + ".")
        if le:
            return cmp_generic(v, le) <= 0
        return cmp_generic(v, lo) == 0

    for e in rec.get("versions") or []:
        if e.get("status") != "unaffected":
            continue
        if within(e):
            return False, None, ""
        le = e.get("lessThanOrEqual") or (e.get("lessThan") if (e.get("lessThan") or "").endswith("*") else "")
        if le.endswith(".*") and le[:-2] == branch:
            fixed = e.get("version")
        elif le == "*":
            mainline_fix = e.get("version") if mainline_fix is None or cmp_generic(e["version"], mainline_fix) < 0 \
                else mainline_fix
    if rec.get("default") != "affected":
        if not any(e.get("status") == "affected" and (e.get("lessThan") or e.get("lessThanOrEqual")) and within(e)
                   for e in rec.get("versions") or []):
            return False, None, ""
    fixed = fixed or mainline_fix
    return True, fixed, (f"{v} affected, fixed in {fixed}" if fixed else f"{v} affected, no fixed release listed")


def _cpe_lower(cv: str, upd: str, vsi, vse) -> LowerBound:
    """The lower bound of one NVD CPE criterion's range: its stated version, versionStart*, or none."""
    cv = (cv or "").replace("\\", "")
    if cv not in _ANY:
        upd = (upd or "").replace("\\", "")
        return cv + (upd if upd not in _ANY and upd != "-" else ""), True
    if vsi:
        return vsi, True
    if vse:
        return vse, False
    return None


def _cpe_affected(version: str, cv: str, upd: str, vsi, vse, vei, vee) -> tuple[bool, str, str | None]:
    """Whether a version matches an NVD criterion, its displayed range and any exclusive upper boundary."""
    cv = (cv or "").replace("\\", "")
    upd = (upd or "").replace("\\", "")
    if cv == "-":
        return False, "", None
    if cv not in _ANY:
        stated = cv + (upd if upd not in _ANY and upd != "-" else "")
        if cmp_generic(version, stated) == 0 or version.lower() == stated.lower():
            return True, f"= {stated}", None
        return False, "", None
    if not (vsi or vse or vei or vee):
        return False, "", None  # every version: NVD's way of saying "unknown", too broad to report
    if not re.match(r"(?i)v?\d", version):
        return False, "", None  # a snapshot or code name ("git-19.020.41695-6f6641d") has no place in a range
    if upd not in _ANY and upd != "-" and (vei or vee):
        # NVD puts a pre-release of the range end in the update field: dnsmasq:*:rc3 with versionEndIncluding
        # 2.73 means "up to 2.73rc3", so the release 2.73 itself is outside
        vei = vei + upd if vei else vei
        vee = vee + upd if vee else vee
    if vsi and cmp_generic(version, vsi) < 0:
        return False, "", None
    if vse and cmp_generic(version, vse) <= 0:
        return False, "", None
    if vei and cmp_generic(version, vei) > 0:
        return False, "", None
    if vee and cmp_generic(version, vee) >= 0:
        return False, "", None
    lo = f">= {vsi}" if vsi else (f"> {vse}" if vse else "")
    hi = f"<= {vei}" if vei else (f"< {vee}" if vee else "")
    return True, " ".join(x for x in (lo, hi) if x), vee


def _cpe_decidable(version: str, cv: str, upd: str, vsi, vse, vei, vee) -> bool:
    if cv not in (*_ANY, "-", None):
        return not any(x in cv for x in "*?") and _upstream_release(version, semver=True)
    bounds = [v for v in (vsi, vse, vei, vee) if v]
    return bool(bounds) and all(re.match(r"v?[0-9]", v, re.I) and not any(x in v for x in "*?")
                                for v in (version, *bounds))


def _sort_versions(versions: Iterable[str], cmp) -> list[str]:
    return sorted(sorted(set(versions)), key=cmp_to_key(lambda a, b: cmp(a, b) or 0))


_CVE5_RANGE_TYPES = ("semver", "custom")


_CVE5_NO_ORDER = ("git", "original_commit_id", "original_commit_for_fix")  # commit ids: no order, no claim


def _cve5_bound(x: Any) -> bool:
    """A version string firmbom can order: numeric, with no wildcard."""
    return isinstance(x, str) and bool(re.match(r"v?[0-9]", x, re.I)) and "*" not in x and "?" not in x


# A range's lower bound as (release, inclusive), None for no lower bound, or _LB_UNKNOWN when the source's verdict
# does not say where the affected releases start (a default status, the kernel CNA's branch blocks).
LowerBound = tuple[str, bool] | None


_LB_UNKNOWN: tuple[str, bool] = ("", False)


def _lower_bound_text(lower: LowerBound) -> str:
    if lower is None:
        return "none"
    if lower == _LB_UNKNOWN:
        return "unknown"
    return (">= " if lower[1] else "> ") + lower[0]


def _cve5_row_verdict(version: str, default: str, entries: list) -> tuple[bool | None, str | None, str]:
    """One CNA or CISA ADP affected row against one release: (affected, the fix that ends its range, range text),
    or (None, None, "") when the row does not decide. A version entry the release falls in decides: "affected"
    lists the fix (its lessThan), "unaffected" clears it; a release no entry covers takes the row's defaultStatus
    (none, or "unknown", abstains). An entry's ``changes`` ([{"at": "1.5", "status": "unaffected"}]) set the status
    from their release on, ordered under the entry's versionType: the release takes the last change at or before
    it (else the entry's status), and its fix is the first later "unaffected" change (else lessThan). Abstain
    conditions, all conservative: a release or an entry version that is not numeric, an entry with no comparable
    versionType (a range needs semver or custom; a commit id never orders), a change that cannot be ordered or that
    is on a single-version entry, an "unknown" entry the release falls in, two entries deciding oppositely, and a
    row with no entries."""
    return _cve5_row(version, default, entries)[:3]


def _cve5_semver(a: str, b: str) -> int | None:
    # Some CNA records label shortened numeric releases as semver. Pad only the bare numeric form.
    def padded(v):
        if re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", v):
            return v + ".0" * (2 - v.count("."))
        return v

    return cmp_semver(padded(a), padded(b))


def _cve5_row(version: str, default: str, entries: list) -> tuple[bool | None, str | None, str, LowerBound, bool, bool]:
    """The verdict, candidate endpoint, range text, lower bound, and whether the endpoint states unaffected."""
    abstain = (None, None, "", None, False, False)
    if not _cve5_bound(version) or not entries:
        return abstain
    hit_aff: list[tuple[str | None, str, LowerBound, bool, bool]] = []
    hit_una: list[tuple[str | None, str, LowerBound, bool, bool]] = []
    for e in entries:
        if not isinstance(e, dict):
            return abstain
        status, lo = e.get("status"), e.get("version")
        kind = e.get("versionType")
        cmp = _cve5_semver if kind == "semver" else cmp_generic
        lt, le = e.get("lessThan"), e.get("lessThanOrEqual")
        if status not in ("affected", "unaffected", "unknown") or not _cve5_bound(lo):
            return abstain
        if any(cmp(v, v) is None for v in (version, lo)):
            return abstain
        published = False
        lower: LowerBound = None if re.fullmatch(r"0+(?:\.0+)*", lo) else (lo, True)
        if lt is not None or le is not None:
            if kind not in _CVE5_RANGE_TYPES or (lt is not None and le is not None):
                return abstain
            if not all(_cve5_bound(b) and cmp(b, b) is not None for b in (lt, le) if b is not None):
                return abstain
            inside = (lo == "0" or cmp(version, lo) >= 0) and (
                cmp(version, lt) < 0 if lt is not None else cmp(version, le) <= 0)
            text = f">= {lo}, " + (f"< {lt}" if lt is not None else f"<= {le}")
            fix = lt
            changes = e.get("changes")
            if changes is not None:
                # status changes inside the range ({"at": "1.5", "status": "unaffected"}: fixed from 1.5), ordered
                # by the entry's versionType (checked above); a change firmbom cannot order abstains
                if not isinstance(changes, list) or not all(
                        isinstance(c, dict) and _cve5_bound(c.get("at"))
                        and cmp(c["at"], c["at"]) is not None
                        and c.get("status") in ("affected", "unaffected", "unknown") for c in changes):
                    return abstain
                changes = sorted(sorted(changes, key=lambda c: (str(c["at"]), c["status"])),
                                 key=cmp_to_key(lambda a, b: cmp(a["at"], b["at"])))
                if inside:
                    for c in changes:
                        if cmp(version, c["at"]) >= 0:
                            status = c["status"]
                            lower = (c["at"], True)  # the status the release has starts here
                    later = [c["at"] for c in changes
                             if cmp(c["at"], version) > 0 and c["status"] == "unaffected"
                             and (cmp(c["at"], lt) < 0 if lt is not None else cmp(c["at"], le) <= 0)]
                    fix = later[0] if later else lt
                    published = bool(later)
                if changes:
                    text += " (" + ", ".join(f"{c['status']} from {c['at']}" for c in changes) + ")"
        else:
            if kind in _CVE5_NO_ORDER or e.get("changes"):
                return abstain  # changes need a range to apply to
            inside = cmp(version, lo) == 0
            text = f"= {lo}"
            fix = None
            lower = (lo, True)
        if not inside:
            continue
        if status == "unknown":
            return abstain
        (hit_aff if status == "affected" else hit_una).append((fix, text, lower, published, bool(lt or le)))
    if hit_aff and hit_una:
        return abstain
    if hit_una:
        return False, None, "; ".join(h[1] for h in hit_una), None, False, False
    if hit_aff:
        fixes = [h[0] for h in hit_aff if h[0] is not None]
        fixed = _sort_versions(fixes, cmp_generic)[-1] if len(fixes) == len(hit_aff) else None
        return (True, fixed, "; ".join(h[1] for h in hit_aff), _lowest_bound([h[2] for h in hit_aff]),
                bool(fixed) and any(h[0] == fixed and h[3] for h in hit_aff), any(h[4] for h in hit_aff))
    if default == "affected":
        return True, None, "release not listed, default status affected", _LB_UNKNOWN, False, False
    if default == "unaffected":
        return False, None, "release not listed, default status unaffected", None, False, False
    return abstain


def _lowest_bound(bounds: list[LowerBound]) -> LowerBound:
    """The lowest of several ranges' lower bounds that all include one release (None, no bound, is lowest)."""
    if not bounds or any(b is None for b in bounds):
        return None
    known = [b for b in bounds if b != _LB_UNKNOWN]
    if not known:
        return _LB_UNKNOWN
    return min(known, key=cmp_to_key(lambda a, b: cmp_generic(a[0], b[0]) or (int(b[1]) - int(a[1]))
                                      or (a[0] > b[0]) - (a[0] < b[0])))


def _bound_at_or_below(lower: LowerBound, floor: str | None) -> bool:
    """Whether a range with this lower bound includes every release from ``floor`` up (no floor: only an unbounded
    range does)."""
    if lower is None:
        return True
    if lower == _LB_UNKNOWN or floor is None:
        return False
    c = cmp_generic(lower[0], floor)
    return c < 0 or (c == 0 and lower[1])
