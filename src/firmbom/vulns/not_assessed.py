"""Components the vulnerability engine did not assess, and why (``not_assessed`` rows of a scan)."""

from __future__ import annotations

import re
import sqlite3
from typing import Any, Iterable

from ..core import product_map
from .subject import purl_parts


# V3: why a component got no vulnerability assessment. The first reason that holds, in this order, is reported:
# a lead names a file or grouping, not an identity; a cryptographic asset is not software; an unattributed
# grouping has no owner; a component without a version cannot be matched; a proprietary component has no identity
# the public databases are keyed by; a name the reviewed product map lists as unmappable (V1) has none either;
# a name the map lists with an identity that this image's distribution does not cover (V1) has no database for it
# here ("reviewed_no_feed"); any other has no CPE and no purl the database is keyed by, and no reviewed mapping yet
# ("no_vulnerability_identity" means not reviewed yet).
NOT_ASSESSED_REASONS = ("lead", "cryptographic_asset", "unattributed", "no_version", "proprietary", "unmappable",
                        "reviewed_no_feed", "covered_by_kernel", "covered_by_sdk", "no_feed_entry",
                        "ambiguous_name", "no_vulnerability_identity")


DETAIL_CANDIDATES = 5  # the candidate vendor:product pairs an ambiguous_name row lists at most


_ASSESSED_HOW = frozenset({"osv", "osv_candidates", "nvd", "candidates"})


def _field(c: Any, key: str) -> Any:
    return c.get(key) if isinstance(c, dict) else getattr(c, key, None)


def _feed_keys(name: str | None) -> list[str]:
    """The spellings of a component name and its aliases searched in the vulnerability database: lower case, with
    "-" and "_" exchanged, with the separators removed, and each without a "lib" prefix."""
    n = (name or "").strip().lower()
    keys = {n, n.replace("-", "_"), n.replace("_", "-"), re.sub(r"[^a-z0-9+]", "", n)}
    keys |= {re.sub(r"^lib(?=[a-z0-9]{2})", "", k) for k in list(keys)}
    return sorted(k for k in keys if k)


class FeedLookup:
    """Whether the vulnerability database names a component's name or aliases at all: a CPE product, an OSV package
    or a distribution source package. Only indexed lookups (cpe(product), osv(ecosystem, name)); cached per name."""

    def __init__(self, con: sqlite3.Connection):
        self.con = con
        self._cache: dict[str, bool] = {}
        self._ready = False

    def _setup(self) -> None:
        """The tables, the OSV ecosystems and the build date: read on the first lookup, not at construction."""
        con = self.con
        self.tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.ecosystems = sorted(r[0] for r in con.execute("SELECT DISTINCT ecosystem FROM osv")) \
            if "osv" in self.tables else []
        row = con.execute("SELECT value FROM meta WHERE key='nvd:nvd-CVE-all.json.xz'").fetchone()
        self.build = row[0] if row else "unknown"
        self._ready = True

    def found(self, name: str | None) -> bool:
        if not name:
            return True  # nothing to search: no claim that the database lacks it
        if not self._ready:
            self._setup()
        if name not in self._cache:
            keys = _feed_keys(name)
            ph = ",".join("?" * len(keys))
            hit = "cpe" in self.tables and self.con.execute(
                f"SELECT 1 FROM cpe WHERE product IN ({ph}) LIMIT 1", keys).fetchone() is not None
            if not hit and self.ecosystems:
                eph = ",".join("?" * len(self.ecosystems))
                hit = self.con.execute(f"SELECT 1 FROM osv WHERE ecosystem IN ({eph}) AND name IN ({ph}) LIMIT 1",
                                       [*self.ecosystems, *keys]).fetchone() is not None
            self._cache[name] = hit
        return self._cache[name]

    def candidates(self, name: str | None) -> list[tuple[str, str]]:
        """The (vendor, product) CPE pairs the database names with this name or an alias, sorted. Empty when none."""
        if not name or "cpe" not in self._tables_or_setup():
            return []
        key = ("cand", name)
        if key not in self._cache:
            keys = _feed_keys(name)
            ph = ",".join("?" * len(keys))
            rows = self.con.execute(f"SELECT DISTINCT vendor, product FROM cpe WHERE product IN ({ph})", keys).fetchall()
            self._cache[key] = sorted((v, p) for v, p in rows if v and p)
        return self._cache[key]

    def _tables_or_setup(self) -> set[str]:
        if not self._ready:
            self._setup()
        return self.tables

    def describe(self, name: str | None) -> str:
        if not self._ready:
            self._setup()
        return (f"searched the vulnerability database (NVD data {self.build}) for the names {', '.join(_feed_keys(name))}: "
                f"no CPE product, OSV package or distribution source package of any of them")


def _is_kernel(c: Any) -> bool:
    """The image's Linux kernel component (its CPE is linux:linux_kernel)."""
    return "linux:linux_kernel" in str(_field(c, "cpe") or "")


def _is_kernel_module(c: Any) -> bool:
    """A module of the kernel, found in the image (firmbom:kernel_module, set by the kernel module detector)."""
    return bool((_field(c, "properties") or {}).get("firmbom:kernel_module"))


def _is_sdk(c: Any) -> bool:
    """An SDK or RTOS framework component (type "framework": ESP-IDF, Zephyr)."""
    return _field(c, "type") == "framework"


def _is_sdk_module(c: Any) -> bool:
    """A component of an SDK, released with the SDK's release (firmbom:host_release says which)."""
    return bool((_field(c, "properties") or {}).get("firmbom:host_release"))


def not_assessed_reason(c: Any, how: str | None, feed: FeedLookup | None = None) -> str | None:
    """The reason a component (model object or scan.json dict) was not assessed, given its match plan ``how``
    (None when it had none: a lead or a cryptographic asset); None when it was assessed, whatever it found. ``feed``
    (a FeedLookup) tells a name the vulnerability database has no entry for; without it that is not known."""
    from ..tiers import is_lead

    if how in _ASSESSED_HOW:
        return None
    if is_lead(c):
        return "lead"
    if _field(c, "type") == "cryptographic-asset":
        return "cryptographic_asset"
    if str(((_field(c, "properties") or {}).get("firmbom:origin_basis")) or "").startswith("unattributed"):
        return "unattributed"
    if how in ("unversioned", "version_conflict", "no_source_version"):
        return "no_version"
    if how == "no_tracker_entry":
        return "no_feed_entry"
    if _field(c, "origin") == "proprietary":
        return "proprietary"
    name = _field(c, "name")
    if product_map.unmappable_reason(name):
        return "unmappable"
    if product_map.is_mapped(name):
        return "reviewed_no_feed"
    if feed is not None and not feed.found(name):
        return "no_feed_entry"
    if feed is not None and feed.candidates(name) and not _tied(c, feed.candidates(name)):
        return "ambiguous_name"
    return "no_vulnerability_identity"


def _norm_vendor(s: str | None) -> str:
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def _tied(c: Any, candidates: list[tuple[str, str]]) -> bool:
    """True when the component's own metadata names one of the candidates' vendors: its supplier, its purl
    namespace, or the vendor of its own CPE. Only then could a candidate be its identity (none is taken here)."""
    vendors = {_norm_vendor(v) for v, _p in candidates}
    # a supplier is compared word by word ("Espressif Systems" names the vendor "espressif")
    words = set(re.findall(r"[a-z0-9]+", str(_field(c, "supplier") or "").lower()))
    if _field(c, "purl"):
        parts = purl_parts(_field(c, "purl"))
        if parts and parts[1]:
            words |= set(re.findall(r"[a-z0-9]+", parts[1].lower()))
    cpe_parts = re.split(r"(?<!\\):", str(_field(c, "cpe") or ""))
    if len(cpe_parts) >= 5 and cpe_parts[3]:
        words.add(_norm_vendor(cpe_parts[3]))
    return any(v in words for v in vendors if v)


def not_assessed_rows(components: Iterable[Any], plans: dict[str, str],
                      feed: FeedLookup | None = None) -> list[dict[str, Any]]:
    """One row per component that got no vulnerability assessment (see NOT_ASSESSED_REASONS), by name then bom-ref.
    Every component of a scan is in exactly one of: these rows, or assessed (its plan is in ``plans``).
    A kernel module is covered_by_kernel when the image's kernel component is assessed, and a module of an SDK is
    covered_by_sdk when the SDK component is assessed: the release they ship with is judged there, not per module."""
    comps = list(components)
    assessed = [c for c in comps if plans.get(_field(c, "bom_ref")) in _ASSESSED_HOW]
    kernel_up = any(_is_kernel(c) for c in assessed)
    sdk_up = any(_is_sdk(c) for c in assessed)
    rows = []
    for c in comps:
        ref = _field(c, "bom_ref")
        reason = not_assessed_reason(c, plans.get(ref), feed)
        if reason in ("no_vulnerability_identity", "no_feed_entry"):
            if kernel_up and _is_kernel_module(c):
                reason = "covered_by_kernel"
            elif sdk_up and _is_sdk_module(c):
                reason = "covered_by_sdk"
        if reason:
            name = _field(c, "name")
            row = {"component": ref, "name": name, "version": _field(c, "version"), "reason": reason}
            if reason == "unmappable":
                row["detail"] = product_map.unmappable_reason(name)
            elif reason == "no_feed_entry" and feed is not None:
                row["detail"] = feed.describe(name)
            elif reason == "covered_by_kernel":
                row["detail"] = "a kernel module; the image's linux_kernel component is assessed"
            elif reason == "covered_by_sdk":
                row["detail"] = "a component of an SDK released with the image; the SDK component is assessed"
            elif reason == "ambiguous_name" and feed is not None:
                cands = feed.candidates(name)
                shown = ", ".join(f"{v}:{p}" for v, p in cands[:DETAIL_CANDIDATES])
                more = f" (+{len(cands) - DETAIL_CANDIDATES} more)" if len(cands) > DETAIL_CANDIDATES else ""
                row["detail"] = (f"the name matches {len(cands)} vulndb CPE product(s): {shown}{more}; the component's "
                                 f"supplier, purl namespace and CPE vendor tie it to none of them, so none is taken")
            rows.append(row)
    rows.sort(key=lambda r: (r["name"] or "", r["component"] or ""))
    return rows
