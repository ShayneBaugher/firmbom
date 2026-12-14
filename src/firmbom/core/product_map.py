"""Reviewed map from a component's name to the names the public vulnerability databases key on (V1).

``data/product_map.json`` (next to this package's other data) has two sections, both keyed by the normalised
package name (lowercase, letters, digits and "+" only, see :func:`norm`):

* ``mapped``: name -> {"cpe": "vendor:product" or null, "osv": [ecosystem, package] or null,
  "distro_source": "<distribution>:<source package>" or null, "reviewed": true, "basis": text}. The CPE is the NVD
  vendor:product; the OSV pair is the ecosystem and package name the OSV database uses; ``distro_source`` is
  recorded for the distribution trackers and is not used for matching yet.
* ``unmappable``: name -> {"reason": text, "reviewed": true, "basis": text}: a component with no public
  vulnerability identity (a vendor blob, a name no CVE was ever published under).

A name the map does not list is not reviewed yet: it keeps the reason ``no_vulnerability_identity``. The lookup is
generic (name in, entry out); the entries are reviewed data, not code.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

DATA = Path(__file__).resolve().parent.parent / "data"
MAP_FILE = DATA / "product_map.json"
_ACTIVE: dict[str, Any] | None = None  # the map in use when set (tests, the measurement report); None: the data file


def norm(name: str | None) -> str:
    """The key a name is listed under (the same normalisation the CPE lookups use)."""
    return re.sub(r"[^a-z0-9+]", "", (name or "").lower())


def _keys(name: str | None) -> list[str]:
    """The keys tried for a component name: the name, then without a "lib" prefix."""
    n = (name or "").lower()
    out = [norm(n)]
    stripped = norm(re.sub(r"^lib(?=[a-z0-9]{2})", "", n))
    if stripped and stripped not in out:
        out.append(stripped)
    return [k for k in out if k]


def validate(data: dict[str, Any]) -> list[str]:
    """Problems with a map (empty when it is well formed): every entry reviewed and with its basis, mapped entries
    naming a CPE or an OSV package, unmappable entries giving a reason, keys in normalised form, no name in both
    sections, and no two keys that normalise alike."""
    problems: list[str] = []
    mapped = data.get("mapped") or {}
    unmappable = data.get("unmappable") or {}
    seen: dict[str, str] = {}
    for section, entries in (("mapped", mapped), ("unmappable", unmappable)):
        for key, entry in entries.items():
            if key.startswith("_"):
                continue
            if norm(key) != key:
                problems.append(f"{section}/{key}: key is not normalised ({norm(key)})")
            if key in seen and seen[key] != section:
                problems.append(f"{key}: listed as both mapped and unmappable")
            seen.setdefault(key, section)
            if entry.get("reviewed") is not True:
                problems.append(f"{section}/{key}: not reviewed")
            if not str(entry.get("basis") or "").strip():
                problems.append(f"{section}/{key}: no basis")
            if section == "mapped":
                cpe, osv, src = entry.get("cpe"), entry.get("osv"), entry.get("distro_source")
                if not cpe and not osv and not src:
                    problems.append(f"mapped/{key}: neither cpe, osv nor distro_source")
                if src and (src.count(":") != 1 or src != src.lower() or not all(src.split(":"))):
                    problems.append(f"mapped/{key}: distro_source {src!r} is not family:package in lower case")
                if cpe and (cpe.count(":") != 1 or cpe != cpe.lower() or " " in cpe):
                    problems.append(f"mapped/{key}: cpe {cpe!r} is not vendor:product in lower case")
                if osv and (not isinstance(osv, list) or len(osv) != 2 or not all(osv)):
                    problems.append(f"mapped/{key}: osv {osv!r} is not [ecosystem, package]")
            else:
                if not str(entry.get("reason") or "").strip():
                    problems.append(f"unmappable/{key}: no reason")
    return problems


@lru_cache(maxsize=1)
def _file_map() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(MAP_FILE.read_text(encoding="utf-8"))
    return data


def active() -> dict[str, Any]:
    """The map in use: the data file, unless :func:`set_active` replaced it."""
    return _ACTIVE if _ACTIVE is not None else _file_map()


def set_active(data: dict[str, Any] | None) -> None:
    """Use ``data`` as the map (None: back to the data file). For tests and the measurement report."""
    global _ACTIVE
    _ACTIVE = data


def _entry(section: str, name: str | None) -> dict[str, Any] | None:
    entries = active().get(section) or {}
    for k in _keys(name):
        if k in entries and not k.startswith("_"):
            entry: dict[str, Any] = entries[k]
            return entry
    return None


def distro_source_for(name: str | None) -> tuple[str, str] | None:
    """The reviewed (distribution family, source package) of a component name, e.g. ("debian", "acl"), or None.
    The family is lower case and matches the first part of the image's distribution ecosystem ("Debian:12")."""
    e = _entry("mapped", name)
    src = (e or {}).get("distro_source")
    if not src:
        return None
    family, _, package = src.partition(":")
    return (family, package) if family and package else None


def cpe_for(name: str | None) -> str | None:
    """The reviewed NVD vendor:product of a component name, or None."""
    e = _entry("mapped", name)
    return (e or {}).get("cpe") or None


def osv_for(name: str | None) -> tuple[str, str] | None:
    """The reviewed (OSV ecosystem, package name) of a component name, or None."""
    e = _entry("mapped", name)
    osv = (e or {}).get("osv")
    return (osv[0], osv[1]) if osv else None


def is_mapped(name: str | None) -> bool:
    """True when the reviewed map gives the name a CPE, an OSV package or a distribution source package."""
    return _entry("mapped", name) is not None


def unmappable_reason(name: str | None) -> str | None:
    """The reviewed reason a component name has no public vulnerability identity, or None."""
    e = _entry("unmappable", name)
    return (e or {}).get("reason") or None
