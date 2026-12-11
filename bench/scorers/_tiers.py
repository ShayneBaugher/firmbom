"""The lead policy shared by every scorer that reads firmbom's components (scan.json).

- Headline metrics count the default components only: a component whose ``firmbom:tier`` is ``lead`` is not read
  (tiers.py: a lead names a file or a grouping, not an identity). A lead is therefore neither a found component nor a
  wrong one in the headline; a truth component that only a lead names is MISSED.
- ``with_leads`` (in each result's detail) holds the same metrics computed over all components, the behaviour before
  tiers, so the cost in recall of the tier is visible next to its gain in wrong rate. ``leads_per_item`` counts the
  leads of every scan.
- A scan made before tiers existed has no ``firmbom:tier`` property: nothing in it is a lead, and its results do not
  change.

Scorers may not import firmbom: the tier is read from the scan.json property here.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable

from .. import scorecard

LEAD = "lead"
TIER_PROPERTY = "firmbom:tier"
# False: headline (leads left out of the components). True: the with_leads pass (the components as before tiers).
MODE = {"leads": False}


def tier_of(component: dict[str, Any]) -> str | None:
    """The tier a scan.json component (properties as a dict) or a CycloneDX component (a list of name/value) states."""
    props = component.get("properties")
    if isinstance(props, dict):
        return props.get(TIER_PROPERTY)
    if isinstance(props, list):
        for p in props:
            if isinstance(p, dict) and p.get("name") == TIER_PROPERTY:
                return p.get("value")
    return None


def is_lead(component: dict[str, Any]) -> bool:
    return tier_of(component) == LEAD


def default_components(components: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [c for c in components if not is_lead(c)]


def lead_refs(path: Path) -> set[str]:
    """The references (bom_ref, else purl) of a scan's leads: a scorer that reads file owners from tree.jsonl drops
    the files these own in the headline, as load_scan drops the components."""
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    return {c.get("bom_ref") or c.get("purl") for c in doc.get("components") or []
            if isinstance(c, dict) and is_lead(c) and (c.get("bom_ref") or c.get("purl"))}


def load_scan(path: Path) -> dict[str, Any]:
    """A firmbom scan.json as the scorers read it: its components leave the leads out unless MODE says otherwise."""
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if not MODE["leads"] and isinstance(doc.get("components"), list):
        doc = dict(doc)
        doc["components"] = default_components(doc["components"])
    return doc


def lead_counts(run_root: Path) -> dict[str, int]:
    """Leads per scan: {item: count} for every ``<run_root>/<item>/scan.json`` (a scan made before tiers has none)."""
    out: dict[str, int] = {}
    for p in sorted(Path(run_root).glob("*/scan.json")):
        try:
            comps = json.loads(p.read_text(encoding="utf-8")).get("components") or []
        except (OSError, ValueError):
            continue
        out[p.parent.name] = sum(1 for c in comps if is_lead(c))
    return out


def two_pass(area: str, split: str, commit: str, score_fn: Callable[[str, str], dict[str, float]],
             runs_root: Path, units_key: str | None = None) -> dict[str, float]:
    """Run a scorer twice over the same scans: headline (leads excluded), then with_leads (leads included).

    The saved result carries the headline metrics and detail, plus ``with_leads`` (the metrics of the second pass),
    ``leads_per_item`` and ``leads_total``. When the detail has a list under ``units_key`` (what the scorer found, as
    strings), ``missed_by_leads`` lists what the with_leads pass finds and the headline does not."""
    MODE["leads"] = False
    try:
        m1 = score_fn(split, commit)
        headline = json.loads(scorecard.results_dir(split, commit).joinpath(f"{area}.json").read_text(encoding="utf-8"))
        MODE["leads"] = True
        m2 = score_fn(split, commit)
        with_leads = json.loads(scorecard.results_dir(split, commit).joinpath(f"{area}.json").read_text(encoding="utf-8"))
    finally:
        MODE["leads"] = False
    detail = dict(headline.get("detail") or {})
    leads = lead_counts(runs_root)
    detail["with_leads"] = {"metrics": m2, "detail": {k: v for k, v in (with_leads.get("detail") or {}).items()
                                                       if k in (units_key,) or not isinstance(v, (list, dict))}}
    detail["leads_per_item"] = leads
    detail["leads_total"] = sum(leads.values())
    if units_key and isinstance(detail.get(units_key), list):
        head = set(detail[units_key])
        found_all = set((with_leads.get("detail") or {}).get(units_key) or [])
        detail["missed_by_leads"] = sorted(found_all - head)
    scorecard.save_result(split, commit, area, m1, detail)
    return m1
