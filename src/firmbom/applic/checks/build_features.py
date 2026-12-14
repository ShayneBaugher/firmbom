"""Built layer, userland: the component was built without the feature the vulnerability is in.

Some programs are assembled from optional parts, and the binary says which parts it has: BusyBox carries a
table of its applets (``firmbom:busybox_applets``). A vulnerability confined to one applet does not apply to a
build without it. Which features a CVE needs is reviewed data (``data/feature_rules.json``), never code: a rule
names every feature through which the vulnerable code can run, and vulnerabilities in shared code have no rule.

A finding is ruled out when every affected component of the family records its feature list and none has a
needed feature. Preconditions, else "unknown":
  * the component carries the family's feature list, with at least the family's minimum number of entries
    (a short list is a damaged or unusual table);
  * every component the finding affects that belongs to the family has such a list.
"""

from __future__ import annotations

import json
import sqlite3
from functools import lru_cache
from pathlib import Path

from ..model import Facts, Step

NAME = "build-features"
_DATA = Path(__file__).resolve().parents[2] / "data" / "feature_rules.json"


@lru_cache(maxsize=1)
def load() -> dict:
    try:
        d = json.loads(_DATA.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {k: v for k, v in d.items() if isinstance(v, dict) and isinstance(v.get("rules"), dict)}


def check(con: sqlite3.Connection, findings: list, facts: Facts) -> dict[int, Step]:
    out: dict[int, Step] = {}
    rules = load()
    if not findings or not rules or not facts.features:
        return out
    for i, f in enumerate(findings):
        for family, spec in rules.items():
            rule = spec["rules"].get(f.id)
            if not isinstance(rule, dict) or not rule.get("needs"):
                continue
            refs = [f.component] + [r for r in (f.affects or []) if r != f.component]
            mine = [(r, facts.features[r][family]) for r in refs if family in facts.features.get(r, {})]
            if not mine:
                continue
            what = str(spec.get("what") or "feature")
            needs = [str(x) for x in rule["needs"]]
            short = [r for r, have in mine if len(have) < int(spec.get("min_features") or 1)]
            ev = tuple((what, n) for n in needs) + tuple(("component", r) for r, _ in mine)
            found = sorted({n for _, have in mine for n in needs if n in have})
            # every copy the finding groups must show its list: a copy without one may have the feature
            missing = [r for r in refs if family not in facts.features.get(r, {})]
            if not found and (short or missing):
                why = (f"the {what} list of {short[0]} has too few entries to be trusted" if short else
                       f"{missing[0]} records no {what} list, so the finding cannot be ruled out for every copy")
                out[i] = Step("built", NAME, "unknown", why, evidence=ev)
                break
            total = max(len(have) for _, have in mine)
            if found:
                out[i] = Step("built", NAME, "applies",
                              f"the vulnerability is in the {what} {', '.join(needs)} ({rule.get('basis', 'reviewed rule')}); "
                              f"this build has {', '.join(found)}", evidence=ev)
            else:
                out[i] = Step("built", NAME, "does_not_apply",
                              f"the vulnerability is in the {what} {', '.join(needs)} ({rule.get('basis', 'reviewed rule')}); "
                              f"this build has {total} {what}s and {'that is' if len(needs) == 1 else 'none of those is'} "
                              f"not among them", "code_not_present", ev)
            break
    return out
