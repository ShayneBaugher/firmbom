"""K3 step 1: split the A tuning misses by distribution family and by miss cause.

Rebuilds each tuning item's rows from the scan outputs of one label (no baselines, no scan is started), then counts
the rows that are not "ok" per family (alpine, debian, ubuntu, fedora, other) and per cause.

usage: python -I bench/k3_miss_table.py <label> [--json OUT.json]
"""
from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

from bench.scorers import A

FAMILIES = ("alpine", "debian", "ubuntu", "fedora", "opensuse", "arch")


def family(item: str) -> str:
    for f in FAMILIES:
        if item.startswith(f):
            return f
    return "other"


def table(label: str, only: set[str] | None = None) -> dict:
    per_family: dict[str, Counter] = defaultdict(Counter)
    per_item: dict[str, dict] = {}
    for item, img, tr in A._items("tuning"):
        if only is not None and item not in only:
            continue
        d = A.score_item(item, img, tr, label, baselines=False, run_missing=False)
        misses = [r for r in d["rows"] if r["class"] != "ok"]
        cnt = Counter(r["cause"] for r in misses)
        tally = d["tally"]
        wrong = tally.get("wrong_version", 0) + tally.get("misnamed", 0)
        per_item[item] = {"counted": d["counted"], "ok": d["counted"] - len(misses), "misses": len(misses),
                          "causes": dict(cnt), "wrong": wrong, "binaries": d["binaries"],
                          "phantoms": len(d["phantoms"]),
                          "recall": round((d["counted"] - len(misses)) / d["counted"], 4) if d["counted"] else None,
                          "wrong_rate": round(wrong / d["counted"], 4) if d["counted"] else None,
                          "phantom_per_100": round(100 * len(d["phantoms"]) / d["binaries"], 4) if d["binaries"] else None}
        for r in misses:
            per_family[family(item)][r["cause"]] += 1
            per_family[family(item)]["_total"] += 1
        per_family[family(item)]["_counted"] += d["counted"]
    return {"label": label, "families": {k: dict(v) for k, v in per_family.items()}, "items": per_item}


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    label = argv[0]
    only = set(argv[argv.index("--items") + 1].split(",")) if "--items" in argv else None
    out = table(label, only)
    if only is not None:
        for item, v in sorted(out["items"].items()):
            print(f"{label} {item}: counted {v['counted']} recall {v['recall']} wrong {v['wrong_rate']} "
                  f"phantoms {v['phantoms']} per100 {v['phantom_per_100']} causes {v['causes']}")
    causes = sorted({c for v in out["families"].values() for c in v if not c.startswith("_")})
    print(f"label {label}")
    print("family".ljust(10), "counted".rjust(8), "misses".rjust(7), *(c[:14].rjust(15) for c in causes))
    for fam in FAMILIES + ("other",):
        v = out["families"].get(fam)
        if not v:
            continue
        print(fam.ljust(10), str(v.get("_counted", 0)).rjust(8), str(v.get("_total", 0)).rjust(7),
              *(str(v.get(c, 0)).rjust(15) for c in causes))
    if "--json" in argv:
        Path(argv[argv.index("--json") + 1]).write_text(json.dumps(out, indent=1, sort_keys=True), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
