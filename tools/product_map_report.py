"""V1 measurement: which tuning-split components have no vulnerability identity, before and after the product map.

Reads bench scan outputs (read-only) for the tuning items only, recomputes every component's not-assessed reason
with the same code the scanner uses (match plan from the vulnerability database, then not_assessed_reason), once
with no product map (the state before V1) and once with the map in src/firmbom/data/product_map.json. In the
"after" pass a component whose name the map gives a CPE gets that CPE, as compose does, before it is planned.

Scans older than V3 carry no vulnerabilities.not_assessed list, so the reasons are always recomputed here.
The official figure needs a rescan; this tool shows what the map changes on the existing outputs.

Usage (PowerShell, PYTHONPATH=<worktree>\\src):
  python tools\\product_map_report.py --bench D:\\firmbom-bench --vulndb D:\\firmbom-work\\vulndb-20261210\\vulndb.sqlite
Output is deterministic (sorted, no timestamps); --json writes the same figures as JSON.
"""
from __future__ import annotations

import argparse
import copy
import json
from collections import Counter, defaultdict
from pathlib import Path

from firmbom.tiers import is_lead
from firmbom.vulns import product_map
from firmbom.vulns.db import open_db
from firmbom.vulns.match import NOT_ASSESSED_REASONS, Matcher, not_assessed_reason, subjects_from_components

ROOT = Path(__file__).resolve().parent.parent
# the tuning label of each corpus (the newest label of B, by folder time)
LABELS = {"A": "dc9f244-tip", "B": "0be53e1ee2", "C": "f0c7afc-fn", "D": "57482de-t", "E": "0b09510-ext",
          "F": "de0458f-fresh"}
EMPTY_MAP = {"mapped": {}, "unmappable": {}}
REASONS = tuple(NOT_ASSESSED_REASONS)


def tuning_items(corpus: str) -> list[str]:
    """The items of a corpus in its tuning split (the held-out items are never opened)."""
    split = json.loads((ROOT / "bench" / "splits" / f"{corpus}.json").read_text(encoding="utf-8"))
    return sorted(k for k, v in split["items"].items() if v == "tuning")


def scan_files(bench: Path, corpus: str, label: str, items: list[str]) -> list[tuple[str, Path]]:
    """(scan key, scan.json) of the given items of one run. The scan sits in <item>/scan.json, or in <item>/out/
    (the robustness corpus E). Corpus D scans each item in two views, <item>--elf and <item>--headline: both are
    listed, under their own key. Items with no scan are skipped."""
    root = bench / "runs" / corpus / "firmbom" / label
    if not root.is_dir():
        return []
    dirs = sorted(p.name for p in root.iterdir() if p.is_dir())
    out = []
    for item in items:
        for name in [item] + [d for d in dirs if d.startswith(item + "--")]:
            for rel in ("scan.json", "out/scan.json"):
                path = root / name / rel
                if path.is_file():
                    out.append((name, path))
                    break
    return out


def mapped_copy(comps: list[dict]) -> list[dict]:
    """The components with the reviewed CPE set where compose would set one (no CPE of its own yet)."""
    out = []
    for c in comps:
        cpe = product_map.cpe_for(c.get("name")) if not c.get("cpe") and not is_lead(c) else None
        if cpe:
            c = copy.deepcopy(c)
            c["cpe"] = f"cpe:2.3:a:{cpe}:*:*:*:*:*:*:*:*"
        out.append(c)
    return out


def reasons(comps: list[dict], m: Matcher, use_map: bool) -> dict[str, str]:
    """bom-ref -> not-assessed reason (absent when assessed), the way scan.py computes them. ``m``: one Matcher per
    database (its setup reads the database's ecosystems, so it is built once and shared)."""
    product_map.set_active(None if use_map else EMPTY_MAP)
    comps = mapped_copy(comps) if use_map else comps
    assessed = [c for c in comps if not is_lead(c)]
    subs, osinfo = subjects_from_components(assessed)
    eco = m.distro_ecosystem(osinfo["os_id"], osinfo["os_version"])
    images = {k: m.distro_ecosystem(*v) for k, v in osinfo["distributions"].items()}
    plans = {s.ref: m.plan(s, images.get(s.image, eco))[0] for s in subs}
    out = {}
    for c in comps:
        r = not_assessed_reason(c, plans.get(c.get("bom_ref")))
        if r:
            out[c["bom_ref"]] = r
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--bench", default="D:\\firmbom-bench", help="bench root (runs/<corpus>/firmbom/<label>/<item>)")
    ap.add_argument("--vulndb", default="D:\\firmbom-work\\vulndb-20261210\\vulndb.sqlite")
    ap.add_argument("--json", help="also write the figures to this file")
    ap.add_argument("--names", type=int, default=400, help="names to list (the rest are counted)")
    args = ap.parse_args()

    bench = Path(args.bench)
    con = open_db(Path(args.vulndb))
    matcher = Matcher(con)
    per_label = []
    by_name: dict[str, dict] = {}  # normalised name -> counts
    try:
        for corpus, label in sorted(LABELS.items()):
            totals = {"before": Counter(), "after": Counter()}
            items = comps_n = 0
            for _key, path in scan_files(bench, corpus, label, tuning_items(corpus)):
                scan = json.loads(path.read_text(encoding="utf-8"))
                comps = scan["components"]
                items += 1
                comps_n += len(comps)
                before = reasons(comps, matcher, use_map=False)
                after = reasons(comps, matcher, use_map=True)
                for ref, r in before.items():
                    totals["before"][r] += 1
                for ref, r in after.items():
                    totals["after"][r] += 1
                byc = {c["bom_ref"]: c for c in comps}
                for ref, r in before.items():
                    if r not in ("no_vulnerability_identity", "no_version"):
                        continue
                    name = byc[ref].get("name") or ""
                    key = product_map.norm(name) or name.lower()
                    e = by_name.setdefault(key, {"raw": Counter(), "before": Counter(), "after": Counter(),
                                                  "corpora": set()})
                    e["raw"][name] += 1
                    e["before"][r] += 1
                    e["after"][after.get(ref, "assessed")] += 1
                    e["corpora"].add(corpus)
            per_label.append({"corpus": corpus, "label": label, "items": items, "components": comps_n,
                              "before": {r: totals["before"][r] for r in REASONS if totals["before"][r]},
                              "after": {r: totals["after"][r] for r in REASONS + ("assessed",)
                                        if totals["after"][r]}})
    finally:
        con.close()
        product_map.set_active(None)

    print("Tuning split, reasons among not-assessed components (before = no product map, after = with it)")
    for row in per_label:
        print(f"{row['corpus']} {row['label']}: items {row['items']}, components {row['components']}")
        print(f"  before: {row['before']}")
        print(f"  after:  {row['after']}")
    names = sorted(by_name.items(), key=lambda kv: (-sum(kv[1]["before"].values()), kv[0]))
    print(f"\nNames with no_vulnerability_identity or no_version before the map: {len(names)}")
    for key, e in names[: args.names]:
        raw = e["raw"].most_common(1)[0][0]
        b = ", ".join(f"{r} {n}" for r, n in sorted(e["before"].items()))
        a = ", ".join(f"{r} {n}" for r, n in sorted(e["after"].items()))
        print(f"  {raw} [{key}] {sum(e['before'].values())}  before: {b}  after: {a}  corpora: "
              f"{','.join(sorted(e['corpora']))}")
    if args.json:
        Path(args.json).write_text(json.dumps({"per_label": per_label, "names": {
            k: {"raw": e["raw"].most_common(1)[0][0], "before": dict(sorted(e["before"].items())),
                "after": dict(sorted(e["after"].items())), "corpora": sorted(e["corpora"])}
            for k, e in names}}, indent=1, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
