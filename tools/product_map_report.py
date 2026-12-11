"""V1 measurement: the not-assessed reasons of the tuning-split components, before and after the product map.

Reads bench scan outputs (read-only) for the tuning items only. Every component's reason is recomputed with the same
code the scanner uses (the match plan from the vulnerability database, then not_assessed_rows with a FeedLookup on
that database), once with no product map (before) and once with the map in src/firmbom/data/product_map.json
(after). In the "after" pass a component whose name the map gives a CPE gets that CPE, as compose does it: only for
a package-database component.

Scans older than V3 carry no vulnerabilities.not_assessed list, so the reasons are always recomputed here.
The official figure needs a rescan; this tool shows what the map changes on the existing outputs.

Usage (PowerShell, PYTHONPATH=<worktree>\\src;<worktree>):
  python tools\\product_map_report.py --bench D:\\firmbom-bench --vulndb D:\\firmbom-work\\vulndb-20261210\\vulndb.sqlite
Output is deterministic (sorted, no timestamps); --json writes the same figures as JSON.
"""
from __future__ import annotations

import argparse
import copy
import json
from collections import Counter
from pathlib import Path

from firmbom.tiers import is_lead
from firmbom.vulns import product_map
from firmbom.vulns.db import open_db
from firmbom.vulns.match import (NOT_ASSESSED_REASONS, FeedLookup, Matcher, not_assessed_rows,
                                 subjects_from_components)

ROOT = Path(__file__).resolve().parent.parent
# the tuning label of each corpus (the newest label of B, by folder time)
LABELS = {"A": "dc9f244-tip", "B": "0be53e1ee2", "C": "f0c7afc-fn", "D": "57482de-t", "E": "0b09510-ext",
          "F": "de0458f-fresh"}
EMPTY_MAP = {"mapped": {}, "unmappable": {}}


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


def package_db(c: dict) -> bool:
    """A component from a package database: the gate compose applies to the reviewed and the generated CPE maps."""
    methods = [e.get("method") or "" for e in (c.get("evidence") or [])]
    return bool((c.get("properties") or {}).get("firmbom:source_package")) or \
        any(m.startswith("package-db:") for m in methods)


def mapped_copy(comps: list[dict]) -> list[dict]:
    """The components with the reviewed CPE set where compose would set one (no CPE of its own yet, a
    package-database component, not a lead)."""
    out = []
    for c in comps:
        cpe = product_map.cpe_for(c.get("name")) if not c.get("cpe") and not is_lead(c) and package_db(c) else None
        if cpe:
            c = copy.deepcopy(c)
            c["cpe"] = f"cpe:2.3:a:{cpe}:*:*:*:*:*:*:*:*"
        out.append(c)
    return out


def reasons(comps: list[dict], m: Matcher, feed: FeedLookup, use_map: bool) -> dict[str, str]:
    """bom-ref -> not-assessed reason (absent when assessed), the way scan.py computes them."""
    product_map.set_active(None if use_map else EMPTY_MAP)
    comps = mapped_copy(comps) if use_map else comps
    assessed = [c for c in comps if not is_lead(c)]
    subs, osinfo = subjects_from_components(assessed)
    eco = m.distro_ecosystem(osinfo["os_id"], osinfo["os_version"])
    images = {k: m.distro_ecosystem(*v) for k, v in osinfo["distributions"].items()}
    plans = {s.ref: m.plan(s, images.get(s.image, eco))[0] for s in subs}
    return {r["component"]: r["reason"] for r in not_assessed_rows(comps, plans, feed)}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--bench", default="D:\\firmbom-bench", help="bench root (runs/<corpus>/firmbom/<label>/<item>)")
    ap.add_argument("--vulndb", default="D:\\firmbom-work\\vulndb-20261210\\vulndb.sqlite")
    ap.add_argument("--json", help="also write the figures to this file")
    ap.add_argument("--names", type=int, default=60, help="names to list per corpus with no_vulnerability_identity")
    args = ap.parse_args()

    bench = Path(args.bench)
    con = open_db(Path(args.vulndb))
    matcher = Matcher(con)
    feed = FeedLookup(con)
    per_corpus = []
    unreviewed: dict[str, Counter] = {}  # corpus -> normalised name -> count (after the map)
    try:
        for corpus, label in sorted(LABELS.items()):
            before, after = Counter(), Counter()
            scans = comps_n = 0
            for _key, path in scan_files(bench, corpus, label, tuning_items(corpus)):
                scan = json.loads(path.read_text(encoding="utf-8"))
                comps = scan["components"]
                scans += 1
                comps_n += len(comps)
                b = reasons(comps, matcher, feed, use_map=False)
                a = reasons(comps, matcher, feed, use_map=True)
                before.update(b.values())
                after.update(a.values())
                byc = {c["bom_ref"]: c for c in comps}
                for ref, r in a.items():
                    if r == "no_vulnerability_identity":
                        name = byc[ref].get("name") or ""
                        unreviewed.setdefault(corpus, Counter())[product_map.norm(name) or name.lower()] += 1
            per_corpus.append({"corpus": corpus, "label": label, "scans": scans, "components": comps_n,
                               "before": {r: before[r] for r in NOT_ASSESSED_REASONS if before[r]},
                               "after": {r: after[r] for r in NOT_ASSESSED_REASONS if after[r]}})
    finally:
        con.close()
        product_map.set_active(None)

    print("Tuning split: not-assessed reasons per corpus (before = no product map, after = with it)")
    for row in per_corpus:
        print(f"{row['corpus']} {row['label']}: scans {row['scans']}, components {row['components']}")
        print(f"  before: {row['before']}")
        print(f"  after:  {row['after']}")
    total = Counter()
    for row in per_corpus:
        total.update(row["after"])
    print(f"after, all corpora: {dict(sorted(total.items()))}")
    for corpus, names in sorted(unreviewed.items()):
        if names:
            print(f"{corpus} no_vulnerability_identity names: " +
                  ", ".join(f"{k} {n}" for k, n in sorted(names.items(), key=lambda kv: (-kv[1], kv[0]))[: args.names]))
    if args.json:
        Path(args.json).write_text(json.dumps({"per_corpus": per_corpus, "unreviewed": {
            c: dict(sorted(n.items())) for c, n in sorted(unreviewed.items())}}, indent=1, sort_keys=True) + "\n",
            encoding="utf-8")


if __name__ == "__main__":
    main()
