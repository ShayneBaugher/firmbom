"""Bench check (V1): the metric ``unassessed_unreviewed`` for a corpus run.

``unassessed_unreviewed`` is the number of components whose not-assessed reason is ``no_vulnerability_identity``:
a component with no CPE and no purl the databases are keyed by, and no reviewed product-map entry (data/product_map.json),
so nobody has decided whether it has a public identity. The goal is 0 on the tuning split of corpora A-F.
A name whose vulndb products are of other vendors, with nothing tying the component to them, is ambiguous_name: a
judged state, counted in by_reason but not in this metric.

A scan that carries ``vulnerabilities.not_assessed`` (V3 and later) is counted from that list. An older scan is
recounted with the same code (tools/product_map_report.py), so the figure is comparable; the official figure
needs a rescan of the corpus.

Run (read-only; never writes the bench ledger):
  python -m bench.checks.unassessed_unreviewed --corpus A --label dc9f244-tip
  (from the worktree root, PYTHONPATH=src;.)  add --json to print one JSON object per corpus.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
TARGET = "no_vulnerability_identity"


def _report_module():
    spec = importlib.util.spec_from_file_location("product_map_report", REPO / "tools" / "product_map_report.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def check(bench: Path, corpus: str, label: str, vulndb: Path, split: str = "tuning") -> dict:
    """The metric over one corpus run, restricted to the items of ``split``."""
    from firmbom.vulns.db import open_db

    report = _report_module()
    items = report.tuning_items(corpus) if split == "tuning" else sorted(
        k for k, v in json.loads((REPO / "bench" / "splits" / f"{corpus}.json").read_text(encoding="utf-8"))["items"].items()
        if v == split)
    count: Counter = Counter()
    by_reason: Counter = Counter()  # every not-assessed reason, for the reader (the metric is the one reason)
    scanned = 0
    con = open_db(vulndb) if vulndb.is_file() else None
    matcher = report.Matcher(con) if con is not None else None
    feed = report.FeedLookup(con) if con is not None else None
    try:
        for _key, path in report.scan_files(bench, corpus, label, items):
            scan = json.loads(path.read_text(encoding="utf-8"))
            scanned += 1
            recorded = (scan.get("vulnerabilities") or {}).get("not_assessed")
            if recorded is not None:
                all_rows = recorded
            else:
                if con is None:
                    raise SystemExit(f"{path}: no recorded not_assessed list and no vulnerability database")
                ref_reason = report.reasons(scan["components"], matcher, feed, use_map=True)
                byc = {c["bom_ref"]: c for c in scan["components"]}
                all_rows = [{"name": byc[r].get("name"), "reason": why} for r, why in ref_reason.items()]
            by_reason.update(r["reason"] for r in all_rows)
            for r in all_rows:
                if r["reason"] == TARGET:
                    count[(r.get("name") or "").lower()] += 1
    finally:
        if con is not None:
            con.close()
    return {"metric": "unassessed_unreviewed", "corpus": corpus, "label": label, "split": split,
            "items": len(items), "scanned": scanned, "count": sum(count.values()),
            "names": dict(sorted(count.items())), "by_reason": dict(sorted(by_reason.items()))}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--bench", default="D:\\firmbom-bench")
    ap.add_argument("--vulndb", default="D:\\firmbom-work\\vulndb-20261210\\vulndb.sqlite")
    ap.add_argument("--corpus", required=True)
    ap.add_argument("--label", required=True)
    ap.add_argument("--split", default="tuning")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    res = check(Path(args.bench), args.corpus, args.label, Path(args.vulndb), args.split)
    if args.json:
        print(json.dumps(res, sort_keys=True))
    else:
        print(f"{res['metric']} {res['corpus']} {res['label']} ({res['split']}: {res['scanned']} scans of "
              f"{res['items']} items): {res['count']}")
        for name, n in sorted(res["names"].items(), key=lambda kv: (-kv[1], kv[0])):
            print(f"  {name} {n}")


if __name__ == "__main__":
    main()
