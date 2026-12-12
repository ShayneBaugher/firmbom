"""Table for the leave-one-build-out run (bench/patch_lobo.py), over the full pack's CVE universe.

The LOBO run judges the CVEs that the leave-one-out pack still names. A CVE whose pair needed the excluded build is
not in that pack at all, so it would silently leave the denominator. This script takes the universe from the FULL
pack (every CVE the full pack names for the library and architecture of the item), gives every one of them the
decision the LOBO pack made (``not_decided`` when it made none), and scores it against the tracker truth of the
item (``excluded`` truth is left out, as the F scorer does).

Usage::

    python bench/patch_lobo_table.py --lobo ...\\lobo2.json --full ...\\patch-pack-all.json.xz --out ...\\table.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from firmbom.analyze import patch_presence as pp  # noqa: E402
from bench import common  # noqa: E402


def truth_of(item: str, src: str) -> dict[str, str]:
    vt = json.loads((common.corpus_dir("F") / "items" / item / "vulns-truth.json").read_text(encoding="utf-8"))
    sp = vt["source_packages"].get(src) or {}
    affected = {c for c in sp.get("affected", []) if c.startswith("CVE-")}
    excluded = ({c for c in sp.get("unimportant", []) if c.startswith("CVE-")}
                | {c for c in sp.get("undetermined", []) if c.startswith("CVE-")})
    out = {}
    for c in affected:
        out[c] = "affected"
    for c in excluded:
        out.setdefault(c, "excluded")
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--lobo", type=Path, required=True)
    ap.add_argument("--full", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=None)
    a = ap.parse_args(argv)
    full = pp.load(str(a.full))
    lobo = json.loads(a.lobo.read_text(encoding="utf-8"))["results"]
    table = []
    for r in lobo:
        if "decisions" not in r:
            continue
        item, lib, arch = r["item"], r["lib"], r["arch"]
        universe = {c for e in full["entries"] if e["source"] == lib and e["arch"] == arch for c in e["cves"]}
        decided = {row["cve"]: row["decision"] for row in r["rows"]}
        truth = truth_of(item, lib)
        counts = {"fix_present": [0, 0], "affected": [0, 0]}  # [correct, decisions]
        n = dec = 0
        for cve in sorted(universe):
            t = truth.get(cve, "fixed")
            if t == "excluded":
                continue
            n += 1
            d = decided.get(cve, "not_decided")
            if d in (pp.FIX_PRESENT, pp.AFFECTED):
                dec += 1
                counts[d][1] += 1
                if (d == pp.FIX_PRESENT and t == "fixed") or (d == pp.AFFECTED and t == "affected"):
                    counts[d][0] += 1
        table.append({"lib": lib, "item": item, "arch": arch, "cves": n, "decided": dec,
                      "decided_share": round(dec / n, 3) if n else None,
                      "fix_present": {"correct": counts["fix_present"][0], "decisions": counts["fix_present"][1],
                                      "precision": round(counts["fix_present"][0] / counts["fix_present"][1], 3)
                                      if counts["fix_present"][1] else None},
                      "affected": {"correct": counts["affected"][0], "decisions": counts["affected"][1],
                                   "precision": round(counts["affected"][0] / counts["affected"][1], 3)
                                   if counts["affected"][1] else None}})
    for t in table:
        print(json.dumps(t, sort_keys=True))
    if a.out:
        a.out.write_text(json.dumps(table, indent=1, sort_keys=True), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
